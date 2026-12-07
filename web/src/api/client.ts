export class ApiError extends Error {
  constructor(readonly status: number, reason?: 'session_changed', readonly code?: string) {
    super(reason === 'session_changed' ? '会话已更新，请重试此操作。'
      : status === 429 ? '尝试次数过多，请稍后再试。' : '请求未完成，请重试。');
  }
}

const publicAuth = new Set(['/setup/totp', '/setup/complete', '/auth/login', '/auth/totp', '/auth/recovery']);

type Method = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
type Options = { method?: Method; body?: unknown; signal?: AbortSignal; errorCodes?: readonly string[] };

/** Shared transport for queries, mutations and uncached authentication exchanges. */
export class AdminApi {
  private csrf: string | null = null;
  private generation = 0;
  private refresh?: Promise<void>;

  constructor(private readonly unauthorized: (expired: boolean) => void) {}

  setSession(csrf: string | null) {
    this.csrf = csrf;
    this.generation++;
    this.refresh = undefined;
  }

  private refreshCsrf() {
    if (this.refresh) return this.refresh;
    const refresh: Promise<void> = this.request<{ csrf_token: string }>('/auth/session')
      .then(({ csrf_token }) => {
        if (typeof csrf_token !== 'string' || !csrf_token) throw new ApiError(0);
        if (csrf_token !== this.csrf) this.setSession(csrf_token);
      })
      .finally(() => { if (this.refresh === refresh) this.refresh = undefined; });
    this.refresh = refresh;
    return refresh;
  }

  openAgySocket(kind: 'login' | 'lifecycle', onReady: (socket: WebSocket) => void) {
    if (!this.csrf) throw new ApiError(401);
    const generation = this.generation;
    const url = new URL('/admin/api/agy/' + kind, window.location.origin);
    if (url.protocol !== 'https:') throw new ApiError(403);
    url.protocol = 'wss:';
    const socket = new WebSocket(url);
    socket.onopen = () => {
      if (!this.csrf || this.generation !== generation) return socket.close();
      socket.send(JSON.stringify({ type: 'csrf', token: this.csrf }));
      onReady(socket);
    };
    socket.addEventListener('close', event => {
      if (generation !== this.generation || ![1006, 4401, 4403].includes(event.code)) return;
      // Browsers conceal pre-accept denials as 1006. Recheck the cookie
      // through the shared 401 path without replaying an operation.
      void this.refreshCsrf().catch(() => {});
    });
    return socket;
  }

  async request<T>(path: string, { method = 'GET', body, signal, errorCodes }: Options = {}): Promise<T> {
    const generation = this.generation;
    const headers = new Headers();
    if (body !== undefined) headers.set('Content-Type', 'application/json');
    if (method !== 'GET' && this.csrf) headers.set('X-CSRF-Token', this.csrf);
    let response: Response;
    try {
      response = await fetch('/admin/api' + path, {
        method, headers, body: JSON.stringify(body), signal,
        credentials: 'same-origin', mode: 'same-origin', cache: 'no-store', redirect: 'error',
      });
    } catch {
      throw new ApiError(0);
    }
    if (signal?.aborted || generation !== this.generation) throw new ApiError(0);
    if (!response.ok) {
      if (response.status === 401 && !publicAuth.has(path)) {
        const expired = this.csrf !== null;
        this.setSession(null);
        this.unauthorized(expired);
      }
      // A shared cookie may rotate while this tab still has its old CSRF.
      // Recover the token once; the operator owns any subsequent mutation.
      if (response.status === 403 && method !== 'GET' && this.csrf && !publicAuth.has(path)) {
        const detail = await response.json().catch(() => null);
        if (detail?.error?.code === 'invalid_csrf' && !signal?.aborted && generation === this.generation) {
          await this.refreshCsrf();
          throw new ApiError(403, 'session_changed');
        }
      }
      // Only caller-allowlisted domain codes can enter component or query state.
      if (errorCodes && response.status !== 403 && response.status !== 401) {
        const detail = await response.json().catch(() => null);
        if (signal?.aborted || generation !== this.generation) throw new ApiError(0);
        const code = errorCodes.find(allowed => allowed === detail?.error?.code);
        throw new ApiError(response.status, undefined, code);
      }
      throw new ApiError(response.status);
    }
    if (response.status === 204) return undefined as T;
    try {
      const result: T = await response.json();
      if (signal?.aborted || generation !== this.generation) throw new ApiError(0);
      return result;
    } catch {
      throw new ApiError(0);
    }
  }
}

export function errorMessage(error: unknown, unauthorized: string) {
  if (error instanceof ApiError) return error.status === 401 ? unauthorized : error.message;
  return '请求未完成，请重试。';
}
