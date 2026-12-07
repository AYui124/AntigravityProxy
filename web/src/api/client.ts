export class ApiError extends Error {
  constructor(readonly status: number, reason?: 'session_changed') {
    super(reason === 'session_changed' ? '会话已更新，请重试此操作。'
      : status === 429 ? '尝试次数过多，请稍后再试。' : '请求未完成，请重试。');
  }
}

const publicAuth = new Set(['/setup/totp', '/setup/complete', '/auth/login', '/auth/totp', '/auth/recovery']);

type Method = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
type Options = { method?: Method; body?: unknown; signal?: AbortSignal };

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
        this.setSession(csrf_token);
      })
      .finally(() => { if (this.refresh === refresh) this.refresh = undefined; });
    this.refresh = refresh;
    return refresh;
  }

  async request<T>(path: string, { method = 'GET', body, signal }: Options = {}): Promise<T> {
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
