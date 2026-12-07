export class ApiError extends Error {
  constructor(readonly status: number) {
    super(status === 429 ? '尝试次数过多，请稍后再试。' : '请求未完成，请重试。');
  }
}

const publicAuth = new Set(['/setup/totp', '/setup/complete', '/auth/login', '/auth/totp', '/auth/recovery']);

type Method = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
type Options = { method?: Method; body?: unknown; signal?: AbortSignal };

/** Shared transport for queries, mutations and uncached authentication exchanges. */
export class AdminApi {
  private csrf: string | null = null;
  private generation = 0;

  constructor(private readonly unauthorized: (expired: boolean) => void) {}

  setSession(csrf: string | null) {
    this.csrf = csrf;
    this.generation++;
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
