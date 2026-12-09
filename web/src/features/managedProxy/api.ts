import { useQuery } from '@tanstack/react-query';
import { ApiError } from '../../api/client';
import { useAuth } from '../../auth/AuthProvider';

export const proxyKey = ['managed-proxy'] as const;
export const root = '/managed-proxy';
export const phases = {
  disabled: '已停用', starting: '正在启动', verifying: '正在验证', ready: '网络就绪',
  degraded: '网络异常', suspended: '已暂停', stopping: '正在停用', error: '需要处理',
};
export const problems = {
  proxy_disabled: '代理已停用。', proxy_configuration_error: '请核对上游地址、端口和高级配置。',
  proxy_secret_unavailable: '无法读取代理凭据，请检查系统凭据存储并重新设置密码。',
  proxy_privilege_required: '缺少建立 TUN 和配置路由所需的权限。', proxy_helper_invalid: '辅助程序校验失败，请检查部署文件。',
  proxy_upstream_unreachable: '无法连接 mixed 上游，请检查地址、端口和认证信息。',
  proxy_tun_failed: 'TUN 接口不可用。', proxy_route_failed: '受管路由检查失败，请检查网络路由。',
  proxy_dns_failed: '远程 DNS 检查失败，请检查 DNS 服务能否通过受管上游访问。',
  proxy_google_probe_failed: 'Google HTTPS 探测失败，请核对探测地址和上游连通性。',
  proxy_lost: '受管代理连接已中断。',
};
type ProxyCode = keyof typeof problems;
type Phase = keyof typeof phases;
export type Platform = 'linux' | 'win32';
export type PublicConfig = {
  enabled: boolean; upstream_host: string | null; upstream_port: number | null;
  username_configured: boolean; password_configured: boolean;
  remote_dns_url: string; probe_url: string;
  probe_interval_seconds: number; connect_timeout_seconds: number; probe_timeout_seconds: number;
};
type Checks = Record<'helper' | 'route' | 'dns' | 'https' | 'upstream', boolean>
  & { error_code: ProxyCode | null; duration_ms: number };
export type ProxyView = { config: PublicConfig; platform: Platform; snapshot: {
  phase: Phase; error_code: ProxyCode | null; helper_version: string | null; last_success_at: string | null;
  last_failure_at: string | null; duration_ms: number; checks: Checks; interface_id: string | null;
  copied_route_recovery_required?: boolean;
} };

export function diagnostic(code: string | null | undefined, platform: Platform, phase?: Phase) {
  if (!code || !Object.hasOwn(problems, code)) return null;
  let message = problems[code as ProxyCode];
  if (phase === 'error' && code === 'proxy_route_failed') message = '路由恢复未确认。请检查系统默认路由与 TUN 残留，修复后重试。';
  else if (platform === 'linux' && ['proxy_privilege_required', 'proxy_tun_failed'].includes(code)) {
    message += ' 检查 Docker 的受管 TUN 配置是否映射了 /dev/net/tun，并向辅助程序授予 NET_ADMIN 能力。';
  } else if (platform === 'linux' && code === 'proxy_dns_failed') {
    message += ' 请为容器配置可路由的 DNS 上游，并验证远程 DNS 经隧道可达。';
  } else if (platform === 'win32' && code === 'proxy_privilege_required') {
    message += ' 请检查 Windows 管理员权限。';
  }
  return message + '（' + code + '）';
}

function record(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new ApiError(0);
  return value as Record<string, unknown>;
}

function bool(value: unknown) {
  if (typeof value !== 'boolean') throw new ApiError(0);
  return value;
}

function integer(value: unknown, min: number, max = Number.MAX_SAFE_INTEGER) {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < min || value > max) throw new ApiError(0);
  return value;
}

function knownKey<T extends string>(value: unknown, choices: Record<T, string>): T {
  if (typeof value !== 'string' || !Object.hasOwn(choices, value)) throw new ApiError(0);
  return value as T;
}

function code(value: unknown) {
  return value === null ? null : knownKey(value, problems);
}

function host(value: unknown) {
  if (value === null) return null;
  if (typeof value !== 'string' || !value || value.length > 253) throw new ApiError(0);
  if (value.includes(':')) {
    if (!/^[a-f\d:.]+$/i.test(value) || !URL.canParse('http://[' + value + ']')) throw new ApiError(0);
  } else {
    const labels = value.split('.');
    if (labels.every(label => /^(?:\d+|0x[\da-f]+)$/i.test(label))) {
      if (labels.length !== 4 || labels.some(n => !/^(?:0|[1-9]\d{0,2})$/.test(n) || Number(n) > 255)) throw new ApiError(0);
    } else if (labels.some(label => !/^[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?$/i.test(label))) throw new ApiError(0);
  }
  return value;
}

function httpsUrl(value: unknown) {
  if (typeof value !== 'string' || /[\p{Cc}\s\\]/u.test(value)) throw new ApiError(0);
  const authority = /^https:\/\/(\[[\da-f:.]+\]|[^:/?#@%[\]]+)(?::(\d*))?(?=[/?#]|$)/i.exec(value);
  if (!authority) throw new ApiError(0);
  if (authority[2]) integer(Number(authority[2]), 1, 65535);
  let name = authority[1].replace(/^\[|\]$|\.$/g, '');
  // The backend retains Unicode in DNS/probe URLs and normalizes the endpoint.
  if (authority[1].startsWith('[') || /[^\p{ASCII}]/u.test(name)) {
    if (!URL.canParse(value)) throw new ApiError(0);
    name = new URL(value).hostname.replace(/^\[|\]$|\.$/g, '');
  }
  host(name);
  return value;
}

function time(value: unknown) {
  if (value === null) return null;
  if (typeof value !== 'string' || !/^\d{4}-\d\d-\d\dT(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d{1,6})?(?:Z|[+-]\d\d:\d\d)$/.test(value)
      || !Number.isFinite(Date.parse(value))) throw new ApiError(0);
  const date = value.slice(0, 10);
  if (new Date(date).toISOString().slice(0, 10) !== date) throw new ApiError(0);
  return value;
}

function probeSummary(value: unknown): Checks {
  const check = record(value);
  return { helper: bool(check.helper), route: bool(check.route), dns: bool(check.dns), https: bool(check.https),
    upstream: bool(check.upstream), error_code: code(check.error_code), duration_ms: integer(check.duration_ms, 0) };
}

// Only freshly constructed public objects cross the cache boundary.
export function publicView(value: unknown, requireUpstreamTest = false): ProxyView {
  const view = record(value);
  const config = record(view.config);
  const snapshot = record(view.snapshot);
  if (view.platform !== 'linux' && view.platform !== 'win32') throw new ApiError(0);
  if (requireUpstreamTest) {
    const test = probeSummary(view.test);
    if (!test.upstream || test.error_code !== null) throw new ApiError(0);
  }
  const version = snapshot.helper_version;
  const phase = knownKey(snapshot.phase, phases);
  const id = snapshot.interface_id;
  const interfaceId = phase === 'ready' && typeof id === 'string' && /^[1-9]\d{0,19}$/.test(id)
    && BigInt(id) <= 18_446_744_073_709_551_615n ? id : null;
  return {
    platform: view.platform,
    config: {
      enabled: bool(config.enabled), upstream_host: host(config.upstream_host),
      upstream_port: config.upstream_port === null ? null : integer(config.upstream_port, 1, 65535),
      username_configured: bool(config.username_configured), password_configured: bool(config.password_configured),
      remote_dns_url: httpsUrl(config.remote_dns_url), probe_url: httpsUrl(config.probe_url),
      probe_interval_seconds: integer(config.probe_interval_seconds, 10, 300),
      connect_timeout_seconds: integer(config.connect_timeout_seconds, 1, 30),
      probe_timeout_seconds: integer(config.probe_timeout_seconds, 1, 30),
    },
    snapshot: {
      phase, error_code: code(snapshot.error_code), interface_id: interfaceId,
      copied_route_recovery_required: snapshot.copied_route_recovery_required === true,
      last_success_at: time(snapshot.last_success_at), last_failure_at: time(snapshot.last_failure_at),
      helper_version: typeof version === 'string' && /^\d+\.\d+\.\d+$/.test(version) ? version : null,
      duration_ms: integer(snapshot.duration_ms, 0), checks: probeSummary(snapshot.checks),
    },
  };
}

export function networkCheckLabel(phase: string, error: string | null, key: string, passed: boolean | null, fallback: string) {
  if (phase === 'error' && error === 'proxy_route_failed' && key === 'route') return '恢复未确认';
  if (phase === 'disabled' || !passed) return fallback;
  return phase === 'ready' ? '通过' : '上次通过';
}

export const readinessKey = ['agy', 'readiness', 'account-quota'] as const;
export function useAccountReadiness() {
  const { api } = useAuth();
  return useQuery({ queryKey: readinessKey, queryFn: async ({ signal }) => {
    const { auth, quota } = record(await api.request<unknown>('/agy/readiness', { signal }));
    if (auth !== 'authenticated' && auth !== 'required' && auth !== 'unknown') throw new ApiError(0);
    if (quota !== 'available' && quota !== 'exhausted' && quota !== 'unknown') throw new ApiError(0);
    return { auth, quota };
  }, retry: false, refetchInterval: 5000 });
}

export function useProxyStatus() {
  const { api } = useAuth();
  return useQuery({ queryKey: proxyKey, queryFn: ({ signal }) => api.request<unknown>(root, { signal }).then(publicView),
    retry: false, gcTime: 0, refetchInterval: 5000 });
}
