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
  last_failure_at: string | null; duration_ms: number; checks: Checks;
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

function publicCode(code: ProxyCode | null) {
  return code && Object.hasOwn(problems, code) ? code : null;
}

// Both status reads and operation results cross the same cache boundary.
export function publicView(view: ProxyView): ProxyView {
  if (!view?.config || !view.snapshot?.checks || !Object.hasOwn(phases, view.snapshot.phase)
      || !['linux', 'win32'].includes(view.platform)) throw new ApiError(0);
  const { platform, config, snapshot } = view;
  const { enabled, upstream_host, upstream_port, username_configured, password_configured, remote_dns_url,
    probe_url, probe_interval_seconds, connect_timeout_seconds, probe_timeout_seconds } = config;
  if (upstream_host !== null && (typeof upstream_host !== 'string' || !/^[a-z\d.:-]+$/i.test(upstream_host))) throw new ApiError(0);
  for (const value of [remote_dns_url, probe_url]) {
    if (!URL.canParse(value)) throw new ApiError(0);
    const url = new URL(value);
    if (url.protocol !== 'https:' || url.username || url.password) throw new ApiError(0);
  }
  const { phase, last_success_at, last_failure_at, duration_ms, helper_version, checks } = snapshot;
  const { helper, dns, route, https, upstream } = checks;
  return {
    platform, config: { enabled, upstream_host, upstream_port, username_configured, password_configured,
      remote_dns_url, probe_url, probe_interval_seconds, connect_timeout_seconds, probe_timeout_seconds },
    snapshot: { phase, last_success_at, last_failure_at, duration_ms, error_code: publicCode(snapshot.error_code),
      helper_version: helper_version && /^\d+\.\d+\.\d+$/.test(helper_version) ? helper_version : null,
      checks: { helper, dns, route, https, upstream, duration_ms: checks.duration_ms, error_code: publicCode(checks.error_code) } },
  };
}
export function useProxyStatus() {
  const { api } = useAuth();
  return useQuery({ queryKey: proxyKey, queryFn: ({ signal }) => api.request<ProxyView>(root, { signal }).then(publicView),
    retry: false, gcTime: 0, refetchInterval: 5000 });
}
