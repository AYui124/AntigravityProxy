// Only validated endpoint and timing fields may survive reauthentication.
export type ProxyDraft = Partial<Record<'upstream_host' | 'upstream_port' | 'remote_dns_url' | 'probe_url'
  | 'probe_interval_seconds' | 'connect_timeout_seconds' | 'probe_timeout_seconds', string>>;

export function safeProxyDraft(input: ProxyDraft | undefined): ProxyDraft {
  const draft: ProxyDraft = {};
  if (!input) return draft;
  const host = input.upstream_host;
  if (typeof host === 'string' && host.length <= 253 && /^[a-z\d.:-]*$/i.test(host)) draft.upstream_host = host;
  for (const field of ['upstream_port', 'probe_interval_seconds', 'connect_timeout_seconds', 'probe_timeout_seconds'] as const) {
    const value = input[field];
    if (typeof value === 'string' && /^\d{0,5}$/.test(value)) draft[field] = value;
  }
  for (const field of ['remote_dns_url', 'probe_url'] as const) {
    const value = input[field];
    if (!value || !URL.canParse(value)) continue;
    const url = new URL(value);
    if (url.protocol === 'https:' && !url.username && !url.password && !url.search && !url.hash) draft[field] = value;
  }
  return draft;
}
