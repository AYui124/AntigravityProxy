import { MantineProvider } from '@mantine/core';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { Link, MemoryRouter, Route, Routes } from 'react-router';
import { afterEach, expect, test, vi } from 'vitest';
import { AuthProvider, GuestOnly, RequireAdmin } from '../../auth/AuthProvider';
import { SettingsPage } from '../../pages/SettingsPage';
import { LoginPage } from '../../pages/LoginPage';

const secret = 'ephemeral-fixture-marker';
const privateDetail = 'untrusted-native-detail';
const config = { enabled: false, upstream_host: 'mixed.example', upstream_port: 1080,
  username_configured: true, password_configured: false, remote_dns_url: 'https://dns.google/dns-query',
  probe_url: 'https://www.google.com/generate_204', probe_interval_seconds: 30, connect_timeout_seconds: 10, probe_timeout_seconds: 10 };
function view(phase = 'disabled', error: string | null = null, platform = 'win32', password = false) {
  const ready = phase === 'ready';
  return { platform, config: { ...config, enabled: ready, password_configured: password },
    snapshot: { phase, error_code: error, helper_version: ready ? '1.14.8' : null, interface_id: null, last_success_at: null, last_failure_at: null, duration_ms: 0,
      copied_route_recovery_required: false,
      checks: { helper: ready, route: ready, dns: ready, https: ready, upstream: false, error_code: error, duration_ms: 0 } } };
}
type View = ReturnType<typeof view>;
type Handler = (path: string, req: RequestInit) => Response | Promise<Response>;
function mount(current: View, mutate?: Handler, read?: (path: string) => Response | undefined) {
  const client = new QueryClient();
  vi.stubGlobal('fetch', async (path: string, req: RequestInit) => {
    const overridden = req.method === 'GET' && read?.(path);
    if (overridden) return overridden;
    switch (path) {
      case '/admin/api/auth/session': return Response.json({ csrf_token: 'session-proof' });
      case '/admin/api/auth/login': return Response.json({ pending_id: 'challenge' });
      case '/admin/api/auth/totp': return Response.json({ csrf_token: 'session-proof-2' });
      case '/admin/api/settings': return Response.json({ global_concurrency: 3, queue_timeout_seconds: 600,
        probe_interval_seconds: 900, retention_days: 30, trusted_proxies: [], log_level: 'INFO' });
      case '/admin/api/managed-proxy': return Response.json(current);
      case '/admin/api/agy/health': return Response.json({ readiness: { auth: 'authenticated', quota: 'exhausted' } });
      case '/admin/api/agy/readiness': return Response.json({ auth: 'authenticated', quota: 'exhausted' });
    }
    return mutate?.(path, req) ?? new Response(null, { status: 404 });
  });
  render(<MantineProvider><MemoryRouter initialEntries={['/admin/settings']}><QueryClientProvider client={client}>
    <AuthProvider><Routes>
      <Route element={<RequireAdmin />}><Route path="/admin/settings" element={<><SettingsPage /><Link to="/admin">离开设置</Link></>} />
        <Route path="/admin" element={<Link to="/admin/settings">返回设置</Link>} /></Route>
      <Route element={<GuestOnly />}><Route path="/admin/login" element={<LoginPage />} /></Route>
    </Routes></AuthProvider>
  </QueryClientProvider></MemoryRouter></MantineProvider>);
  return client;
}
afterEach(() => vi.unstubAllGlobals());

test('copied route recovery needs confirmation before asking for password re-entry', async () => {
  const copied = view('error', 'proxy_secret_unavailable');
  copied.snapshot.copied_route_recovery_required = true;
  const requests: unknown[] = [];
  mount(copied, (path, request) => {
    requests.push([path, JSON.parse(String(request.body))]);
    return Response.json(view('suspended', 'proxy_secret_unavailable'));
  });
  fireEvent.click(await screen.findByRole('button', { name: '恢复复制的数据库' }));
  const dialog = await screen.findByRole('dialog');
  expect(requests).toEqual([]);
  fireEvent.click(within(dialog).getByRole('button', { name: '确认检查并恢复' }));
  expect(await screen.findByText('已确认目标环境无受管路由。请重新输入上游密码。')).toBeVisible();
  expect(requests).toEqual([['/admin/api/managed-proxy/recover-copied-routes', { confirm_copied_database: true }]]);
});
function expectNoRetention(client: QueryClient) {
  const states = [...client.getQueryCache().getAll().map(q => [q.queryKey, q.state]),
    ...client.getMutationCache().getAll().map(m => [m.options.mutationKey, m.state])];
  expect(JSON.stringify([states, localStorage, sessionStorage, history.state, location.href])).not.toContain(secret);
}

const operations = [
  ['保存代理配置', 'PATCH', 'config', 'disabled', { upstream_port: 2080 }],
  ['设置密码', 'PUT', 'password', 'disabled', { password: secret }],
  ['清除密码', 'DELETE', 'password', 'disabled', {}],
  ['仅测试上游', 'POST', 'test', 'disabled', {}],
  ['启用并验证', 'POST', 'enable', 'disabled', { confirm_global_route: true }],
  ['停用代理', 'POST', 'disable', 'ready', {}],
  ['立即重试', 'POST', 'retry', 'suspended', {}],
] as const;

for (const [label, method, suffix, phase, payload] of operations) {
  test.each([true, false])(label + ' clears private input, including in-flight cache (success=%s)', async success => {
    let resolve!: (reply: Response) => void;
    const requests: [string, string | undefined, unknown, string | null, string][] = [];
    const state = view(phase, null, 'win32', method === 'DELETE');
    const client = mount(state, (path, req) => {
      requests.push([path, req.method, JSON.parse(String(req.body ?? '{}')), new Headers(req.headers).get('X-CSRF-Token'),
        (screen.getByLabelText('代理密码') as HTMLInputElement).value]);
      return new Promise<Response>(r => { resolve = r; });
    });
    const password = await screen.findByLabelText('代理密码');
    fireEvent.change(password, { target: { value: secret } });
    if (suffix === 'config') fireEvent.change(screen.getByLabelText('上游端口'), { target: { value: '2080' } });
    fireEvent.click(screen.getByRole('button', { name: label }));
    if (suffix === 'enable') {
      const dialog = await screen.findByRole('dialog');
      expect(dialog).toHaveTextContent('整机默认路由');
      expect(dialog).toHaveTextContent('其他应用');
      expect(requests).toEqual([]);
      fireEvent.click(within(dialog).getByRole('button', { name: '确认启用' }));
      expect(screen.getByText('正在启用并验证…')).toBeInTheDocument();
    }
    if (suffix === 'test') expect(screen.getByText('正在测试上游…')).toBeInTheDocument();
    expect(requests).toEqual([['/admin/api/managed-proxy/' + suffix, method, payload, 'session-proof', '']]);
    expect(password).toHaveValue('');
    expectNoRetention(client);
    await act(async () => resolve(success ? Response.json({ ...state, test: { ...state.snapshot.checks, upstream: true } })
      : Response.json({ error: { code: 'proxy_upstream_unreachable', message: privateDetail } }, { status: 503 })));
    await waitFor(() => expect(password).toBeEnabled());
    expect(password).toHaveValue('');
    if (!success) expect(screen.getByText(/proxy_upstream_unreachable/)).toBeVisible();
    expect(screen.queryByText(privateDetail)).toBeNull();
    expectNoRetention(client);
  });
}

test.each([
  ['disabled', null, '已停用', '未设置密码'],
  ['starting', null, '正在启动', '已设置密码'],
  ['verifying', null, '正在验证', '已设置密码'],
  ['ready', null, '网络就绪', '已设置密码'],
  ['suspended', 'proxy_privilege_required', '已暂停', 'NET_ADMIN'],
  ['suspended', 'proxy_tun_failed', '已暂停', '/dev/net/tun'],
  ['suspended', 'proxy_dns_failed', '已暂停', '可路由'],
  ['error', 'proxy_route_failed', '需要处理', '路由恢复'],
])('renders %s %s and independent network, account and quota evidence', async (phase, code, label, hint) => {
  mount(view(phase!, code, 'linux', phase !== 'disabled'));
  const panel = await screen.findByRole('region', { name: '受管代理' });
  const text = within(panel);
  await waitFor(() => expect(panel).toHaveTextContent(hint!));
  expect(panel).toHaveTextContent(label!);
  for (const check of ['辅助程序', '路由', 'DNS', 'HTTPS', '账号认证', '账号额度']) expect(text.getByText(check, { exact: true })).toBeVisible();
  expect(await text.findByText('已认证')).toBeVisible();
  expect(panel).toHaveTextContent('已耗尽');
  if (code) expect(panel).toHaveTextContent('阻止新任务');
});

test('unknown errors cannot place server text in diagnostics', async () => {
  mount(view(), () => Response.json({ error: { code: privateDetail, message: secret } }, { status: 500 }));
  fireEvent.click(await screen.findByRole('button', { name: '仅测试上游' }));
  await screen.findByText(/请求未完成/);
  expect(document.body).not.toHaveTextContent(privateDetail);
  expect(document.body).not.toHaveTextContent(secret);
});

test('only public fields and a verified helper version enter the status cache', async () => {
  const noisy = view('ready');
  Object.assign(noisy.config, { password: secret, username: privateDetail, password_secret_ref: secret });
  Object.assign(noisy.snapshot, { helper_version: privateDetail, output: secret });
  Object.assign(noisy.snapshot.checks, { external_ip: secret });
  const client = mount(noisy, () => Response.json({ ...noisy, test: { ...view().snapshot.checks, upstream: true } }));
  await screen.findByText('网络就绪');
  expectNoRetention(client);
  expect(document.body).not.toHaveTextContent(privateDetail);
  fireEvent.click(screen.getByRole('button', { name: '仅测试上游' }));
  await screen.findByText(/上游连接成功/);
  expectNoRetention(client);
  expect(document.body).not.toHaveTextContent(privateDetail);
});

test.each([
  ['ready', '18446744073709551615', true],
  ['ready', '18446744073709551616', false],
  ['ready', '203.0.113.3/private', false],
  ['suspended', '17', false],
])('renders only a bounded verified TUN identity (%s, %s)', async (phase, nativeId, visible) => {
  const current = view(phase);
  Object.assign(current.snapshot, { interface_id: nativeId });
  const client = mount(current);
  const panel = await screen.findByRole('region', { name: '受管代理' });
  await waitFor(() => expect(panel).toHaveTextContent(phase === 'ready' ? '网络就绪' : '已暂停'));
  if (visible) expect(within(panel).getByText('TUN 接口 · ' + nativeId)).toBeVisible();
  else expect(panel).not.toHaveTextContent(nativeId);
  const cached = JSON.stringify(client.getQueryData(['managed-proxy']));
  if (visible) expect(cached).toContain(nativeId);
  else expect(cached).not.toContain(nativeId);
});

test('a pagehide drops an unsubmitted password before a history restore', async () => {
  const client = mount(view());
  const input = await screen.findByLabelText('代理密码');
  fireEvent.change(input, { target: { value: secret } });
  act(() => { window.dispatchEvent(new PageTransitionEvent('pagehide', { persisted: true })); });
  expect(input).toHaveValue('');
  expectNoRetention(client);
});

test('navigation aborts an outstanding operation and discards its secret', async () => {
  let pending: AbortSignal | null | undefined;
  const client = mount(view(), (_path, req) => { pending = req.signal; return new Promise<Response>(() => {}); });
  fireEvent.change(await screen.findByLabelText('代理密码'), { target: { value: secret } });
  fireEvent.click(screen.getByRole('button', { name: '设置密码' }));
  fireEvent.click(screen.getByRole('link', { name: '离开设置' }));
  expect(pending?.aborted).toBe(true);
  fireEvent.click(screen.getByRole('link', { name: '返回设置' }));
  expect(await screen.findByLabelText('代理密码')).toHaveValue('');
  expectNoRetention(client);
});

test('expiry restores the explicit endpoint draft, discarding credentials and any pending confirmation', async () => {
  const client = mount(view(), () => new Response(null, { status: 401 }));
  fireEvent.change(await screen.findByLabelText('上游主机'), { target: { value: 'edited.example' } });
  fireEvent.change(screen.getByLabelText('代理密码'), { target: { value: secret } });
  fireEvent.click(screen.getByRole('button', { name: '仅测试上游' }));
  fireEvent.change(await screen.findByLabelText('用户名'), { target: { value: 'fixture' } });
  fireEvent.change(screen.getByLabelText('管理员密码'), { target: { value: 'fixture-login' } });
  fireEvent.click(screen.getByRole('button', { name: '继续' }));
  fireEvent.change(await screen.findByLabelText('验证码'), { target: { value: '123456' } });
  fireEvent.click(screen.getByRole('button', { name: '登录' }));
  expect(await screen.findByLabelText('上游主机')).toHaveValue('edited.example');
  expect(screen.getByLabelText('代理密码')).toHaveValue('');
  expect(screen.queryByRole('dialog')).toBeNull();
  expectNoRetention(client);
});

test('a completed proxy save preserves a retention edit made while the request was pending', async () => {
  let finishSave!: (value: Response) => void;
  mount(view(), path => path.endsWith('/config')
    ? new Promise(resolve => { finishSave = resolve; }) : new Response(null, { status: 401 }));
  fireEvent.change(await screen.findByLabelText('上游端口'), { target: { value: '1081' } });
  fireEvent.click(screen.getByRole('button', { name: '保存代理配置' }));
  fireEvent.change(screen.getByLabelText('数据保留天数'), { target: { value: '49' } });
  await act(async () => finishSave(Response.json(view())));
  fireEvent.click(screen.getByRole('button', { name: '仅测试上游' }));
  fireEvent.change(await screen.findByLabelText('用户名'), { target: { value: 'fixture' } });
  fireEvent.change(screen.getByLabelText('管理员密码'), { target: { value: 'fixture-login' } });
  fireEvent.click(screen.getByRole('button', { name: '继续' }));
  fireEvent.change(await screen.findByLabelText('验证码'), { target: { value: '123456' } });
  fireEvent.click(screen.getByRole('button', { name: '登录' }));
  expect(await screen.findByLabelText('数据保留天数')).toHaveValue('49');
});

test.each([
  ['config', 'upstream_port', secret], ['config', 'upstream_port', 65536], ['config', 'upstream_port', 1.5],
  ['config', 'probe_interval_seconds', 9], ['config', 'connect_timeout_seconds', 31], ['config', 'probe_timeout_seconds', 0],
  ['config', 'enabled', secret], ['config', 'password_configured', secret], ['config', 'username_configured', secret],
  ['config', 'upstream_host', 'bad..host'], ['config', 'probe_url', ['https://valid.example']],
  ['config', 'remote_dns_url', 'https://dns.example:0/dns-query'], ['config', 'probe_url', 'https://bad..example/'],
  ['config', 'probe_url', 'https://[face]/check'],
  ['snapshot', 'duration_ms', { output: secret }], ['snapshot', 'last_success_at', secret], ['snapshot', 'last_failure_at', [secret]],
  ['snapshot', 'phase', ['ready']], ['snapshot', 'error_code', ['proxy_lost']],
  ['checks', 'duration_ms', -1], ['checks', 'error_code', ['proxy_lost']], ['checks', 'helper', secret],
  ['checks', 'dns', secret], ['checks', 'route', secret], ['checks', 'https', secret], ['checks', 'upstream', secret],
] as const)('rejects malformed %s.%s before caching', async (group, field, malformed) => {
  const status = view();
  Object.assign(group === 'checks' ? status.snapshot.checks : status[group], { [field]: malformed });
  const client = mount(status);
  await waitFor(() => expect(client.getQueryState(['managed-proxy'])?.fetchStatus).toBe('idle'));
  expect(client.getQueryData(['managed-proxy'])).toBeUndefined();
  expect(document.body).not.toHaveTextContent(secret);
  expectNoRetention(client);
});

test('settings reads only the account and quota enums from readiness', async () => {
  const paths: string[] = [];
  const client = mount(view(), undefined, path => {
    if (!path.includes('/agy/')) return;
    paths.push(path);
    const values = { phase: 'ready', network_ready: true, runtime_ready: false, helper: true, route: true, dns: true, https: true,
      network_error: null, auth: 'authenticated', account: 'exhausted', quota: 'exhausted', extra: secret };
    return Response.json(path.endsWith('/health') ? { readiness: values, private_text: secret } : values);
  });
  expect(await screen.findByText('已耗尽')).toBeVisible();
  expect(paths).toEqual(['/admin/api/agy/readiness']);
  expect(client.getQueryData(['agy', 'health'])).toBeUndefined();
  expectNoRetention(client);
});

test('valid IPv6, IDN URLs, UTC timestamps and timing limits remain editable', async () => {
  const current = view('ready');
  Object.assign(current.config, { upstream_host: '2001:db8::1', upstream_port: 65535,
    remote_dns_url: 'https://bücher.example:8443/dns-query', probe_url: 'https://[2001:db8::2]/generate_204?test=1',
    probe_interval_seconds: 300, connect_timeout_seconds: 1, probe_timeout_seconds: 30 });
  Object.assign(current.snapshot, { last_success_at: '2026-12-07T12:23:45.123456Z', last_failure_at: '2026-12-07T13:23:45+01:00' });
  const client = mount(current);
  expect(await screen.findByText('[2001:db8::1]:65535')).toBeVisible();
  expect(client.getQueryData(['managed-proxy'])).toEqual(current);
});

test('unrecognized readiness enums cannot survive in cache or diagnostics', async () => {
  const client = mount(view(), undefined, path => path.includes('/agy/')
    ? Response.json({ auth: secret, quota: { private_detail: secret }, readiness: { auth: secret, quota: secret } }) : undefined);
  await screen.findByLabelText('代理密码');
  await waitFor(() => expect(client.isFetching()).toBe(0));
  expectNoRetention(client);
  expect(document.body).not.toHaveTextContent(secret);
});

test('route restoration failure overrides the previously successful probes', async () => {
  const failed = view('ready');
  failed.snapshot.phase = 'error';
  failed.snapshot.error_code = 'proxy_route_failed';
  mount(failed);
  await screen.findByText(/路由恢复未确认/);
  expect(screen.getByText('路由', { exact: true }).parentElement).toHaveTextContent('恢复未确认');
  for (const name of ['辅助程序', 'DNS', 'HTTPS']) {
    expect(screen.getByText(name, { exact: true }).parentElement).toHaveTextContent('上次通过');
  }
  expect(screen.queryByText('通过', { exact: true })).toBeNull();
});

test.each([
  ['missing', undefined], ['negative', { ...view().snapshot.checks, upstream: false }],
  ['partial', { upstream: true }], ['failed', { ...view().snapshot.checks, upstream: true, error_code: 'proxy_upstream_unreachable' }],
  ['malformed', { ...view().snapshot.checks, upstream: true, helper: secret }],
])('requires valid affirmative upstream evidence for a %s test result', async (_name, result) => {
  mount(view(), () => Response.json({ ...view(), test: result }));
  fireEvent.click(await screen.findByRole('button', { name: '仅测试上游' }));
  await waitFor(() => expect(screen.getByLabelText('代理密码')).toBeEnabled());
  expect(screen.queryByText(/上游连接成功/)).toBeNull();
  expect(screen.getByText(/请求未完成|上游测试未通过/)).toBeVisible();
});

test('a failed background read keeps the active write alive and reconciles current status', async () => {
  let finish!: (reply: Response) => void;
  let signal: AbortSignal | null | undefined;
  let polls = 0;
  const ready = view('ready');
  const client = mount(ready, (_path, req) => {
    signal = req.signal;
    return new Promise(resolve => { finish = resolve; });
  }, path => {
    if (!path.endsWith('/managed-proxy')) return;
    polls++;
    return polls === 2 ? new Response(null, { status: 503 }) : Response.json(polls === 1 ? ready : view());
  });
  fireEvent.click(await screen.findByRole('button', { name: '停用代理' }));
  await act(async () => { await client.refetchQueries({ queryKey: ['managed-proxy'] }); });
  await waitFor(() => expect(client.getQueryState(['managed-proxy'])?.status).toBe('error'));
  expect(signal?.aborted).toBe(false);
  expect(await screen.findByText(/上次读取/)).toBeVisible();
  await act(async () => finish(Response.json(view())));
  expect(await screen.findByText(/路由已恢复/)).toBeVisible();
  expect(await screen.findByText('已停用')).toBeVisible();
  await waitFor(() => expect(polls).toBeGreaterThanOrEqual(3));
});
