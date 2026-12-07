import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router';
import { afterEach, beforeAll, expect, test, vi } from 'vitest';
import { App } from '../app/App';
import { AdminApi, ApiError } from '../api/client';

const defaults = { global_concurrency: 3, queue_timeout_seconds: 600, probe_interval_seconds: 900, retention_days: 30, trusted_proxies: [], log_level: 'INFO' };
const missing = { state: 'missing', version: null, path: null, acp: false };
const installed = { state: 'ready', version: '1.2.3', path: '/opt/agy', acp: true };
function health(quota = 'available', auth = 'authenticated') {
  return {
    model_count: 2, cli: 'ready', login: auth, account: quota, network: 'unknown', checked_at: null, last_success: null, consecutive_failures: 0,
    models: { diagnostics: [] }, usage: { state: quota, five_hour: { remaining: 0, limit: 10, reset_at: '2026-12-07T12:00:00Z' }, weekly: { remaining: 4, limit: 20, reset_at: null }, diagnostics: [] },
    diagnostics: [], readiness: { phase: 'ready', route: true, dns: false, https: true, helper: true, auth, account: quota, quota, network_ready: true, runtime_ready: quota === 'available', network_error: null },
  };
}
function mount(path: string, respond: (url: string, init: RequestInit) => Response) {
  vi.stubGlobal('fetch', async (url: string, init: RequestInit) => url.endsWith('/auth/session')
    ? Response.json({ csrf_token: 'test-only' }) : respond(url, init));
  return render(<MemoryRouter initialEntries={[path]}><App /></MemoryRouter>);
}
// Vite transforms lazy route modules on first import. Keep compilation outside
// Testing Library's wait for the actual HTTP response and rendered controls.
beforeAll(async () => { await Promise.all([import('./AgyPage'), import('./SettingsPage')]); });
afterEach(() => vi.unstubAllGlobals());

test('missing CLI offers confirmed installation, not update', async () => {
  mount('/admin/agy', url => Response.json(url.endsWith('/status') ? missing : health()));
  await screen.findByText('未安装');
  await userEvent.click(screen.getByRole('button', { name: '安装 agy' }));
  await waitFor(() => expect(screen.getByRole('dialog', { name: '确认安装 agy' })).toBeVisible());
  expect(screen.queryByRole('button', { name: '更新 agy' })).toBeNull();
});

test('installed capability, independent checks and suspended quota recover after a fresh probe', async () => {
  mount('/admin/agy', url => Response.json(url.endsWith('/status') ? installed : url.endsWith('/refresh') ? health() : health('exhausted')));
  await screen.findByText('/opt/agy');
  expect(screen.getByText('1.2.3')).toBeVisible();
  expect(screen.getByText('ACP 可用')).toBeVisible();
  expect(screen.getByText('已发现模型 · 2')).toBeVisible();
  expect(screen.getByText('额度耗尽，已暂停新任务')).toBeVisible();
  for (const label of ['路由', 'DNS', 'HTTPS', '辅助程序', '账号认证', '账号额度', '5 小时额度', '每周额度']) expect(screen.getByText(label)).toBeVisible();
  await userEvent.click(screen.getByRole('button', { name: '刷新诊断' }));
  expect(await screen.findByText('额度已恢复，可接受新任务')).toBeVisible();
});

test('authentication hold is visible separately from network checks', async () => {
  mount('/admin/agy', url => Response.json(url.endsWith('/status') ? installed : health('unknown', 'required')));
  expect(await screen.findByText('需要重新登录')).toBeVisible();
});

test('settings retain only a valid retention draft on expiry and reject nonpositive numbers', async () => {
  let patches = 0;
  mount('/admin/settings', (url, init) => {
    if (url.endsWith('/auth/login')) return Response.json({ pending_id: 'test-challenge' });
    if (url.endsWith('/auth/totp')) return Response.json({ csrf_token: 'renewed-test-only' });
    if (init.method === 'PATCH') {
      patches++;
      expect(init.headers instanceof Headers && init.headers.get('X-CSRF-Token')).toBe('test-only');
      return new Response(null, { status: 401 });
    }
    return Response.json(defaults);
  });
  const retention = await screen.findByLabelText('数据保留天数');
  expect(screen.getByText(/10 分钟/)).toBeVisible();
  expect(screen.getByText(/15 分钟/)).toBeVisible();
  fireEvent.change(retention, { target: { value: '0' } });
  await userEvent.click(screen.getByRole('button', { name: '保存设置' }));
  expect(patches).toBe(0);
  fireEvent.change(retention, { target: { value: '42' } });
  fireEvent.change(screen.getByLabelText('可信反向代理 CIDR'), { target: { value: '127.0.0.0/8' } });
  await userEvent.click(screen.getByRole('button', { name: '保存设置' }));
  await waitFor(() => expect(patches).toBe(1));
  expect(await screen.findByLabelText('管理员密码')).toHaveValue('');
  await userEvent.type(screen.getByLabelText('用户名'), 'fixture');
  await userEvent.type(screen.getByLabelText('管理员密码'), 'fixture-password');
  await userEvent.click(screen.getByRole('button', { name: '继续' }));
  await userEvent.type(await screen.findByLabelText('验证码'), '123456');
  await userEvent.click(screen.getByRole('button', { name: '登录' }));
  expect(await screen.findByLabelText('数据保留天数')).toHaveValue('42');
  expect(screen.getByLabelText('可信反向代理 CIDR')).toHaveValue('');
  expect(patches).toBe(1);
});

test('an HTTP page cannot start a plaintext admin socket', () => {
  const api = new AdminApi(() => {});
  api.setSession('local-session');
  expect(window.location.protocol).toBe('http:');
  const construct = vi.fn();
  vi.stubGlobal('WebSocket', class { constructor() { construct(); } addEventListener() {} });
  expect(() => api.openAgySocket('login', () => {})).toThrow(ApiError);
  expect(construct).not.toHaveBeenCalled();
});

test('edited scoped IPv6 and dotted masks reach backend validation while unrelated patches preserve them', async () => {
  const patches: unknown[] = [];
  let stored = { ...defaults, trusted_proxies: ['10.0.0.0/255.0.0.0', 'fe80::1%eth0/128'] };
  mount('/admin/settings', (_url, init) => {
    if (init.method === 'PATCH') {
      const patch = JSON.parse(String(init.body));
      patches.push(patch);
      stored = { ...stored, ...patch };
    }
    return Response.json(stored);
  });
  await userEvent.selectOptions(await screen.findByLabelText('日志级别'), 'WARNING');
  await userEvent.click(screen.getByRole('button', { name: '保存设置' }));
  expect(patches).toEqual([{ log_level: 'WARNING' }]);
  const proxies = screen.getByLabelText('可信反向代理 CIDR');
  expect(proxies).toHaveValue('10.0.0.0/255.0.0.0\nfe80::1%eth0/128');
  fireEvent.change(proxies, { target: { value: '10.1.0.0/255.255.0.0\nfe80::1%eth1/128' } });
  await userEvent.click(screen.getByRole('button', { name: '保存设置' }));
  expect(patches[1]).toEqual({ trusted_proxies: ['10.1.0.0/255.255.0.0', 'fe80::1%eth1/128'] });
});

test('an invalid network receives fixed validation feedback and remains editable', async () => {
  const patches: unknown[] = [];
  mount('/admin/settings', (_url, init) => {
    if (init.method === 'PATCH') {
      patches.push(JSON.parse(String(init.body)));
      return Response.json({ error: { code: 'invalid_settings', message: 'private validation detail' } }, { status: 422 });
    }
    return Response.json(defaults);
  });
  const proxies = await screen.findByLabelText('可信反向代理 CIDR');
  fireEvent.change(proxies, { target: { value: 'invalid-network' } });
  await userEvent.click(screen.getByRole('button', { name: '保存设置' }));
  expect(patches).toEqual([{ trusted_proxies: ['invalid-network'] }]);
  expect(await screen.findByText('设置无效，请核对数值和 CIDR 网络边界。')).toBeVisible();
  expect(screen.queryByText(/private validation detail/)).toBeNull();
  expect(proxies).toBeEnabled();
  expect(proxies).toHaveValue('invalid-network');
});

test('agy diagnostic checks distinguish route restoration failure from historical probe passes', async () => {
  const snapshot = health();
  const readiness = { ...snapshot.readiness, phase: 'error', network_error: 'proxy_route_failed', network_ready: false, runtime_ready: false, dns: true };
  mount('/admin/agy', url => Response.json(url.endsWith('/status') ? installed : { ...snapshot, readiness }));
  expect((await screen.findByText('路由', { exact: true })).parentElement).toHaveTextContent('恢复未确认');
  expect(screen.getByText('HTTPS', { exact: true }).parentElement).toHaveTextContent('上次通过');
});
