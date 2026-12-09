import { MantineProvider } from '@mantine/core';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { Link, MemoryRouter, Route, Routes, useLocation } from 'react-router';
import { useState } from 'react';
import { afterEach, expect, test, vi } from 'vitest';
import { App } from '../app/App';
import { LoginPage } from '../pages/LoginPage';
import { AuthProvider, GuestOnly, RequireAdmin, useAuth } from './AuthProvider';

const credentials = { username: 'operator', password: 'fixture-password' };
const challenge = 'fixture-challenge';
const csrf = 'fixture-csrf';
const recovery = 'fixture-recovery';
const seed = 'JBSWY3DPEHPK3PXP';

// The boundary accepts only the documented method, credentials and payload.
function server(initialSession = false) {
  let session = initialSession;
  let completed = false;
  const reply = (data: unknown, status = 200) => Response.json(data, { status });
  const denied = () => reply({ error: { code: 'authentication_failed', message: 'unsafe upstream detail', request_id: 'id' } }, 401);
  vi.stubGlobal('fetch', async (url: string, init: RequestInit) => {
    if (init.credentials !== 'same-origin' || init.cache !== 'no-store') return reply({}, 400);
    const path = url.replace(/^\/admin\/api/, '');
    if (path === '/auth/session' && init.method === 'GET') return session ? reply({ csrf_token: csrf }) : denied();
    if (path === '/settings' && init.method === 'PATCH' && !session) return denied();
    if (init.method !== 'POST') return reply({}, 405);
    const data = JSON.parse(String(init.body ?? '{}'));
    switch (path) {
      case '/setup/totp':
        return data.token === 'valid' && !completed ? reply({ secret: seed, provisioning_uri: 'otpauth://totp/Test?secret=' + seed }) : denied();
      case '/setup/complete':
        if (data.username !== credentials.username || data.password !== credentials.password || data.token !== 'valid' || data.totp_code !== '123456') return denied();
        completed = true;
        return reply({ recovery_codes: [recovery] });
      case '/auth/login':
        return data.username === credentials.username && data.password === credentials.password ? reply({ pending_id: challenge }) : denied();
      case '/auth/totp':
      case '/auth/recovery':
        if (data.pending_id !== challenge || data.code !== (path.endsWith('totp') ? '123456' : recovery)) return denied();
        session = true;
        return reply({ csrf_token: csrf });
      case '/auth/logout':
        if (!session) return denied();
        if (new Headers(init.headers).get('X-CSRF-Token') !== csrf) return reply({}, 403);
        session = false;
        return new Response(null, { status: 204 });
      default:
        return reply({}, 404);
    }
  });
  return { expire: () => { session = false; } };
}

function Location() {
  const { pathname, search, hash } = useLocation();
  return <output aria-label="location">{pathname + search + hash}</output>;
}

function mount(path: string) {
  render(<MemoryRouter initialEntries={[path]}><App /><Location /></MemoryRouter>);
  return userEvent.setup();
}

afterEach(() => vi.unstubAllGlobals());

test('pending setup completion keeps the recovery-code recipient mounted', async () => {
  server();
  const respond = globalThis.fetch;
  let release!: () => void;
  const held = new Promise<void>(resolve => { release = resolve; });
  vi.stubGlobal('fetch', async (url: string, init: RequestInit) => {
    const committed = await respond(url, init);
    if (url.endsWith('/setup/complete')) await held;
    return committed;
  });
  const user = mount('/admin/setup');
  await user.type(await screen.findByLabelText('初始化令牌'), 'valid');
  await user.click(screen.getByRole('button', { name: '验证令牌' }));
  await user.type(await screen.findByLabelText('用户名'), credentials.username);
  await user.type(screen.getByLabelText('管理员密码'), credentials.password);
  await user.type(screen.getByLabelText('验证码'), '123456');
  await user.click(screen.getByRole('button', { name: '完成初始化' }));
  const exit = screen.queryByRole('button', { name: '返回登录' }) ?? screen.getByRole('link', { name: '返回登录' });
  await user.click(exit);
  release();
  expect(await screen.findByText(recovery)).toBeVisible();
  expect(exit).toBeDisabled();
});

test.each(['invalid_csrf', 'workspace_denied'])('logout rejection %s refreshes only a stale token, without replay', async code => {
  let probes = 0;
  let attempts = 0;
  vi.stubGlobal('fetch', async (url: string, init: RequestInit) => {
    if (url.endsWith('/auth/session')) {
      probes++;
      return Response.json({ csrf_token: probes === 1 ? 'old' : 'current' });
    }
    attempts++;
    if (new Headers(init.headers).get('X-CSRF-Token') === 'current') return new Response(null, { status: 204 });
    return Response.json({ error: { code, message: 'private-upstream-text', request_id: 'id' } }, { status: 403 });
  });
  const user = mount('/admin');
  const logout = await screen.findByRole('button', { name: '退出登录' });
  await user.click(logout);
  const alert = await screen.findByRole('alert');
  expect(probes).toBe(code === 'invalid_csrf' ? 2 : 1);
  expect(attempts).toBe(1);
  expect(alert).not.toHaveTextContent('private-upstream-text');
  if (code === 'invalid_csrf') {
    expect(alert).toHaveTextContent('会话已更新');
    await user.click(logout);
    expect(await screen.findByLabelText('管理员密码')).toBeVisible();
    expect(probes).toBe(2);
    expect(attempts).toBe(2);
  }
});

test('a newly mounted destination reads only its own draft on its first render', async () => {
  server(true);
  function Form() {
    const { safeDraft, rememberDraft } = useAuth();
    const [initial] = useState(() => safeDraft?.retentionDays ?? 'empty');
    return <>
      <output aria-label="initial">{initial}</output>
      <button onClick={() => rememberDraft({ confirmationOpen: true, retentionDays: 17 })}>暂存</button>
      <Link to="/admin/keys">密钥</Link><Link to="/ADMIN/SETTINGS/?tab=retention">设置</Link>
    </>;
  }
  render(<MantineProvider><MemoryRouter initialEntries={['/admin/settings']}><QueryClientProvider client={new QueryClient()}>
    <AuthProvider><Routes><Route element={<RequireAdmin />}>
      <Route path="/admin/settings" element={<Form key="settings" />} />
      <Route path="/admin/keys" element={<Form key="keys" />} />
    </Route></Routes></AuthProvider>
  </QueryClientProvider></MemoryRouter></MantineProvider>);
  const user = userEvent.setup();
  await user.click(await screen.findByRole('button', { name: '暂存' }));
  await user.click(screen.getByRole('link', { name: '密钥' }));
  expect(screen.getByLabelText('initial')).toHaveTextContent('empty');
  await user.click(screen.getByRole('link', { name: '设置' }));
  expect(screen.getByLabelText('initial')).toHaveTextContent('17');
});

test('invalid or expired bootstrap credentials clear the token and show a fixed error outside the shell', async () => {
  server();
  const user = mount('/admin/setup');
  const token = await screen.findByLabelText('初始化令牌');
  await user.type(token, 'expired');
  await user.click(screen.getByRole('button', { name: '验证令牌' }));
  expect(await screen.findByRole('alert')).toHaveTextContent('令牌无效或已过期');
  expect(screen.getByLabelText('初始化令牌')).toHaveValue('');
  expect(screen.queryByText('unsafe upstream detail')).toBeNull();
  expect(screen.queryByRole('navigation')).toBeNull();
});

test('enrollment requires a QR confirmation and explicit acknowledgement before recovery codes disappear', async () => {
  server();
  const user = mount('/admin/setup');
  await user.type(await screen.findByLabelText('初始化令牌'), 'valid');
  await user.click(screen.getByRole('button', { name: '验证令牌' }));
  expect(await screen.findByRole('img', { name: 'TOTP 注册二维码' })).toBeVisible();
  const pwd = screen.getByLabelText('管理员密码');
  expect(pwd).toHaveAttribute('autocomplete', 'new-password');
  await user.type(screen.getByLabelText('用户名'), credentials.username);
  await user.type(pwd, credentials.password);
  await user.type(screen.getByLabelText('验证码'), '123456');
  await user.click(screen.getByRole('button', { name: '完成初始化' }));
  expect(await screen.findByText(recovery)).toBeVisible();
  expect(screen.getByRole('button', { name: '下载恢复码' })).toBeEnabled();
  const proceed = screen.getByRole('button', { name: '前往登录' });
  expect(proceed).toBeDisabled();
  await user.click(screen.getByRole('checkbox', { name: '我已保存恢复码' }));
  await user.click(proceed);
  expect(await screen.findByLabelText('管理员密码')).toHaveValue('');
  expect(screen.queryByText(recovery)).toBeNull();
  expect(screen.getByLabelText('location')).toHaveTextContent('/admin/login');
});

test('same-page history navigation clears pending TOTP enrollment', async () => {
  server();
  const user = userEvent.setup();
  render(<MemoryRouter initialEntries={['/admin/setup']}><App /><Link to="/admin/setup#top">返回顶部</Link></MemoryRouter>);
  await user.type(await screen.findByLabelText('初始化令牌'), 'valid');
  await user.click(screen.getByRole('button', { name: '验证令牌' }));
  expect(await screen.findByRole('img', { name: 'TOTP 注册二维码' })).toBeVisible();
  await user.click(screen.getByRole('link', { name: '返回顶部' }));
  expect(await screen.findByLabelText('初始化令牌')).toHaveValue('');
  expect(screen.queryByRole('img', { name: 'TOTP 注册二维码' })).toBeNull();
});

test('password inputs remain clear while a rejected login is in flight', async () => {
  let rejectLogin!: () => void;
  const response = new Promise<Response>(resolve => { rejectLogin = () => resolve(Response.json({}, { status: 401 })); });
  vi.stubGlobal('fetch', (url: string) => url.endsWith('/auth/login') ? response : Promise.resolve(Response.json({}, { status: 401 })));
  const user = mount('/admin/login');
  await user.type(await screen.findByLabelText('用户名'), credentials.username);
  const password = screen.getByLabelText('管理员密码');
  await user.type(password, credentials.password);
  await user.click(screen.getByRole('button', { name: '继续' }));
  await user.type(screen.getByLabelText('管理员密码'), 'new-secret');
  rejectLogin();
  expect(await screen.findByRole('alert')).toHaveTextContent('用户名或密码有误');
  expect(screen.getByLabelText('管理员密码')).toHaveValue('');
});

test.each(['totp', 'recovery'])('password and %s factor grant access, and logout uses session CSRF', async factor => {
  server();
  const user = mount('/admin/settings');
  const name = await screen.findByLabelText('用户名');
  expect(name).toHaveAttribute('autocomplete', 'username');
  const password = screen.getByLabelText('管理员密码');
  expect(password).toHaveAttribute('autocomplete', 'current-password');
  await user.type(name, credentials.username);
  await user.type(password, credentials.password);
  await user.click(screen.getByRole('button', { name: '继续' }));
  const otp = await screen.findByLabelText('验证码');
  expect(otp).toHaveAttribute('autocomplete', 'one-time-code');
  expect(screen.queryByLabelText('管理员密码')).toBeNull();
  if (factor === 'recovery') await user.click(screen.getByRole('button', { name: '使用恢复码' }));
  await user.type(screen.getByLabelText(factor === 'recovery' ? '恢复码' : '验证码'), factor === 'recovery' ? recovery : '123456');
  await user.click(screen.getByRole('button', { name: '登录' }));
  expect(await screen.findByRole('heading', { name: '系统设置' })).toBeVisible();
  await user.click(screen.getByRole('button', { name: '退出登录' }));
  expect(await screen.findByLabelText('管理员密码')).toHaveValue('');
  expect(screen.getByLabelText('location')).toHaveTextContent('/admin/login');
  expect(JSON.stringify([localStorage, sessionStorage])).toBe('[{},{}]');
});

test('a restored session that expires mid-mutation clears the protected UI and returns to login', async () => {
  const backend = server(true);
  const user = mount('/admin/keys');
  expect(await screen.findByRole('heading', { name: 'API Key' })).toBeVisible();
  backend.expire();
  await user.click(screen.getByRole('button', { name: '退出登录' }));
  expect(await screen.findByLabelText('管理员密码')).toHaveValue('');
  expect(screen.getByRole('alert')).toHaveTextContent('会话已过期');
  expect(screen.queryByRole('navigation')).toBeNull();
  expect(screen.getByLabelText('location')).toHaveTextContent('/admin/login');
});

test('a rejected single-use challenge clears factor and password and requires a new password stage', async () => {
  server();
  const user = mount('/admin/login');
  await user.type(await screen.findByLabelText('用户名'), credentials.username);
  await user.type(screen.getByLabelText('管理员密码'), credentials.password);
  await user.click(screen.getByRole('button', { name: '继续' }));
  await user.type(await screen.findByLabelText('验证码'), '000000');
  await user.click(screen.getByRole('button', { name: '登录' }));
  expect(await screen.findByLabelText('管理员密码')).toHaveValue('');
  expect(screen.queryByLabelText('验证码')).toBeNull();
  expect(screen.getByRole('alert')).toHaveTextContent('请重新登录');
});

test('an expired settings mutation retains only allowlisted draft fields through reauthentication', async () => {
  const backend = server(true);
  const cache = new QueryClient();
  function SettingsForm() {
    const { api, rememberDraft, safeDraft } = useAuth();
    return <form onSubmit={event => {
      event.preventDefault();
      const values = new FormData(event.currentTarget);
      const draft = { confirmationOpen: true, retentionDays: Number(values.get('days')), secret: values.get('private') };
      rememberDraft(draft);
      void api.request('/settings', { method: 'PATCH', body: { retention_days: draft.retentionDays } }).catch(() => {});
    }}>
      <input aria-label="days" name="days" type="number" />
      <input aria-label="private" name="private" type="password" />
      <button>保存</button>
      <output aria-label="resume">{JSON.stringify(safeDraft)}</output>
    </form>;
  }
  render(<MantineProvider><MemoryRouter initialEntries={['/admin/settings']}><QueryClientProvider client={cache}>
    <AuthProvider><Routes>
      <Route element={<RequireAdmin />}><Route path="/admin/settings" element={<SettingsForm />} /></Route>
      <Route element={<GuestOnly />}><Route path="/admin/login" element={<LoginPage />} /></Route>
    </Routes></AuthProvider>
  </QueryClientProvider></MemoryRouter></MantineProvider>);
  const user = userEvent.setup();
  await user.type(await screen.findByLabelText('days'), '17');
  await user.type(screen.getByLabelText('private'), 'private-input');
  cache.setQueryData(['protected'], { privateRecord: 1 });
  backend.expire();
  await user.click(screen.getByRole('button', { name: '保存' }));
  await user.type(await screen.findByLabelText('用户名'), credentials.username);
  expect(cache.getQueryCache().getAll()).toHaveLength(0);
  await user.type(screen.getByLabelText('管理员密码'), credentials.password);
  await user.click(screen.getByRole('button', { name: '继续' }));
  await user.type(await screen.findByLabelText('验证码'), '123456');
  await user.click(screen.getByRole('button', { name: '登录' }));
  const recovered = await screen.findByLabelText('resume');
  expect(JSON.parse(recovered.textContent!)).toEqual({ confirmationOpen: true, retentionDays: 17 });
  expect(screen.getByLabelText('private')).toHaveValue('');
  expect(cache.getQueryCache().getAll()).toHaveLength(0);
  expect(cache.getMutationCache().getAll()).toHaveLength(0);
});
