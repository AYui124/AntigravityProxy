import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router';
import { afterEach, expect, test, vi } from 'vitest';
import { App } from '../app/App';
import { setMedia } from '../test/setup';

afterEach(() => vi.unstubAllGlobals());

async function mount(path = '/admin') {
  vi.stubGlobal('fetch', async (url: string) => url === '/admin/api/auth/session'
    ? Response.json({ csrf_token: 'shell-fixture' }) : new Response(null, { status: 404 }));
  const view = render(<MemoryRouter initialEntries={[path]}><App /></MemoryRouter>);
  await screen.findByRole('main');
  return view;
}

test('sidebar marks the deep-linked page current and supports Enter navigation', async () => {
  const user = userEvent.setup();
  await mount('/admin/settings');
  const navigation = within(screen.getByRole('navigation', { name: '主导航' }));
  expect(navigation.getByRole('link', { name: '系统设置' })).toHaveAttribute('aria-current', 'page');
  const overview = navigation.getByRole('link', { name: '总览' });
  overview.focus();
  await user.keyboard('{Enter}');
  expect(overview).toHaveAttribute('aria-current', 'page');
  expect(screen.getByRole('heading', { name: '总览', level: 1 })).toBeVisible();
});

test('narrow-screen keyboard navigation opens a drawer and Escape returns focus', async () => {
  setMedia(390);
  const user = userEvent.setup();
  await mount();
  const trigger = screen.getByRole('button', { name: '打开导航' });
  trigger.focus();
  await user.keyboard('{Enter}');
  const drawer = await screen.findByRole('dialog', { name: '主导航' });
  expect(within(drawer).getByRole('link', { name: '系统设置' })).toBeVisible();
  await user.keyboard('{Escape}');
  await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
  await waitFor(() => expect(trigger).toHaveFocus());
});

test('choosing a drawer destination closes navigation and displays that page', async () => {
  setMedia(768);
  const user = userEvent.setup();
  await mount();
  await user.click(screen.getByRole('button', { name: '打开导航' }));
  const drawer = await screen.findByRole('dialog');
  await user.click(within(drawer).getByRole('link', { name: '系统设置' }));
  await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
  expect(screen.getByRole('heading', { level: 1, name: '系统设置' })).toBeVisible();
});

test.each([
  ['light', true, 'light'], ['dark', false, 'dark'], ['auto', true, 'dark'],
] as const)('restores and applies the %s theme after a fresh mount', async (mode, osDark, applied) => {
  setMedia(1440, osDark);
  const user = userEvent.setup();
  const view = await mount();
  const appearance = screen.getByRole('combobox', { name: '外观' });
  await user.selectOptions(appearance, mode === 'light' ? 'dark' : 'light');
  await user.selectOptions(appearance, mode);
  view.unmount();
  await mount();
  expect(screen.getByRole('combobox', { name: '外观' })).toHaveValue(mode);
  expect(document.documentElement).toHaveAttribute('data-mantine-color-scheme', applied);
});
