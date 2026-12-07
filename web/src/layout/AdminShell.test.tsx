import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router';
import { expect, test } from 'vitest';
import { App } from '../app/App';
import { setMedia } from '../test/setup';

function mount(path = '/admin') {
  return render(<MemoryRouter initialEntries={[path]}><App /></MemoryRouter>);
}

test('sidebar marks the deep-linked page current and supports Enter navigation', async () => {
  const user = userEvent.setup();
  mount('/admin/settings');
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
  mount();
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
  mount();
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
  const view = mount();
  const appearance = screen.getByRole('combobox', { name: '外观' });
  await user.selectOptions(appearance, mode === 'light' ? 'dark' : 'light');
  await user.selectOptions(appearance, mode);
  view.unmount();
  mount();
  expect(screen.getByRole('combobox', { name: '外观' })).toHaveValue(mode);
  expect(document.documentElement).toHaveAttribute('data-mantine-color-scheme', applied);
});
