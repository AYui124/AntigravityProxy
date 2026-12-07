import { expect, test } from '@playwright/test';
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { existsSync } from 'node:fs';
import path from 'node:path';
import { createInterface } from 'node:readline';

test.use({ ignoreHTTPSErrors: true });

test('confirmed lifecycle, one-time account login and settings over real HTTPS and WSS', async ({ context, page }, testInfo) => {
  test.setTimeout(90_000);
  const venv = path.resolve('..', '.venv', process.platform === 'win32' ? 'Scripts/python.exe' : 'bin/python');
  const server = spawn(existsSync(venv) ? venv : 'python', ['e2e/auth_server.py', '--agy-fixture'], { windowsHide: true, stdio: ['pipe', 'pipe', 'inherit'] });
  const exit = once(server, 'exit');
  const lines = createInterface({ input: server.stdout });
  const token = randomBytes(24).toString('hex');
  server.stdin.write(token + '\n');
  try {
    const [port] = await Promise.race([once(lines, 'line'), exit.then(() => { throw new Error('Fixture stopped'); })]);
    const url = 'https://127.0.0.1:' + Number(port);
    await context.addCookies([{ name: '__Host-admin_session', value: token, url, secure: true, httpOnly: true, sameSite: 'Strict' }]);
    await page.goto(url + '/admin/agy');
    await page.getByRole('button', { name: '安装 agy' }).click();
    await page.getByRole('button', { name: '确认安装', exact: true }).click();
    await expect(page.getByText('正在安装', { exact: true })).toBeVisible();
    await expect(page.getByText('1.2.3')).toBeVisible();
    await page.getByRole('button', { name: '更新 agy' }).click();
    await page.getByRole('button', { name: '确认更新', exact: true }).click();
    await expect(page.getByText('更新失败')).toBeVisible();
    await expect(page.getByText('需要重新登录')).toBeVisible();
    await page.getByRole('button', { name: '登录上游账号' }).click();
    await expect(page.getByRole('link', { name: '前往 Google 授权' })).toHaveAttribute('href', /^https:\/\/accounts\.google\.com\/o\/oauth2\/auth\?/);
    await page.getByLabel('一次性授权码').fill('discard-on-close');
    await page.getByRole('button', { name: '关闭登录终端' }).click();
    await expect(page.getByLabel('一次性授权码')).toHaveCount(0);
    await page.getByRole('button', { name: '登录上游账号' }).click();
    await expect(page.getByLabel('一次性授权码')).toHaveValue('');
    await page.getByLabel('一次性授权码').fill('fixture-authorization');
    await page.getByRole('button', { name: '提交授权码' }).click();
    await expect(page.getByLabel('一次性授权码')).toHaveCount(0);
    await expect(page.getByText('额度耗尽，已暂停新任务')).toBeVisible();
    await page.getByRole('button', { name: '刷新诊断' }).click();
    await expect(page.getByText('额度已恢复，可接受新任务')).toBeVisible();
    for (const width of [390, 768, 1440]) {
      await page.setViewportSize({ width, height: 844 });
      const refresh = page.getByRole('button', { name: '刷新诊断' });
      await refresh.scrollIntoViewIfNeeded();
      await expect(refresh).toBeInViewport();
      await refresh.click({ trial: true });
      await page.evaluate(() => window.scrollTo(0, 0));
      await page.screenshot({ path: testInfo.outputPath('agy-' + width + '.png'), fullPage: true });
      expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(width);
    }
    await page.goto(url + '/admin/settings');
    for (const width of [390, 768, 1440]) {
      await page.setViewportSize({ width, height: 844 });
      const save = page.getByRole('button', { name: '保存设置' });
      await save.scrollIntoViewIfNeeded();
      await expect(save).toBeInViewport();
      await save.click({ trial: true });
      await page.evaluate(() => window.scrollTo(0, 0));
      await page.screenshot({ path: testInfo.outputPath('settings-' + width + '.png'), fullPage: true });
      expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(width);
    }
    const proxies = page.getByLabel('可信反向代理 CIDR');
    const original = '10.0.0.0/255.0.0.0\nfe80::1%eth0/128';
    const edited = '10.0.0.0/255.0.0.0\nfe80::1%eth1/128';
    await proxies.fill(original);
    await page.getByLabel('数据保留天数').fill('41');
    await page.getByRole('button', { name: '保存设置' }).click();
    await expect(page.getByText(/设置已保存/)).toBeVisible();
    await page.reload();
    await expect(page.getByLabel('数据保留天数')).toHaveValue('41');
    await expect(proxies).toHaveValue(original);
    await proxies.fill(edited);
    await page.getByRole('button', { name: '保存设置' }).click();
    await expect(page.getByText(/设置已保存/)).toBeVisible();
    await page.reload();
    await expect(proxies).toHaveValue(edited);
    await proxies.fill('invalid-network');
    await page.getByRole('button', { name: '保存设置' }).click();
    await expect(page.getByText('设置无效，请核对数值和 CIDR 网络边界。')).toBeVisible();
    await page.reload();
    await expect(proxies).toHaveValue(edited);
    await page.getByLabel('日志级别').selectOption('WARNING');
    await page.getByRole('button', { name: '保存设置' }).click();
    await expect(page.getByText(/设置已保存/)).toBeVisible();
    await page.reload();
    await expect(page.getByLabel('日志级别')).toHaveValue('WARNING');
    await expect(proxies).toHaveValue(edited);
    expect(await page.evaluate(() => JSON.stringify([localStorage, sessionStorage, history.state, location.href]))).not.toContain('fixture-authorization');

    await page.goto(url + '/admin/agy');
    await page.getByRole('button', { name: '登录上游账号' }).click();
    await page.getByLabel('一次性授权码').fill('discard-on-revocation');
    const otherTab = await context.newPage();
    await otherTab.goto(url + '/admin');
    await otherTab.getByRole('button', { name: '退出登录' }).click();
    await expect(otherTab).toHaveURL(url + '/admin/login');
    await expect(page).toHaveURL(url + '/admin/login', { timeout: 8_000 });
    await expect(page.getByLabel('管理员密码')).toHaveValue('');
    await expect(page.getByLabel('一次性授权码')).toHaveCount(0);
    await expect(page.getByRole('link', { name: '前往 Google 授权' })).toHaveCount(0);
    expect(await page.evaluate(() => JSON.stringify([localStorage, sessionStorage, history.state, location.href]))).not.toContain('discard-on-revocation');
  } finally {
    lines.close();
    server.stdin.end();
    await exit;
  }
});
