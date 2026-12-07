import { expect, test } from '@playwright/test';
import { execFileSync, spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { existsSync } from 'node:fs';
import path from 'node:path';
import { createInterface } from 'node:readline';

const venv = path.resolve('..', '.venv', process.platform === 'win32' ? 'Scripts/python.exe' : 'bin/python');
const python = existsSync(venv) ? venv : 'python';

function otp(seed: string, offset: number) {
  // Feed the seed through stdin to the same local OTP library used by operators.
  return execFileSync(python, ['-c', 'import pyotp,sys,time; print(pyotp.TOTP(sys.stdin.readline().strip()).at(time.time()+int(sys.argv[1])))', String(offset)], {
    input: seed, encoding: 'utf8', windowsHide: true,
  }).trim();
}

test('real backend enrollment, recovery download, login, reload, logout and lost session', async ({ page, context }) => {
  test.setTimeout(60_000);
  await page.setViewportSize({ width: 390, height: 844 });
  const server = spawn(python, ['e2e/auth_server.py'], { windowsHide: true, stdio: ['pipe', 'pipe', 'inherit'] });
  const exit = once(server, 'exit');
  const lines = createInterface({ input: server.stdout });
  const token = randomBytes(24).toString('base64url');
  const password = randomBytes(24).toString('base64url');
  server.stdin.write(token + '\n');
  try {
    const [port] = await Promise.race([once(lines, 'line'), exit.then(() => { throw new Error('Test server exited'); })]);
    const origin = 'http://127.0.0.1:' + Number(port);
    await page.goto(origin + '/admin/settings');
    await expect(page).toHaveURL(origin + '/admin/login');
    for (const width of [1440, 768, 390]) {
      await page.setViewportSize({ width, height: 844 });
      await expect(page.getByLabel('管理员密码')).toBeInViewport();
      await expect(page.getByRole('button', { name: '继续' })).toBeInViewport();
      expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(width);
    }
    await page.getByRole('link', { name: '首次初始化' }).click();
    await page.getByLabel('初始化令牌').fill('invalid');
    await page.getByRole('button', { name: '验证令牌' }).click();
    await expect(page.getByRole('alert')).toContainText('令牌无效或已过期');
    await page.getByLabel('初始化令牌').fill(token);
    await page.getByRole('button', { name: '验证令牌' }).click();
    await expect(page.getByRole('img', { name: 'TOTP 注册二维码' })).toBeVisible();
    await page.getByText('手动输入设置密钥').click();
    const seed = await page.locator('details code').innerText();
    await page.getByLabel('用户名').fill('operator');
    await page.getByLabel('管理员密码').fill(password);
    await page.getByLabel('验证码').fill(otp(seed, 0));
    await page.getByRole('button', { name: '完成初始化' }).click();
    const codes = page.getByRole('listitem');
    await expect(codes).toHaveCount(10);
    const firstCode = await codes.first().innerText();
    const download = page.waitForEvent('download');
    await page.getByRole('button', { name: '下载恢复码' }).click();
    const file = await download;
    expect(file.suggestedFilename()).toBe('antigravity-recovery-codes.txt');
    const stream = await file.createReadStream();
    const chunks: Buffer[] = [];
    for await (const chunk of stream!) chunks.push(chunk);
    const downloaded = Buffer.concat(chunks).toString('utf8').trim().split('\n');
    expect(downloaded.length).toBe(10);
    expect(downloaded[0] === firstCode).toBe(true);
    await expect(page.getByRole('button', { name: '前往登录' })).toBeDisabled();
    await page.getByLabel('我已保存恢复码').check();
    await page.getByRole('button', { name: '前往登录' }).click();
    await page.goBack();
    await expect(page.getByRole('listitem')).toHaveCount(0);
    await page.goto(origin + '/admin/settings');

    async function loginPassword() {
      await page.getByLabel('用户名').fill('operator');
      await page.getByLabel('管理员密码').fill(password);
      await page.getByRole('button', { name: '继续' }).click();
    }
    await loginPassword();
    await page.getByLabel('验证码').fill(otp(seed, 30));
    await page.getByRole('button', { name: '登录', exact: true }).click();
    await expect(page).toHaveURL(origin + '/admin/settings');
    await page.reload();
    await expect(page.getByRole('heading', { name: '系统设置' })).toBeVisible();
    const cookie = (await context.cookies()).find(entry => entry.name === '__Host-admin_session');
    expect(cookie?.httpOnly && cookie.secure && cookie.sameSite === 'Strict').toBe(true);
    const otherTab = await context.newPage();
    await otherTab.goto(origin + '/admin');
    const otherLogout = otherTab.getByRole('button', { name: '退出登录' });
    await expect(otherLogout).toBeVisible();
    await page.getByRole('button', { name: '退出登录' }).click();
    await expect(page).toHaveURL(origin + '/admin/login');
    await loginPassword();
    await page.getByRole('button', { name: '使用恢复码' }).click();
    await page.getByLabel('恢复码', { exact: true }).fill(firstCode);
    await page.getByRole('button', { name: '登录', exact: true }).click();
    await expect(page.getByRole('heading', { name: '总览' })).toBeVisible();
    // The cookie is shared, while the CSRF token in the other tab belongs
    // to the previous session. Only the operator's second click may revoke it.
    const rejected = otherTab.waitForResponse(response => response.url() === origin + '/admin/api/auth/logout');
    await otherLogout.click();
    expect((await rejected).status()).toBe(403);
    await expect(otherTab.getByRole('alert')).toContainText('会话已更新');
    await expect(otherTab).toHaveURL(origin + '/admin');
    await otherLogout.click();
    await expect(otherTab).toHaveURL(origin + '/admin/login');
    await page.getByRole('button', { name: '退出登录' }).click();
    await expect(page).toHaveURL(origin + '/admin/login');
    await expect(page.getByLabel('管理员密码')).toHaveValue('');
    const state = await page.evaluate(() => ({
      storage: [Object.keys(localStorage), Object.keys(sessionStorage)], scroll: document.documentElement.scrollWidth,
    }));
    expect(state.storage).toEqual([[], []]);
    expect(state.scroll).toBeLessThanOrEqual(390);
  } finally {
    lines.close();
    server.stdin.end();
    await exit;
  }
});
