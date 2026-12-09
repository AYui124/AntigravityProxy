import { expect, test } from '@playwright/test';
import { withAdminServer } from './admin-server';

test.use({ ignoreHTTPSErrors: true });

for (const width of [390, 1440]) {
  test('managed proxy settings on real API at ' + width + 'px', async ({ page, context }, testInfo) => {
    test.setTimeout(75_000);
    await page.setViewportSize({ width, height: 860 });
    await withAdminServer(context, 'managed-proxy', async url => {
      await page.goto(url + '/admin/settings');
      const panel = page.getByRole('region', { name: '受管代理' });
      await expect(panel).toContainText('已停用');
      const host = ['a'.repeat(62), 'b'.repeat(63), 'c'.repeat(63), 'example'].join('.');
      await panel.getByLabel('上游主机').fill(host);
      await panel.getByLabel('上游端口').fill('1080');
      await panel.getByRole('button', { name: '保存代理配置' }).click();
      await expect(panel.getByText(host, { exact: false }).first()).toBeVisible();
      const password = panel.getByLabel('代理密码');
      await password.fill('ephemeral-browser-fixture');
      await panel.getByRole('button', { name: '设置密码', exact: true }).click();
      await expect(panel.getByText('已设置密码', { exact: true })).toBeVisible();
      await expect(password).toHaveValue('');
      await panel.getByRole('button', { name: '仅测试上游' }).click();
      await expect(panel).toContainText('上游连接成功');
      await expect(panel).toContainText('已停用');
      const enable = panel.getByRole('button', { name: '启用并验证' });
      await enable.focus();
      await page.keyboard.press('Enter');
      const dialog = page.getByRole('dialog');
      await expect(dialog).toContainText('整机默认路由');
      await expect(dialog).toContainText('其他应用');
      await page.keyboard.press('Escape');
      await expect(dialog).toHaveCount(0);
      await expect(enable).toBeFocused();
      await page.keyboard.press('Enter');
      await dialog.getByRole('button', { name: '确认启用' }).focus();
      await page.keyboard.press('Enter');
      await expect(panel).toContainText('已暂停');
      await expect(panel).toContainText('proxy_google_probe_failed');
      for (const mode of ['dark', 'light', 'auto']) {
        await page.emulateMedia({ colorScheme: 'dark' });
        await page.getByRole('combobox', { name: '外观' }).selectOption(mode);
        await expect(page.locator('html')).toHaveAttribute('data-mantine-color-scheme', mode === 'light' ? 'light' : 'dark');
        expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(width);
      }
      await page.screenshot({ path: testInfo.outputPath('managed-proxy-' + width + '.png'), fullPage: true });
      const retry = panel.getByRole('button', { name: '立即重试' });
      await retry.focus();
      await page.keyboard.press('Enter');
      await expect(panel).toContainText('网络就绪');
      await page.goto(url + '/admin/agy');
      await expect(page.getByRole('region', { name: '受管代理状态' })).toContainText('网络就绪');
      await page.getByRole('link', { name: '代理设置' }).click();
      await expect(panel.getByRole('heading', { name: '受管代理', exact: true })).toBeInViewport();
      await panel.getByRole('button', { name: '停用代理' }).click();
      await expect(panel).toContainText('已停用');
      await panel.getByRole('button', { name: '清除密码' }).click();
      await expect(panel.getByText('未设置密码', { exact: true })).toBeVisible();
      expect(await page.evaluate(() => JSON.stringify([localStorage, sessionStorage, history.state, location.href]))).not.toContain('ephemeral-browser-fixture');
    });
  });
}
