import { expect, test, type Locator, type Page } from '@playwright/test';

test.beforeEach(async ({ page }) => {
  await page.route('**/admin/api/auth/session', route => route.fulfill({ json: { csrf_token: 'shell-fixture' } }));
});

async function expectReachable(control: Locator, width: number) {
  await control.scrollIntoViewIfNeeded();
  const box = await control.boundingBox();
  expect(box).not.toBeNull();
  expect(box!.x).toBeGreaterThanOrEqual(0);
  expect(box!.x + box!.width).toBeLessThanOrEqual(width + 1);
  await control.click({ trial: true });
}

async function expectNoOverflow(page: Page) {
  const dimensions = await page.evaluate(() => ({
    content: document.documentElement.scrollWidth,
    viewport: document.documentElement.clientWidth,
  }));
  expect(dimensions.content).toBeLessThanOrEqual(dimensions.viewport);
}

function relativeLuminance(rgb: string) {
  const channels = /^rgb\((\d+), (\d+), (\d+)\)$/.exec(rgb);
  if (!channels) throw new Error(`Expected opaque sRGB color, received ${rgb}`);
  const [red, green, blue] = channels.slice(1).map(value => {
    const s = Number(value) / 255;
    return s <= 0.04045 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * red + 0.7152 * green + 0.0722 * blue;
}

async function expectReadableText(text: Locator) {
  await expect(text).toBeVisible();
  const { foreground, background } = await text.evaluate(element => {
    for (let surface: Element | null = element; surface; surface = surface.parentElement) {
      const background = getComputedStyle(surface).backgroundColor;
      if (background !== 'rgba(0, 0, 0, 0)') {
        return { foreground: getComputedStyle(element).color, background };
      }
    }
    throw new Error('Text has no painted background');
  });
  const ink = relativeLuminance(foreground);
  const surface = relativeLuminance(background);
  const contrast = (Math.max(ink, surface) + 0.05) / (Math.min(ink, surface) + 0.05);
  expect.soft(contrast, `${foreground} on ${background}`).toBeGreaterThanOrEqual(4.5);
}

test('light theme provides AA text contrast on sidebar, main and card surfaces', async ({ page }) => {
  await page.emulateMedia({ colorScheme: 'light' });
  await page.goto('/admin');
  const nav = page.getByRole('navigation', { name: '主导航' });
  await expectReadableText(nav.getByText('运行', { exact: true }));
  await expectReadableText(page.getByText('查看代理运行记录，管理资源与系统配置。'));
  await nav.getByRole('link', { name: '请求记录' }).click();
  await expectReadableText(page.getByText('此页面尚未接入管理功能。'));
});

for (const width of [390, 768, 1440]) {
  test(`navigation and actions remain reachable at ${width}px`, async ({ page }, testInfo) => {
    await page.setViewportSize({ width, height: 860 });
    await page.goto('/admin');
    const heading = page.getByRole('heading', { level: 1, name: '总览' });
    await expect(heading).toBeVisible();
    await expectNoOverflow(page);
    await page.screenshot({ path: testInfo.outputPath(`shell-${width}.png`) });
    const appearance = page.getByRole('combobox', { name: '外观' });
    await expectReachable(appearance, width);
    // Exercise long, unbroken identifiers in the same container future pages use.
    await heading.evaluate((element) => { element.textContent = 'upstream-model-'.repeat(20); });
    await expectNoOverflow(page);
    for (const link of await page.getByRole('main').getByRole('link').all()) {
      await expectReachable(link, width);
    }

    const trigger = page.getByRole('button', { name: '打开导航' });
    if (width < 992) {
      await expectReachable(trigger, width);
      await trigger.focus();
      await page.keyboard.press('Enter');
      const drawer = page.getByRole('dialog', { name: '主导航' });
      await expect(drawer).toBeVisible();
      await expect.poll(() => drawer.evaluate(el => el.contains(document.activeElement))).toBe(true);
      await page.screenshot({ path: testInfo.outputPath(`drawer-${width}.png`) });
      await page.keyboard.press('Escape');
      await expect(drawer).toBeHidden();
      await expect(trigger).toBeFocused();
      await trigger.click();
    } else {
      await expect(trigger).toBeHidden();
    }

    const nav = page.getByRole('navigation', { name: '主导航' });
    await expect(nav.getByRole('link', { name: '总览' })).toHaveAttribute('aria-current', 'page');
    for (const link of await nav.getByRole('link').all()) await expectReachable(link, width);
    const settings = nav.getByRole('link', { name: '系统设置' });
    await settings.focus();
    await page.keyboard.press('Enter');
    await expect(page).toHaveURL(/\/admin\/settings$/);
    await expect(page.getByRole('heading', { level: 1, name: '系统设置' })).toBeVisible();
    await expect(page.getByRole('dialog')).toBeHidden();
    await expectNoOverflow(page);
  });
}

test('desktop tab order reaches navigation and Enter activates the next destination', async ({ page }) => {
  await page.goto('/admin');
  await expect(page.getByRole('heading', { level: 1 })).toBeVisible();
  const nav = page.getByRole('navigation', { name: '主导航' });
  const overview = nav.getByRole('link', { name: '总览' });
  for (let step = 0; step < 10; step++) {
    await page.keyboard.press('Tab');
    if (await overview.evaluate(el => el === document.activeElement)) break;
  }
  await expect(overview).toBeFocused();
  await page.keyboard.press('Tab');
  await expect(nav.getByRole('link', { name: '请求记录' })).toBeFocused();
  await page.keyboard.press('Enter');
  await expect(page.getByRole('heading', { level: 1, name: '请求记录' })).toBeVisible();
});

test('theme overrides survive reload and system mode responds to OS changes', async ({ page }, testInfo) => {
  await page.emulateMedia({ colorScheme: 'dark' });
  await page.goto('/admin');
  const appearance = page.getByRole('combobox', { name: '外观' });
  const html = page.locator('html');
  await expect(appearance).toHaveValue('auto');
  await expect(html).toHaveAttribute('data-mantine-color-scheme', 'dark');
  await page.screenshot({ path: testInfo.outputPath('shell-dark.png') });
  for (const mode of ['light', 'dark', 'auto']) {
    await appearance.selectOption(mode);
    await page.reload();
    await expect(appearance).toHaveValue(mode);
    await expect(html).toHaveAttribute('data-mantine-color-scheme', mode === 'auto' ? 'dark' : mode);
  }
  await page.emulateMedia({ colorScheme: 'light' });
  await expect(html).toHaveAttribute('data-mantine-color-scheme', 'light');
});
