import { createTheme, localStorageColorSchemeManager, type CSSVariablesResolver } from '@mantine/core';

export const theme = createTheme({
  primaryColor: 'teal',
  primaryShade: { light: 8, dark: 4 },
  defaultRadius: 'md',
  fontFamily: 'Inter, "Segoe UI", "Microsoft YaHei", sans-serif',
  respectReducedMotion: true,
});

export const schemeManager = localStorageColorSchemeManager({ key: 'antigravity-admin-appearance' });

export const cssVariablesResolver: CSSVariablesResolver = () => ({
  variables: {},
  light: { '--mantine-color-dimmed': 'var(--mantine-color-gray-7)' },
  dark: {},
});
