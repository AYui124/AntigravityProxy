import { createTheme, localStorageColorSchemeManager } from '@mantine/core';

export const theme = createTheme({
  primaryColor: 'teal',
  primaryShade: { light: 8, dark: 4 },
  defaultRadius: 'md',
  fontFamily: 'Inter, "Segoe UI", "Microsoft YaHei", sans-serif',
  respectReducedMotion: true,
});

export const schemeManager = localStorageColorSchemeManager({ key: 'antigravity-admin-appearance' });
