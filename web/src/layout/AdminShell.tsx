import {
  ActionIcon, Alert, AppShell, Box, Burger, Container, Drawer, Flex, Group, NativeSelect, NavLink,
  Stack, Text, ThemeIcon, useMantineColorScheme, useMantineTheme,
  type MantineColorScheme,
} from '@mantine/core';
import { useDisclosure, useMediaQuery } from '@mantine/hooks';
import { IconCircuitChangeover, IconDeviceDesktop, IconLogout } from '@tabler/icons-react';
import { useState } from 'react';
import { NavLink as RouterLink, Outlet } from 'react-router';
import { navigation } from './navigation';
import { useAuth } from '../auth/AuthProvider';
import { errorMessage } from '../api/client';

export function ColorSchemeController() {
  const { colorScheme, setColorScheme } = useMantineColorScheme();
  return (
    <NativeSelect
      aria-label="外观" size="sm" w={118}
      leftSection={<IconDeviceDesktop size={16} aria-hidden />}
      value={colorScheme}
      onChange={event => setColorScheme(event.currentTarget.value as MantineColorScheme)}
      data={[
        { value: 'auto', label: '跟随系统' },
        { value: 'light', label: '亮色' },
        { value: 'dark', label: '暗色' },
      ]}
    />
  );
}

function Navigation({ onNavigate }: { onNavigate?: () => void }) {
  return (
    <Stack component="nav" aria-label="主导航" gap="xl">
      {navigation.map(group => (
        <Stack gap={4} key={group.label}>
          <Text size="xs" fw={600} c="dimmed" px="sm" mb={4}>{group.label}</Text>
          {group.destinations.map(({ path, label, icon: Icon }) => (
            <NavLink
              key={path} component={RouterLink} end to={path} label={label}
              leftSection={<Icon size={19} stroke={1.6} aria-hidden />}
              onClick={onNavigate} py="xs" bdrs="md"
            />
          ))}
        </Stack>
      ))}
    </Stack>
  );
}

// Keep drawer state local so resizing to desktop dismisses the modal and focus trap.
function MobileNavigation() {
  const [opened, { open, close }] = useDisclosure(false);
  return (
    <>
      <Burger size="sm" aria-label="打开导航" aria-haspopup="dialog" aria-expanded={opened} onClick={open} />
      <Drawer
        opened={opened} onClose={close} title="主导航" size="min(19rem, 88vw)"
        closeButtonProps={{ 'aria-label': '关闭导航' }}
      >
        <Navigation onNavigate={close} />
      </Drawer>
    </>
  );
}

export function AdminShell() {
  const { logout } = useAuth();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const theme = useMantineTheme();
  const desktop = useMediaQuery(`(min-width: ${theme.breakpoints.md})`, true, { getInitialValueInEffect: false });
  return (
    <AppShell
      header={{ height: 68 }} navbar={{ width: 232, breakpoint: 'md', collapsed: { mobile: true } }}
      padding={{ base: 'md', sm: 'xl' }}
    >
      <AppShell.Header>
        <Flex h="100%" align="center" justify="space-between" gap="xs" px={{ base: 'sm', sm: 'xl' }}>
          <Group wrap="nowrap" gap="xs" miw={0}>
            {!desktop && <MobileNavigation />}
            <ThemeIcon size={34} radius="md"><IconCircuitChangeover size={23} aria-hidden /></ThemeIcon>
            <Text fw={700} size="lg" truncate>AntigravityProxy</Text>
          </Group>
          <Group gap="xs" wrap="nowrap">
            <ColorSchemeController />
            <ActionIcon aria-label="退出登录" title="退出登录" variant="subtle" size="lg" loading={busy}
              onClick={async () => {
                setBusy(true);
                setError('');
                try { await logout(); }
                catch (reason) { setError(errorMessage(reason, '会话已过期。')); }
                finally { setBusy(false); }
              }}>
              <IconLogout size={20} aria-hidden />
            </ActionIcon>
          </Group>
        </Flex>
      </AppShell.Header>
      {desktop && (
        <AppShell.Navbar component="aside" p="md" style={{ overflowY: 'auto' }}>
          <Navigation />
        </AppShell.Navbar>
      )}
      <AppShell.Main bg="light-dark(var(--mantine-color-gray-0), var(--mantine-color-dark-8))">
        <Container size="lg" px={0} py={{ base: 'md', sm: 'xl' }}>
          {error && <Alert role="alert" color="red" mb="md">{error}</Alert>}
          <Box miw={0} style={{ overflowWrap: 'anywhere' }}><Outlet /></Box>
        </Container>
      </AppShell.Main>
    </AppShell>
  );
}
