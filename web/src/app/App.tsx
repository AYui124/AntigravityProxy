import { Button, Grid, Group, MantineProvider, NavLink, Paper, Stack, Text, ThemeIcon, Title } from '@mantine/core';
import { IconChevronRight } from '@tabler/icons-react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { Suspense, useState } from 'react';
import { Link, Navigate, Route, Routes, useLocation } from 'react-router';
import { AdminShell } from '../layout/AdminShell';
import { AuthProvider, GuestOnly, RequireAdmin } from '../auth/AuthProvider';
import { LoginPage } from '../pages/LoginPage';
import { SetupPage } from '../pages/SetupPage';
import { adminHome, authRoutes, navigation, type AdminDestination } from '../layout/navigation';
import { cssVariablesResolver, schemeManager, theme } from './theme';

function Overview() {
  return (
    <Stack gap="xl">
      <Stack gap="xs">
        <Title order={1}>总览</Title>
        <Text c="dimmed">查看代理运行记录，管理资源与系统配置。</Text>
      </Stack>
      <Grid>
        {navigation.map(group => {
          const Icon = group.destinations[0].icon;
          return (
            <Grid.Col key={group.label} span={{ base: 12, sm: 6, lg: 4 }}>
              <Paper withBorder p="lg" h="100%">
                <Group gap="sm" mb="md">
                  <ThemeIcon variant="light" size="lg"><Icon size={20} stroke={1.7} aria-hidden /></ThemeIcon>
                  <Title order={2} size="h4">{group.label}</Title>
                </Group>
                <Stack gap={4}>
                  {group.destinations.filter(item => item.path !== adminHome).map(item => (
                    <NavLink
                      key={item.path} component={Link} to={item.path} label={item.label}
                      rightSection={<IconChevronRight size={16} aria-hidden />} bdrs="sm"
                    />
                  ))}
                </Stack>
              </Paper>
            </Grid.Col>
          );
        })}
      </Grid>
    </Stack>
  );
}

function DestinationPage({ destination }: { destination: AdminDestination }) {
  if (destination.page) return <Suspense fallback={<Text role="status">正在载入页面…</Text>}><destination.page /></Suspense>;
  if (destination.path === adminHome) return <Overview />;
  return (
    <Stack>
      <Title order={1}>{destination.label}</Title>
      <Paper withBorder p="xl">
        <Stack align="flex-start">
          <Text c="dimmed">此页面尚未接入管理功能。</Text>
          <Button component={Link} to={adminHome} variant="light">返回总览</Button>
        </Stack>
      </Paper>
    </Stack>
  );
}

export function App() {
  const [queryClient] = useState(() => new QueryClient());
  const location = useLocation();
  return (
    <MantineProvider
      theme={theme} cssVariablesResolver={cssVariablesResolver}
      colorSchemeManager={schemeManager} defaultColorScheme="auto"
    >
      <QueryClientProvider client={queryClient}>
        <AuthProvider>
          <Routes>
            <Route element={<GuestOnly />}>
              <Route path={authRoutes.setup} element={<SetupPage key={location.key} />} />
              <Route path={authRoutes.login} element={<LoginPage key={location.key} />} />
            </Route>
            <Route element={<RequireAdmin />}>
              <Route element={<AdminShell />}>
                {navigation.flatMap(group => group.destinations.map(destination => (
                  <Route
                    key={destination.path} path={destination.path}
                    element={<DestinationPage destination={destination} />}
                  />
                )))}
              </Route>
            </Route>
            <Route path="*" element={<Navigate to={adminHome} replace />} />
          </Routes>
        </AuthProvider>
      </QueryClientProvider>
    </MantineProvider>
  );
}
