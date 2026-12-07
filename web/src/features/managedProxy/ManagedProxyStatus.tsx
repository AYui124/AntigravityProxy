import { Alert, Anchor, Badge, Card, Group, SimpleGrid, Stack, Text, Title } from '@mantine/core';
import { useQuery } from '@tanstack/react-query';
import { Link } from 'react-router';
import { useAuth } from '../../auth/AuthProvider';
import { settingsPath } from '../../layout/navigation';
import { diagnostic, phases, useProxyStatus, type ProxyView } from './api';

function timestamp(value: string | null) {
  const date = value && new Date(value);
  return date && !Number.isNaN(date.getTime()) ? date.toLocaleString('zh-CN', { hour12: false }) : '暂无';
}

export function StatusLine({ view }: { view: ProxyView }) {
  const { config, snapshot, platform } = view;
  const color = { disabled: 'gray', ready: 'teal', suspended: 'orange', error: 'red', degraded: 'red',
    starting: 'blue', verifying: 'blue', stopping: 'blue' }[snapshot.phase];
  const host = config.upstream_host;
  const endpoint = host && (host.includes(':') ? '[' + host + ']' : host) + (config.upstream_port ? ':' + config.upstream_port : '');
  return <Group align="flex-start" justify="space-between">
    <Stack gap={2} miw={0} flex={1}><Text size="sm" c="dimmed">{platform === 'win32' ? 'Windows' : 'Linux / Docker'} · mixed 上游</Text>
      <Text fw={600} style={{ overflowWrap: 'anywhere' }}>{endpoint || '尚未配置上游'}</Text></Stack>
    <Badge variant="light" color={color}>{phases[snapshot.phase]}</Badge>
  </Group>;
}

export function StatusChecks({ view }: { view: ProxyView }) {
  const { api } = useAuth();
  const health = useQuery({ queryKey: ['agy', 'health'], queryFn: ({ signal }) =>
    api.request<{ readiness: { auth: string; quota: string } }>('/agy/health', { signal }), retry: false, refetchInterval: 5000 });
  const account = !health.isError && health.data?.readiness;
  const { snapshot, platform } = view;
  const evidence = snapshot.checks;
  const network = [['辅助程序', 'helper', 'proxy_tun_failed'], ['路由', 'route', 'proxy_route_failed'],
    ['DNS', 'dns', 'proxy_dns_failed'], ['HTTPS', 'https', 'proxy_google_probe_failed']] as const;
  const checks = network.map(([label, key, failure]) => [label,
    snapshot.phase === 'disabled' ? '未运行' : evidence[key] ? '通过' : evidence.error_code === failure ? '失败' : '待检测']);
  checks.push(['账号认证', account && account.auth === 'authenticated' ? '已认证' : account && account.auth === 'required' ? '需要登录' : '待确认'],
    ['账号额度', account && account.quota === 'available' ? '可用' : account && account.quota === 'exhausted' ? '已耗尽' : '待确认']);
  const issue = diagnostic(snapshot.error_code, platform, snapshot.phase);
  const blocked = ['degraded', 'suspended', 'error'].includes(snapshot.phase);
  return <Stack gap="sm">
    {blocked && <Alert color="red" title="已阻止新任务">{issue || '网络验证尚未通过。修复后可重新验证。'}</Alert>}
    <SimpleGrid cols={{ base: 2, sm: 3, lg: 6 }} spacing="sm">{checks.map(([label, value]) =>
      <Stack gap={2} key={label}><Text size="sm" c="dimmed">{label}</Text><Text fw={600}>{value}</Text></Stack>)}</SimpleGrid>
    <Group gap="md"><Text size="sm" c="dimmed">辅助程序版本 · {snapshot.helper_version || '暂无'}</Text>
      <Text size="sm" c="dimmed">最近成功 · {timestamp(snapshot.last_success_at)}</Text>
      <Text size="sm" c="dimmed">最近失败 · {timestamp(snapshot.last_failure_at)}</Text></Group>
  </Stack>;
}

export function ManagedProxyStatus() {
  const status = useProxyStatus();
  return <Card component="section" aria-label="受管代理状态" withBorder padding="lg"><Stack>
    <Group justify="space-between"><Title order={2} size="h3">受管代理状态</Title>
      <Anchor component={Link} to={settingsPath + '#managed-proxy'}>代理设置</Anchor></Group>
    {status.isError ? <Alert color="orange">暂时无法读取代理状态。</Alert> : status.data
      ? <><StatusLine view={status.data} />
        {status.data.snapshot.error_code && <Text c="red">{diagnostic(status.data.snapshot.error_code, status.data.platform, status.data.snapshot.phase)}</Text>}</>
      : <Text role="status">正在读取代理状态…</Text>}
  </Stack></Card>;
}
