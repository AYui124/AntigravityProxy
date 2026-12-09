import { Alert, Badge, Button, Card, Code, Divider, Group, Progress, SimpleGrid, Stack, Text, Title } from '@mantine/core';
import { IconRefresh, IconSearch } from '@tabler/icons-react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { errorMessage } from '../api/client';
import { useAuth } from '../auth/AuthProvider';
import { InstallProgress } from '../features/agy/InstallProgress';
import { LoginTerminal } from '../features/agy/LoginTerminal';
import { ManagedProxyStatus } from '../features/managedProxy/ManagedProxyStatus';
import { networkCheckLabel } from '../features/managedProxy/api';

type Installation = { state: 'ready' | 'missing'; path: string | null; version: string | null; acp: boolean };
type Window = { remaining: number | null; limit: number | null; reset_at: string | null };
type Readiness = { phase: string; network_error: string | null; runtime_ready: boolean; network_ready: boolean; auth: string; quota: string; account: string }
  & Record<'helper' | 'route' | 'dns' | 'https', boolean | null>;
type Health = { model_count: number | null; last_success: string | null; consecutive_failures: number; readiness: Readiness;
  usage: { five_hour: Window | null; weekly: Window | null } };

function timestamp(value?: string | null) {
  if (!value) return '暂无';
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? '暂无' : date.toLocaleString('zh-CN', { hour12: false });
}

function QuotaCard({ label, quota }: { label: string; quota: Window | null }) {
  const remaining = quota?.remaining;
  const limit = quota?.limit;
  return <Card withBorder padding="lg">
    <Text fw={600}>{label}</Text>
    <Group align="baseline" gap="xs" mt="sm">
      <Text size="xl" fw={700}>{remaining ?? '—'}</Text><Text c="dimmed" size="sm">{limit == null ? '剩余' : '剩余 / 总量 ' + limit}</Text>
    </Group>
    {remaining != null && limit != null && limit > 0 &&
      <Progress mt="xs" value={Math.min(100, Math.max(0, remaining / limit * 100))} aria-label={label + '剩余比例'} />}
    <Text size="sm" c="dimmed" mt="sm">重置时间 · {timestamp(quota?.reset_at)}</Text>
  </Card>;
}

function Diagnostics({ data, restored }: { data: Health; restored: boolean }) {
  const view = data.readiness;
  const checks = [['路由', 'route'], ['DNS', 'dns'], ['HTTPS', 'https'], ['辅助程序', 'helper']] as const;
  const account = view.auth === 'required' ? '需要重新登录' : view.auth === 'authenticated' ? '已认证' : '待确认';
  const quota = view.quota === 'exhausted' ? '已耗尽' : view.quota === 'available' ? '可用' : '待确认';
  const checksAndAccount = [...checks.map(([name, key]) => [name, networkCheckLabel(view.phase, view.network_error, key,
    view[key], view.phase === 'disabled' ? '直连模式' : view[key] === null ? '待检测' : '未通过')]), ['账号认证', account], ['账号额度', quota]];
  return <>
    {view.quota === 'exhausted' && <Alert color="orange" title="额度耗尽，已暂停新任务">运行中的任务继续。额度恢复后可提交新任务。</Alert>}
    {view.account === 'unavailable' && <Alert color="orange">上游账号不可用</Alert>}
    {!view.network_ready && <Alert color="red">托管网络不可用</Alert>}
    {view.runtime_ready && <Alert color="teal">{restored ? '额度已恢复，可接受新任务' : '运行正常，可接受新任务'}</Alert>}
    <SimpleGrid cols={{ base: 1, sm: 2 }}>
      <QuotaCard label="5 小时额度" quota={data.usage.five_hour} />
      <QuotaCard label="每周额度" quota={data.usage.weekly} />
    </SimpleGrid>
    <Card withBorder padding="lg"><Stack>
      <Title order={3} size="h4">诊断明细</Title>
      <SimpleGrid cols={{ base: 2, md: 3 }}>{checksAndAccount.map(([name, value]) => <Stack key={name} gap={2}>
        <Text size="sm" c="dimmed">{name}</Text><Text fw={600}>{value}</Text>
      </Stack>)}</SimpleGrid>
      <Divider /><Group justify="space-between">
        <Text c="dimmed" size="sm">已发现模型 · {data.model_count ?? '待检测'}</Text>
        <Text c="dimmed" size="sm">最近成功探测 · {timestamp(data.last_success)}</Text>
        <Text c="dimmed" size="sm">连续失败 · {data.consecutive_failures}</Text>
      </Group>
    </Stack></Card>
  </>;
}

export function AgyPage() {
  const { api } = useAuth();
  const client = useQueryClient();
  const status = useQuery({ queryKey: ['agy', 'status'], queryFn: ({ signal }) => api.request<Installation>('/agy/status', { signal }), retry: false, refetchOnWindowFocus: false });
  const health = useQuery({ queryKey: ['agy', 'health'], queryFn: ({ signal }) => api.request<Health>('/agy/health', { signal }), retry: false });
  const [probing, setProbing] = useState(false);
  const [error, setError] = useState('');
  const [restored, setRestored] = useState(false);

  async function probe() {
    setProbing(true); setError('');
    try {
      const data = await api.request<Health>('/agy/refresh', { method: 'POST' });
      setRestored(health.data?.readiness.quota === 'exhausted' && data.readiness.quota === 'available');
      client.setQueryData(['agy', 'health'], data);
    } catch (failure) { setError(errorMessage(failure, '会话已过期')); }
    finally { setProbing(false); }
  }
  const result = status.data;
  const installed = result?.state === 'ready';
  return <Stack gap="lg">
    <Title order={1}>agy 管理</Title>
    <ManagedProxyStatus />
    <Card withBorder padding="lg"><Stack>
      <Group justify="space-between">
        <Group gap="sm"><Title order={2} size="h3">命令行工具</Title>
          {result && <Badge variant="light" color={installed ? 'teal' : 'gray'}>{installed ? '已安装' : '未安装'}</Badge>}</Group>
        <Button variant="default" leftSection={<IconSearch size={16} />} loading={status.isFetching}
          onClick={() => void status.refetch()}>重新检测</Button>
      </Group>
      {status.isFetching && <Text c="dimmed" role="status">正在检测安装状态…</Text>}
      {status.isError && <Alert color="red">安装状态检测失败，请检查网络诊断后重试。</Alert>}
      {result && !status.isError && <>
        {installed && <Stack gap="xs"><Group><Text>版本</Text><Code>{result.version ?? '未知'}</Code>
          <Badge variant="outline">{result.acp ? 'ACP 可用' : 'ACP 未确认'}</Badge></Group>
          <Text size="sm" c="dimmed">可执行文件</Text><Code block aria-label="已验证的可执行文件路径" tabIndex={0}>{result.path}</Code></Stack>}
        <InstallProgress installed={installed} settled={success => { void status.refetch(); if (success) void probe(); }} />
      </>}
    </Stack></Card>
    {installed && <Card withBorder padding="lg"><Stack><Title order={2} size="h3">上游账号</Title>
      <LoginTerminal complete={() => void probe()} /></Stack></Card>}
    <Group justify="space-between"><Title order={2} size="h3">健康与额度</Title>
      <Button variant="default" loading={probing} leftSection={<IconRefresh size={16} />} onClick={() => void probe()}>刷新诊断</Button></Group>
    {(error || health.isError) && <Alert color="red">{error || '读取诊断失败，请刷新重试。'}</Alert>}
    {health.data ? <Diagnostics data={health.data} restored={restored} /> : health.isLoading && <Text role="status">正在读取诊断…</Text>}
  </Stack>;
}
