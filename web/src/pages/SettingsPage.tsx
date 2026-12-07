import { Alert, Button, Card, Group, NativeSelect, SimpleGrid, Stack, Text, Textarea, TextInput, Title } from '@mantine/core';
import { useQuery } from '@tanstack/react-query';
import { useState, type FormEvent } from 'react';
import { ApiError, errorMessage } from '../api/client';
import { useAuth } from '../auth/AuthProvider';

type Numbers = 'global_concurrency' | 'queue_timeout_seconds' | 'probe_interval_seconds' | 'retention_days';
type Settings = Record<Numbers, number> & { trusted_proxies: string[]; log_level: string };
const levels = ['DEBUG', 'INFO', 'WARNING', 'ERROR', 'CRITICAL'];
const labels: Record<Numbers, string> = {
  global_concurrency: '全局并发数', queue_timeout_seconds: '排队超时（秒）',
  probe_interval_seconds: '额度探测间隔（秒）', retention_days: '数据保留天数',
};

function ipv4Syntax(address: string) {
  const octets = address.split('.');
  return octets.length === 4 && octets.every(octet => /^(0|[1-9]\d{0,2})$/.test(octet) && Number(octet) <= 255);
}

function networkSyntax(value: string) {
  const parts = value.split('/');
  if (parts.length > 2 || !parts[0]) return false;
  const [address, prefix] = parts;
  const ipv6 = address.includes(':');
  if (prefix !== undefined) {
    const prefixLength = /^\d{1,3}$/.test(prefix) && Number(prefix) <= (ipv6 ? 128 : 32);
    if (!prefixLength && (ipv6 || !ipv4Syntax(prefix))) return false;
  }
  if (ipv6) {
    if (!/^[0-9a-f:.]+$/i.test(address)) return false;
    try { new URL('https://[' + address + ']'); return true; } catch { return false; }
  }
  return ipv4Syntax(address);
}

function SettingsForm({ initial }: { initial: Settings }) {
  const { api, safeDraft, rememberDraft } = useAuth();
  const [baseline, setBaseline] = useState(initial);
  const [numbers, setNumbers] = useState(() => ({
    global_concurrency: String(initial.global_concurrency), queue_timeout_seconds: String(initial.queue_timeout_seconds),
    probe_interval_seconds: String(initial.probe_interval_seconds), retention_days: String(safeDraft?.retentionDays ?? initial.retention_days),
  }));
  const [proxies, setProxies] = useState(initial.trusted_proxies.join('\n'));
  const [level, setLevel] = useState(initial.log_level);
  const [saving, setSaving] = useState(false);
  const [checked, setChecked] = useState(false);
  const [feedback, setFeedback] = useState('');
  const [saved, setSaved] = useState(false);
  const networks = proxies.split('\n').map(line => line.trim()).filter(Boolean);
  const networksChanged = networks.join('\n') !== baseline.trusted_proxies.join('\n');
  const invalidNetwork = networksChanged && networks.some(value =>
    !baseline.trusted_proxies.includes(value) && !networkSyntax(value));
  function valid(key: Numbers) {
    const text = numbers[key];
    return /^\d+$/.test(text) && Number.isSafeInteger(Number(text)) && Number(text) > 0;
  }
  function changed() { setFeedback(''); setSaved(false); }

  async function submit(event: FormEvent) {
    event.preventDefault(); setChecked(true); changed();
    const keys = Object.keys(labels) as Numbers[];
    if (keys.some(key => !valid(key)) || invalidNetwork || !levels.includes(level) || saving) return;
    const patch: Partial<Settings> = {};
    for (const key of keys) if (baseline[key] !== Number(numbers[key])) patch[key] = Number(numbers[key]);
    if (level !== baseline.log_level) patch.log_level = level;
    if (networksChanged) patch.trusted_proxies = networks;
    if (!Object.keys(patch).length) { setFeedback('设置没有更改。'); return; }
    setSaving(true);
    try {
      const result = await api.request<Settings>('/settings', { method: 'PATCH', body: patch });
      setBaseline(result);
      setNumbers({ global_concurrency: String(result.global_concurrency), queue_timeout_seconds: String(result.queue_timeout_seconds),
        probe_interval_seconds: String(result.probe_interval_seconds), retention_days: String(result.retention_days) });
      setLevel(result.log_level); setProxies(result.trusted_proxies.join('\n'));
      rememberDraft(null);
      setSaved(true); setFeedback('设置已保存。运行参数将在服务重启后生效。数据清理任务使用保存的保留天数。');
    } catch (failure) {
      setFeedback(failure instanceof ApiError && failure.status === 422
        ? '设置无效，请核对数值和 CIDR 网络边界。' : errorMessage(failure, '会话已过期'));
    } finally { setSaving(false); }
  }

  function field(key: Numbers) {
    const seconds = key === 'queue_timeout_seconds' || key === 'probe_interval_seconds';
    const value = Number(numbers[key]);
    const duration = seconds && valid(key) ? Math.floor(value / 60) + ' 分钟' + (value % 60 ? ' ' + (value % 60) + ' 秒' : '') : undefined;
    return <TextInput label={labels[key]} value={numbers[key]} inputMode="numeric" disabled={saving} description={duration}
      inputWrapperOrder={['label', 'input', 'description', 'error']}
      error={checked && !valid(key) ? '请输入大于零的整数' : undefined}
      onChange={event => {
        const text = event.currentTarget.value;
        changed(); setNumbers(previous => ({ ...previous, [key]: text }));
        if (key === 'retention_days') rememberDraft({ confirmationOpen: false, retentionDays: Number(text) });
      }} />;
  }

  return <form onSubmit={submit} noValidate><Stack gap="lg">
    <Card withBorder padding="lg"><Stack><Title order={2} size="h3">任务调度</Title>
      <SimpleGrid cols={{ base: 1, sm: 2 }}>{field('global_concurrency')}{field('queue_timeout_seconds')}</SimpleGrid>
    </Stack></Card>
    <Card withBorder padding="lg"><Stack><Title order={2} size="h3">探测与数据保留</Title>
      <SimpleGrid cols={{ base: 1, sm: 2 }}>{field('probe_interval_seconds')}{field('retention_days')}</SimpleGrid>
    </Stack></Card>
    <Card withBorder padding="lg"><Stack><Title order={2} size="h3">网络与日志</Title>
      <Textarea label="可信反向代理 CIDR" description="每行一个 IPv4 或 IPv6 网段。留空时忽略转发标头。" autosize minRows={2} maxRows={8}
        disabled={saving} value={proxies} onChange={event => { changed(); setProxies(event.currentTarget.value); }}
        error={checked && invalidNetwork ? '请输入有效的 IP 地址或 CIDR 网段' : undefined} />
      <NativeSelect label="日志级别" data={levels} value={level} disabled={saving}
        onChange={event => { changed(); setLevel(event.currentTarget.value); }} />
    </Stack></Card>
    {feedback && <Alert role="status" color={saved ? 'teal' : 'orange'}>{feedback}</Alert>}
    <Group justify="flex-end"><Button type="submit" loading={saving}>保存设置</Button></Group>
  </Stack></form>;
}

export function SettingsPage() {
  const { api } = useAuth();
  const settings = useQuery({ queryKey: ['settings'], queryFn: ({ signal }) => api.request<Settings>('/settings', { signal }),
    retry: false, refetchOnWindowFocus: false, gcTime: 0 });
  return <Stack gap="lg"><Title order={1}>系统设置</Title>
    {settings.data ? <SettingsForm initial={settings.data} /> : settings.isError
      ? <Alert color="red"><Stack align="flex-start"><Text>读取设置失败。</Text>
        <Button variant="light" onClick={() => void settings.refetch()}>重新加载</Button></Stack></Alert>
      : <Text role="status">正在读取设置…</Text>}
  </Stack>;
}
