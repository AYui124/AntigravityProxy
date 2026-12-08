import { Accordion, Alert, Button, Card, Checkbox, Divider, Group, Modal, SimpleGrid, Stack, Text, TextInput, Title } from '@mantine/core';
import { useQueryClient } from '@tanstack/react-query';
import { useEffect, useRef, useState } from 'react';
import { flushSync } from 'react-dom';
import { useLocation } from 'react-router';
import { ApiError, errorMessage } from '../../api/client';
import { useAuth } from '../../auth/AuthProvider';
import { diagnostic, problems, proxyKey, publicView, readinessKey, root, useProxyStatus, type ProxyView } from './api';
import type { ProxyDraft } from './draft';
import { StatusChecks, StatusLine } from './ManagedProxyStatus';

const actions = {
  config: ['PATCH', '/config', '代理配置已保存。'],
  set: ['PUT', '/password', '代理密码已保存。'],
  clear: ['DELETE', '/password', '代理密码已清除。'],
  test: ['POST', '/test', '上游连接成功。'],
  enable: ['POST', '/enable', '已完成启用验证。'],
  disable: ['POST', '/disable', '代理已停用，路由已恢复。'],
  retry: ['POST', '/retry', '已重新验证代理状态。'],
  recover: ['POST', '/recover-copied-routes', '已确认目标环境无受管路由。请重新输入上游密码。'],
} as const;
type Action = keyof typeof actions;
const timing = [
  ['probe_interval_seconds', '健康探测间隔（秒）', 10, 300],
  ['connect_timeout_seconds', '连接超时（秒）', 1, 30],
  ['probe_timeout_seconds', '探测超时（秒）', 1, 30],
] as const;
type Field = keyof ProxyDraft;

function ProxyForm({ view, stale }: { view: ProxyView; stale: boolean }) {
  const { api, proxyDraft, rememberProxyDraft } = useAuth();
  const client = useQueryClient();
  const [edits, setEdits] = useState<ProxyDraft>(proxyDraft);
  const [username, setUsername] = useState('');
  const [removeUsername, setRemoveUsername] = useState(false);
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState<'enable' | 'recover' | null>(null);
  const [busy, setBusy] = useState<Action | null>(null);
  const [feedback, setFeedback] = useState<{ failed: boolean; text: string } | null>(null);
  const active = useRef<AbortController | null>(null);
  const { config, platform, snapshot } = view;
  const disabled = snapshot.phase === 'disabled';
  const locked = stale || !!busy || ['starting', 'verifying', 'degraded', 'stopping'].includes(snapshot.phase);
  const dirty = Object.keys(edits).length > 0 || !!username || removeUsername;
  useEffect(() => {
    const abort = () => { active.current?.abort(); active.current = null; };
    const hide = () => {
      abort();
      flushSync(() => { setPassword(''); setUsername(''); setConfirm(null); setBusy(null); });
    };
    window.addEventListener('pagehide', hide);
    return () => { abort(); window.removeEventListener('pagehide', hide); };
  }, []);

  function change(field: Field, value: string) {
    const next = { ...edits, [field]: value };
    if (value === String(config[field] ?? '')) delete next[field];
    setEdits(next); setFeedback(null);
    rememberProxyDraft(next);
  }

  function configPatch() {
    const patch: Record<string, string | number | null> = {};
    for (const [field, value] of Object.entries(edits)) {
      if (field === 'upstream_host') patch[field] = value.trim() || null;
      else if (field === 'remote_dns_url' || field === 'probe_url') patch[field] = value.trim();
      else if (field === 'upstream_port' && value === '') patch[field] = null;
      else {
        const number = Number(value);
        const range = timing.find(([key]) => key === field);
        if (!/^\d+$/.test(value) || number < (range?.[2] ?? 1) || number > (range?.[3] ?? 65535)) return null;
        patch[field] = number;
      }
    }
    if (removeUsername || username) patch.username = removeUsername ? null : username;
    return patch;
  }

  async function run(action: Action) {
    if (active.current || locked) return;
    let body: unknown;
    if (action === 'config' || action === 'test') body = configPatch();
    if (action === 'set') body = { password };
    if (action === 'enable') body = { confirm_global_route: platform === 'win32' };
    if (action === 'recover') body = { confirm_copied_database: true };
    flushSync(() => setPassword(''));
    setConfirm(null); setFeedback(null);
    if (body === null) {
      setFeedback({ failed: true, text: '请核对端口和超时范围。' });
      return;
    }
    const controller = new AbortController();
    active.current = controller;
    const { signal } = controller;
    const [method, path, message] = actions[action];
    setBusy(action);
    try {
      const result = await api.request<unknown>(root + path, { method, body, signal, errorCodes: Object.keys(problems) });
      const latest = publicView(result, action === 'test');
      const reconcile = client.getQueryState(proxyKey)?.status === 'error';
      await client.cancelQueries({ queryKey: proxyKey });
      if (signal.aborted) return;
      client.setQueryData(proxyKey, latest);
      if (reconcile) void client.invalidateQueries({ queryKey: proxyKey });
      if (action === 'config') {
        setEdits({}); setUsername(''); setRemoveUsername(false);
        rememberProxyDraft({});
      }
      setFeedback({ failed: false, text: message });
    } catch (failure) {
      if (signal.aborted || (failure instanceof ApiError && failure.status === 401)) return;
      const issue = failure instanceof ApiError && diagnostic(failure.code, platform);
      setFeedback({ failed: true, text: issue || (failure instanceof ApiError && failure.status === 409
        ? '代理状态已变化，请在当前操作完成后重试。' : errorMessage(failure, '会话已过期。')) });
      void client.invalidateQueries({ queryKey: proxyKey });
    } finally {
      if (!signal.aborted) {
        active.current = null; setBusy(null);
        if (action !== 'test') {
          void client.invalidateQueries({ queryKey: readinessKey });
          void client.invalidateQueries({ queryKey: ['agy', 'health'] });
        }
      }
    }
  }

  function field(key: Field, label: string, numeric = false, description?: string) {
    return <TextInput key={key} label={label} value={edits[key] ?? String(config[key] ?? '')}
      inputMode={numeric ? 'numeric' : undefined} autoComplete="off" disabled={locked} description={description}
      onChange={event => change(key, event.currentTarget.value)} />;
  }
  return <Stack gap="lg">
    <StatusLine view={view} /><StatusChecks view={view} /><Divider />
    <Stack gap="sm"><Title order={3} size="h4">上游连接</Title>
      <Text size="sm" c="dimmed">填写已有 mixed 代理的主机和端口。仅测试上游时，系统会使用当前表单和已保存的密码，保留现有路由。</Text>
      <SimpleGrid cols={{ base: 1, sm: 2 }}>{field('upstream_host', '上游主机')}{field('upstream_port', '上游端口', true)}</SimpleGrid>
      <TextInput label="上游用户名" autoComplete="off" value={username} disabled={locked || removeUsername}
        description={config.username_configured ? '已设置用户名。留空保留现有值。' : '可选，仅在上游要求认证时填写。'}
        onChange={event => { setUsername(event.currentTarget.value); setFeedback(null); }} />
      {config.username_configured && <Checkbox label="保存时清除用户名" checked={removeUsername} disabled={locked}
        onChange={event => { setRemoveUsername(event.currentTarget.checked); setUsername(''); setFeedback(null); }} />}
      <Accordion variant="contained"><Accordion.Item value="advanced"><Accordion.Control>高级网络设置</Accordion.Control>
        <Accordion.Panel><Stack>{field('remote_dns_url', '远程 DNS URL')}{field('probe_url', 'Google HTTPS 探测 URL')}
          <SimpleGrid cols={{ base: 1, sm: 3 }}>{timing.map(([key, label, min, max]) => field(key, label, true, min + '–' + max + ' 秒'))}</SimpleGrid>
        </Stack></Accordion.Panel></Accordion.Item></Accordion>
      <Group><Button variant="default" disabled={locked || !dirty} onClick={() => void run('config')}>保存代理配置</Button>
        <Button variant="light" disabled={locked} onClick={() => void run('test')}>仅测试上游</Button></Group>
    </Stack>
    <Divider /><Stack gap="sm">
      <Group gap="sm"><Title order={3} size="h4">上游凭据</Title><Text size="sm" c="dimmed">{config.password_configured ? '已设置密码' : '未设置密码'}</Text></Group>
      <TextInput label="代理密码" type="password" autoComplete="new-password" value={password} disabled={locked}
        onChange={event => setPassword(event.currentTarget.value)} />
      <Group><Button variant="default" disabled={locked || !password} onClick={() => void run('set')}>{config.password_configured ? '替换密码' : '设置密码'}</Button>
        <Button variant="subtle" color="red" disabled={locked || !config.password_configured} onClick={() => void run('clear')}>清除密码</Button></Group>
    </Stack>
    <Divider /><Stack gap="sm"><Title order={3} size="h4">隧道控制</Title>
      <Text size="sm" c="dimmed">{disabled ? '启用使用已保存的配置，依次验证辅助程序、路由、DNS 和 HTTPS。'
        : '停用将先停止受管任务，再恢复路由。'}</Text>
      <Group>{disabled ? <Button disabled={locked || dirty || !config.upstream_host || !config.upstream_port}
        onClick={() => { setPassword(''); setConfirm('enable'); }}>启用并验证</Button>
        : <Button variant="default" disabled={locked} onClick={() => void run('disable')}>停用代理</Button>}
        {['suspended', 'error'].includes(snapshot.phase) && <Button disabled={locked} onClick={() => void run('retry')}>立即重试</Button>}
        {snapshot.copied_route_recovery_required && <Button variant="light" disabled={locked}
          onClick={() => { setPassword(''); setConfirm('recover'); }}>恢复复制的数据库</Button>}</Group>
    </Stack>
    {busy && <Text role="status">{busy === 'test' ? '正在测试上游…' : busy === 'enable' ? '正在启用并验证…' : '正在处理…'}</Text>}
    {feedback && <Alert role="status" color={feedback.failed ? 'orange' : 'teal'}>{feedback.text}</Alert>}
    <Modal opened={confirm === 'enable' && disabled && !locked} onClose={() => setConfirm(null)} title="确认启用受管代理" centered
      closeButtonProps={{ 'aria-label': '关闭确认' }}><Stack>
      <Text>{platform === 'win32' ? 'Windows 将接管整机默认路由，其他应用的网络连接也可能受到影响。'
        : 'TUN 将接管当前容器的默认路由。验证通过后才会开放受管网络。'}</Text>
      <Group justify="flex-end"><Button variant="default" data-autofocus onClick={() => setConfirm(null)}>取消</Button>
        <Button onClick={() => void run('enable')}>确认启用</Button></Group>
    </Stack></Modal>
    <Modal opened={confirm === 'recover' && !!snapshot.copied_route_recovery_required && !locked}
      onClose={() => setConfirm(null)} title="确认恢复复制的数据库" centered
      closeButtonProps={{ 'aria-label': '关闭恢复确认' }}><Stack>
      <Text>确认此数据库来自另一个数据目录。系统会检查目标环境的路由，验证通过后需要重新输入上游密码。</Text>
      <Group justify="flex-end"><Button variant="default" data-autofocus onClick={() => setConfirm(null)}>取消</Button>
        <Button onClick={() => void run('recover')}>确认检查并恢复</Button></Group>
    </Stack></Modal>
  </Stack>;
}

export function ManagedProxyPanel({ settingsLoaded }: { settingsLoaded: boolean }) {
  const status = useProxyStatus();
  const location = useLocation();
  const heading = useRef<HTMLHeadingElement>(null);
  // Lazy route content can arrive after the browser attempts fragment navigation.
  const loaded = !!status.data;
  useEffect(() => {
    if (settingsLoaded && loaded && location.hash === '#managed-proxy') heading.current?.focus();
  }, [loaded, settingsLoaded, location.hash, location.key]);
  return <Card component="section" id="managed-proxy" aria-label="受管代理" withBorder padding="lg"><Stack gap="lg">
    <Title ref={heading} tabIndex={-1} order={2} size="h3">受管代理</Title>
    {status.isError && <Alert color="orange"><Stack align="flex-start">
      {status.data ? '代理状态刷新失败。当前显示上次读取的状态。' : '无法读取受管代理状态。'}
      <Button variant="light" onClick={() => void status.refetch()}>重读代理状态</Button></Stack></Alert>
    }
    {status.data ? <ProxyForm key={location.key} view={status.data} stale={status.isError} />
      : status.isLoading && <Text role="status">正在读取代理状态…</Text>}
  </Stack></Card>;
}
