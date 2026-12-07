import { Alert, Button, Group, Loader, Modal, Stack, Text } from '@mantine/core';
import { useState } from 'react';
import { useAgySocket } from './useAgySocket';

type Operation = 'install' | 'update';
const phases = new Map([
  ['downloading', '正在下载官方安装程序'], ['installing', '正在安装'],
  ['updating', '正在更新'], ['verifying', '正在验证版本和 ACP 能力'],
]);

export function InstallProgress({ installed, settled }: { installed: boolean; settled: (success: boolean) => void }) {
  const socket = useAgySocket('lifecycle');
  const [confirm, setConfirm] = useState<Operation | null>(null);
  const [active, setActive] = useState(false);
  const [message, setMessage] = useState('');
  const [failed, setFailed] = useState(false);
  const action = installed ? '更新' : '安装';

  function run(operation: Operation) {
    const label = operation === 'install' ? '安装' : '更新';
    setConfirm(null);
    setMessage('正在连接');
    setFailed(false);
    setActive(true);
    socket.open({
      ready: ws => ws.send(JSON.stringify({ type: operation, confirm: 'true' })),
      message: (type, value) => {
        if (type === 'progress') {
          const phase = phases.get(value);
          if (phase) setMessage(phase);
        } else if (type === 'status') {
          setFailed(value !== 'completed' && value !== 'cancelled');
          setMessage(value === 'completed' ? label + '完成' : value === 'busy' ? '已有安装或更新正在进行'
            : value === 'cancelled' ? '操作已取消' : label + '失败');
          socket.close();
          setActive(false);
          settled(value === 'completed');
        }
      },
      closed: () => {
        setActive(false);
        setFailed(true); setMessage('连接已中断，请重新检测安装状态。');
      },
    });
  }

  return <Stack gap="sm" align="stretch">
    <Group>
      <Button variant={installed ? 'light' : 'filled'} disabled={active}
        onClick={() => setConfirm(installed ? 'update' : 'install')}>{action} agy</Button>
      {active && <Button variant="subtle" onClick={() => {
        if (!socket.send({ type: 'cancel' })) { socket.close(); setActive(false); setMessage('操作已取消'); }
      }}>取消操作</Button>}
    </Group>
    {message && <Alert role="status" color={failed ? 'red' : 'blue'}><Group gap="sm">
      {active && <Loader size="xs" aria-label="操作进行中" />}{message}</Group>
    </Alert>}
    <Modal opened={confirm !== null} onClose={() => setConfirm(null)} closeButtonProps={{ 'aria-label': '关闭确认窗口' }} title={'确认' + (confirm === 'update' ? '更新' : '安装') + ' agy'} centered>
      <Stack>
        <Text>{confirm === 'update' ? '在服务器上执行 agy update，并重新验证可执行文件。' : '从官方来源下载并在服务器上运行安装程序。'}</Text>
        <Group justify="flex-end"><Button variant="default" onClick={() => setConfirm(null)}>返回</Button>
          <Button onClick={() => { if (confirm) run(confirm); }}>确认{confirm === 'update' ? '更新' : '安装'}</Button></Group>
      </Stack>
    </Modal>
  </Stack>;
}
