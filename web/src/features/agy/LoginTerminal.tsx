import { Alert, Anchor, Button, Group, Stack, TextInput } from '@mantine/core';
import { useEffect, useState } from 'react';
import { useAgySocket } from './useAgySocket';

function authorizationUrl(value: string) {
  try {
    const url = new URL(value);
    if (url.origin === 'https://accounts.google.com' && !url.username && !url.password && !url.hash
      && ['/o/oauth2/auth', '/o/oauth2/v2/auth'].includes(url.pathname) && url.search) return url.href;
  } catch { /* Only the two official authorization endpoints are clickable. */ }
  return '';
}

export function LoginTerminal({ complete }: { complete: () => void }) {
  const { open, close, send } = useAgySocket('login');
  const [active, setActive] = useState(false);
  const [url, setUrl] = useState('');
  const [prompt, setPrompt] = useState(false);
  const [code, setCode] = useState('');
  const [message, setMessage] = useState('');

  function clear() { setUrl(''); setPrompt(false); setCode(''); setActive(false); }
  useEffect(() => {
    function hide() { close(); clear(); setMessage(''); }
    window.addEventListener('pagehide', hide);
    return () => window.removeEventListener('pagehide', hide);
  }, [close]);

  function login() {
    setActive(true);
    setMessage('正在连接登录终端');
    open({
      message(type, value) {
        if (type === 'url') { setUrl(authorizationUrl(value)); setMessage('请在 Google 完成账号授权。'); }
        if (type === 'prompt' && value === 'authorization_code') setPrompt(true);
        if (type === 'status') {
          close();
          clear();
          setMessage(value === 'completed' ? '登录完成' : value === 'busy' ? '已有登录流程正在进行'
            : value === 'timed_out' ? '登录已超时' : value === 'cancelled' ? '登录已取消' : '登录失败，请重新检测后重试。');
          if (value === 'completed') complete();
        }
      },
      closed() { clear(); setMessage('登录连接已关闭'); },
    });
  }

  return <Stack>
    <Group>{active ? <Button variant="subtle" onClick={() => { close(); clear(); setMessage('登录已取消'); }}>关闭登录终端</Button>
      : <Button variant="light" onClick={login}>登录上游账号</Button>}</Group>
    {message && <Alert role="status">{message}</Alert>}
    {url && <Anchor href={url} target="_blank" rel="noopener noreferrer" referrerPolicy="no-referrer">前往 Google 授权</Anchor>}
    {prompt && <form onSubmit={event => {
      event.preventDefault();
      if (!/^[!-~]{1,1024}$/.test(code)) return;
      const submitted = send({ type: 'code', code });
      setCode(''); setPrompt(false); setUrl('');
      setMessage(submitted ? '正在验证授权码' : '登录连接已关闭');
    }}><Stack gap="sm">
      <TextInput label="一次性授权码" type="password" value={code} maxLength={1024} autoComplete="off" spellCheck={false}
        onChange={event => setCode(event.currentTarget.value)} />
      <Group><Button type="submit" disabled={!/^[!-~]{1,1024}$/.test(code)}>提交授权码</Button></Group>
    </Stack></form>}
  </Stack>;
}
