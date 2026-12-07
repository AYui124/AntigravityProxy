import { Anchor, Button, TextInput } from '@mantine/core';
import { useState, type FormEvent } from 'react';
import { Link } from 'react-router';
import { errorMessage } from '../api/client';
import { AuthForm, CredentialFields, useAuthSubmission } from '../auth/AuthForm';
import { useAuth } from '../auth/AuthProvider';
import { authRoutes } from '../layout/navigation';
import { TotpPage } from './TotpPage';

export function LoginPage() {
  const { api, expired } = useAuth();
  const [pending, setPending] = useState('');
  const [error, setError] = useState('');
  const { busy, submit } = useAuthSubmission();

  function login(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const body = Object.fromEntries(new FormData(form));
    form.reset();
    setError('');
    void submit(
      signal => api.request<{ pending_id: string }>('/auth/login', { method: 'POST', body, signal }),
      result => setPending(result.pending_id),
      reason => setError(errorMessage(reason, '用户名或密码有误。')),
    );
  }
  if (pending) return <TotpPage pending={pending} restart={message => { setPending(''); setError(message); }} />;
  return <AuthForm title="管理员登录" error={error || (expired ? '会话已过期，请重新登录。' : '')}>
    <CredentialFields busy={busy} onSubmit={login}>
      <TextInput name="username" label="用户名" autoComplete="username" maxLength={128} required withAsterisk={false} />
      <TextInput name="password" label="管理员密码" type="password" autoComplete="current-password" maxLength={1024} required withAsterisk={false} />
      <Button type="submit" loading={busy}>继续</Button>
    </CredentialFields>
    <Anchor component={Link} to={authRoutes.setup}>首次初始化</Anchor>
  </AuthForm>;
}
