import { Button, TextInput } from '@mantine/core';
import { useState, type FormEvent } from 'react';
import { errorMessage } from '../api/client';
import { AuthForm, CredentialFields, useAuthSubmission } from '../auth/AuthForm';
import { useAuth } from '../auth/AuthProvider';

export function TotpPage({ pending, restart }: { pending: string; restart: (message: string) => void }) {
  const { api, accept } = useAuth();
  const { busy, submit } = useAuthSubmission();
  const [recovery, setRecovery] = useState(false);
  function confirm(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const body = { pending_id: pending, code: new FormData(form).get('code') };
    form.reset();
    void submit(
      signal => api.request<{ csrf_token: string }>(recovery ? '/auth/recovery' : '/auth/totp', { method: 'POST', body, signal }),
      result => accept(result.csrf_token),
      // The server consumes a pending challenge even when the code is wrong.
      reason => restart(errorMessage(reason, '验证码无效或验证已过期，请重新登录。')),
    );
  }
  return <AuthForm title={recovery ? '恢复码登录' : '双重验证'}>
    <CredentialFields busy={busy} onSubmit={confirm}>
      <TextInput key={String(recovery)} label={recovery ? '恢复码' : '验证码'} name="code"
        type="password" autoComplete="one-time-code" inputMode={recovery ? 'text' : 'numeric'}
        pattern={recovery ? undefined : '[0-9]{6}'} required withAsterisk={false} />
      <Button type="submit" loading={busy}>登录</Button>
    </CredentialFields>
    <Button variant="light" disabled={busy} onClick={() => setRecovery(!recovery)}>{recovery ? '使用验证码' : '使用恢复码'}</Button>
    <Button variant="subtle" disabled={busy} onClick={() => restart('')}>返回密码登录</Button>
  </AuthForm>;
}
