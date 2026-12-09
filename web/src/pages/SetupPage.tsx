import { Anchor, Button, Center, Checkbox, Code, List, Text, TextInput } from '@mantine/core';
import { QRCodeSVG } from 'qrcode.react';
import { useState, type FormEvent } from 'react';
import { Link, useNavigate } from 'react-router';
import { errorMessage } from '../api/client';
import { AuthForm, CredentialFields, useAuthSubmission } from '../auth/AuthForm';
import { useAuth } from '../auth/AuthProvider';
import { authRoutes } from '../layout/navigation';

type Enrollment = { secret: string; provisioning_uri: string };
type Stage = { kind: 'token' } | { kind: 'enroll'; enrollment: Enrollment; token: string } | { kind: 'codes'; codes: string[] };

function RecoveryCodes({ codes }: { codes: string[] }) {
  const [saved, setSaved] = useState(false);
  const navigate = useNavigate();
  function download() {
    const url = URL.createObjectURL(new Blob([codes.join('\n') + '\n'], { type: 'text/plain;charset=utf-8' }));
    try {
      const link = document.createElement('a');
      link.href = url;
      link.download = 'antigravity-recovery-codes.txt';
      link.click();
    } finally {
      URL.revokeObjectURL(url);
    }
  }
  return <AuthForm title="保存恢复码">
    <Text>每个恢复码可代替验证码登录一次。请将它们保存在安全位置，离开此页后无法再次查看。</Text>
    <List>{codes.map((code, index) => <List.Item key={index}><Code>{code}</Code></List.Item>)}</List>
    <Button variant="light" onClick={download}>下载恢复码</Button>
    <Checkbox label="我已保存恢复码" checked={saved} onChange={event => setSaved(event.currentTarget.checked)} />
    <Button disabled={!saved} onClick={() => navigate(authRoutes.login, { replace: true })}>前往登录</Button>
  </AuthForm>;
}

export function SetupPage() {
  const { api } = useAuth();
  const { busy, submit } = useAuthSubmission();
  const [stage, setStage] = useState<Stage>({ kind: 'token' });
  const [error, setError] = useState('');
  function advance(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const fields = Object.fromEntries(new FormData(form));
    form.reset();
    setError('');
    if (stage.kind === 'token') {
      const token = String(fields.token);
      void submit(
        signal => api.request<Enrollment>('/setup/totp', { method: 'POST', body: { token }, signal }),
        enrollment => setStage({ kind: 'enroll', enrollment, token }),
        reason => setError(errorMessage(reason, '初始化令牌无效或已过期。请在服务器上检查令牌。')),
      );
    } else if (stage.kind === 'enroll') {
      void submit(
        signal => api.request<{ recovery_codes: string[] }>('/setup/complete', { method: 'POST', body: { ...fields, token: stage.token }, signal }),
        result => setStage({ kind: 'codes', codes: result.recovery_codes }),
        reason => {
          setStage({ kind: 'token' });
          setError(errorMessage(reason, '令牌或验证码无效，请重新验证令牌。'));
        },
      );
    }
  }
  if (stage.kind === 'codes') return <RecoveryCodes codes={stage.codes} />;
  return <AuthForm title={stage.kind === 'token' ? '初始化管理员' : '绑定身份验证器'} error={error}>
    <CredentialFields key={stage.kind} busy={busy} onSubmit={advance}>
      {stage.kind === 'token' ? <>
        <Text size="sm">输入服务器首次启动或管理员重置时输出的令牌。</Text>
        <TextInput label="初始化令牌" name="token" type="password" autoComplete="off" required withAsterisk={false} />
      </> : <>
        <Text size="sm">用身份验证器扫描二维码，然后输入当前六位验证码。</Text>
        <Center><QRCodeSVG value={stage.enrollment.provisioning_uri} size={180} marginSize={4} role="img" aria-label="TOTP 注册二维码" /></Center>
        <details><summary>手动输入设置密钥</summary><Code style={{ overflowWrap: 'anywhere' }}>{stage.enrollment.secret}</Code></details>
        <TextInput label="用户名" name="username" autoComplete="username" maxLength={128} required withAsterisk={false} />
        <TextInput label="管理员密码" name="password" type="password" autoComplete="new-password" maxLength={1024} required withAsterisk={false} />
        <TextInput label="验证码" name="totp_code" type="password" autoComplete="one-time-code" inputMode="numeric" pattern="[0-9]{6}" required withAsterisk={false} />
      </>}
      <Button type="submit" loading={busy}>{stage.kind === 'token' ? '验证令牌' : '完成初始化'}</Button>
    </CredentialFields>
    {busy && stage.kind === 'enroll'
      ? <Button variant="subtle" disabled>返回登录</Button>
      : <Anchor component={Link} to={authRoutes.login}>返回登录</Anchor>}
  </AuthForm>;
}
