import { Alert, Container, Fieldset, Group, Paper, Stack, Text, Title } from '@mantine/core';
import { useEffect, useRef, useState, type FormEventHandler, type ReactNode } from 'react';
import { ColorSchemeController } from '../layout/AdminShell';

export function AuthForm({ title, error, children }: { title: string; error?: string; children: ReactNode }) {
  return <Container component="main" size={480} py={{ base: 'xl', sm: 72 }}>
    <Stack gap="lg">
      <Group justify="space-between"><Text fw={700}>AntigravityProxy</Text><ColorSchemeController /></Group>
      <Paper withBorder p={{ base: 'md', sm: 'xl' }}>
        <Stack>
          <Title order={1} size="h2">{title}</Title>
          {error && <Alert color="red" role="alert">{error}</Alert>}
          {children}
        </Stack>
      </Paper>
    </Stack>
  </Container>;
}

export function CredentialFields({ busy, onSubmit, children }: {
  busy: boolean; onSubmit: FormEventHandler<HTMLFormElement>; children: ReactNode;
}) {
  return (
    <form method="post" onSubmit={onSubmit}>
      <Fieldset key={String(busy)} disabled={busy} variant="unstyled">
        <Stack>{children}</Stack>
      </Fieldset>
    </form>
  );
}

// Auth calls bypass query/mutation caches. Drop late results after navigation.
export function useAuthSubmission() {
  const active = useRef<AbortController | null>(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => () => { active.current?.abort(); }, []);
  async function submit<T>(
    request: (signal: AbortSignal) => Promise<T>,
    success: (value: T) => void,
    failure: (error: unknown) => void,
  ) {
    if (active.current) return;
    const controller = new AbortController();
    active.current = controller;
    setBusy(true);
    try {
      const value = await request(controller.signal);
      if (!controller.signal.aborted) success(value);
    } catch (error) {
      if (!controller.signal.aborted) failure(error);
    } finally {
      active.current = null;
      if (!controller.signal.aborted) setBusy(false);
    }
  }
  return { busy, submit };
}
