import { Button, Center, Loader, Stack, Text } from '@mantine/core';
import { useQueryClient } from '@tanstack/react-query';
import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from 'react';
import { Navigate, Outlet, useLocation } from 'react-router';
import { AdminApi, ApiError } from '../api/client';
import { adminHome, authRoutes, navigation, settingsPath } from '../layout/navigation';
import { safeProxyDraft, type ProxyDraft } from '../features/managedProxy/draft';

type Session = 'checking' | 'guest' | 'authenticated' | 'unavailable';

// Only these non-secret values may survive reauthentication. Pages opt in
// explicitly. Never retain input dictionaries, query strings or modal payloads.
export type SafeDraft = { confirmationOpen: boolean; retentionDays?: number };
type Auth = {
  api: AdminApi;
  status: Session;
  expired: boolean;
  returnPath: string;
  rememberPath: (path: string) => void;
  safeDraft: SafeDraft | null;
  rememberDraft: (draft: SafeDraft | null) => void;
  proxyDraft: ProxyDraft;
  rememberProxyDraft: (draft: ProxyDraft) => void;
  accept: (csrf: string) => void;
  logout: () => Promise<void>;
};
const Context = createContext<Auth | null>(null);

function protectedPath(pathname: string) {
  const path = pathname.toLowerCase().replace(/\/+$/, '');
  return navigation.flatMap(group => group.destinations).find(item => item.path === path)?.path;
}

export function useAuth() {
  const auth = useContext(Context);
  if (!auth) throw new Error('AuthProvider is required');
  return auth;
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const query = useQueryClient();
  const [status, setStatus] = useState<Session>('checking');
  const [expired, setExpired] = useState(false);
  const [returnPath, setReturnPath] = useState(adminHome);
  const [savedDraft, setSavedDraft] = useState<{ path: string; fields: SafeDraft } | null>(null);
  const [savedProxy, setSavedProxy] = useState<ProxyDraft>({});
  const currentPath = protectedPath(useLocation().pathname);
  const safeDraft = savedDraft && savedDraft.path === currentPath ? savedDraft.fields : null;
  const [attempt, setAttempt] = useState(0);
  const rememberPath = useCallback((pathname: string) => {
    setReturnPath(protectedPath(pathname) ?? adminHome);
  }, []);
  const [api] = useState(() => new AdminApi(expired => {
    query.clear();
    setExpired(expired);
    setStatus('guest');
  }));
  const accept = useCallback((csrf: string) => {
    if (typeof csrf !== 'string' || !csrf) throw new ApiError(0);
    api.setSession(csrf);
    setExpired(false);
    setStatus('authenticated');
  }, [api]);

  useEffect(() => {
    const controller = new AbortController();
    api.request<{ csrf_token: string }>('/auth/session', { signal: controller.signal })
      .then(result => { if (!controller.signal.aborted) accept(result.csrf_token); })
      .catch(error => {
        if (!controller.signal.aborted && !(error instanceof ApiError && error.status === 401)) {
          setStatus('unavailable');
        }
      });
    return () => controller.abort();
  }, [api, accept, attempt]);

  async function logout() {
    await api.request('/auth/logout', { method: 'POST' });
    api.setSession(null);
    query.clear();
    rememberPath(adminHome);
    setSavedDraft(null);
    setSavedProxy({});
    setExpired(false);
    setStatus('guest');
  }

  function rememberDraft(draft: SafeDraft | null) {
    if (!currentPath) return;
    if (!draft) return setSavedDraft(null);
    const safe: SafeDraft = { confirmationOpen: draft.confirmationOpen === true };
    if (typeof draft.retentionDays === 'number' && Number.isSafeInteger(draft.retentionDays) && draft.retentionDays > 0) {
      safe.retentionDays = draft.retentionDays;
    }
    setSavedDraft({ path: currentPath, fields: safe });
  }

  return (
    <Context.Provider value={{ api, status, expired, accept, logout, returnPath, rememberPath, safeDraft, rememberDraft,
      proxyDraft: currentPath === settingsPath ? savedProxy : {},
      rememberProxyDraft: draft => { if (currentPath === settingsPath) setSavedProxy(safeProxyDraft(draft)); } }}>
      {status === 'unavailable' ? (
        <Center mih="100dvh"><Stack>
          <Text role="alert">无法验证会话，请检查连接。</Text>
          <Button onClick={() => { setStatus('checking'); setAttempt(value => value + 1); }}>重试</Button>
        </Stack></Center>
      ) : children}
    </Context.Provider>
  );
}

function Checking() {
  return <Center mih="100dvh" role="status" aria-label="正在验证会话"><Loader /></Center>;
}

export function RequireAdmin() {
  const { status, rememberPath } = useAuth();
  const { pathname } = useLocation();
  // Only rendered under a registered destination. Use its route pattern's
  // canonical pathname, never search, hash or caller-provided redirect URLs.
  useEffect(() => { rememberPath(pathname); }, [pathname, rememberPath]);
  if (status === 'checking') return <Checking />;
  return status === 'authenticated' ? <Outlet /> : <Navigate to={authRoutes.login} replace />;
}

export function GuestOnly() {
  const { status, returnPath } = useAuth();
  if (status === 'checking') return <Checking />;
  return status === 'authenticated' ? <Navigate to={returnPath} replace /> : <Outlet />;
}
