// @vitest-environment-options {"url":"https://console.test/"}
import { afterEach, expect, test, vi } from 'vitest';
import { AdminApi, ApiError } from './client';

afterEach(() => vi.unstubAllGlobals());

test.each(['original', 'rotated'])('socket revalidation with %s token fences only superseded HTTP results', async token => {
  vi.stubGlobal('WebSocket', class extends EventTarget {});
  let respond!: (response: Response) => void;
  let sessionReads = 0;
  vi.stubGlobal('fetch', async (path: string) => {
    if (path.endsWith('/auth/session')) {
      sessionReads++;
      return Response.json({ csrf_token: token });
    }
    return new Promise<Response>(resolve => { respond = resolve; });
  });

  const api = new AdminApi(() => {});
  api.setSession('original');
  const save = api.request('/settings', { method: 'PATCH', body: { retention_days: 45 } });
  const socket = api.openAgySocket('login', () => {});
  socket.dispatchEvent(new CloseEvent('close', { code: 1006 }));
  // Let the immediate session response and its JSON continuation settle
  // while the independently committed settings response remains in flight.
  await new Promise(resolve => setTimeout(resolve, 0));
  expect(sessionReads).toBe(1);
  respond(Response.json({ retention_days: 45 }));
  if (token === 'original') await expect(save).resolves.toEqual({ retention_days: 45 });
  else await expect(save).rejects.toBeInstanceOf(ApiError);
});
