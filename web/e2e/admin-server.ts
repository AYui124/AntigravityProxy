import type { BrowserContext } from '@playwright/test';
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { existsSync } from 'node:fs';
import path from 'node:path';
import { createInterface } from 'node:readline';

export async function withAdminServer(context: BrowserContext, fixture: 'agy' | 'managed-proxy', run: (url: string) => Promise<void>) {
  const venv = path.resolve('..', '.venv', process.platform === 'win32' ? 'Scripts/python.exe' : 'bin/python');
  const args = ['e2e/auth_server.py', '--agy-fixture'];
  if (fixture === 'managed-proxy') args.push('--proxy-fixture');
  const server = spawn(existsSync(venv) ? venv : 'python', args, { windowsHide: true, stdio: ['pipe', 'pipe', 'inherit'] });
  const exit = once(server, 'exit');
  const lines = createInterface({ input: server.stdout });
  const token = randomBytes(24).toString('hex');
  server.stdin.write(token + '\n');
  try {
    const [port] = await Promise.race([once(lines, 'line'), exit.then(() => { throw new Error('Fixture stopped'); })]);
    const url = 'https://127.0.0.1:' + Number(port);
    await context.addCookies([{ name: '__Host-admin_session', value: token, url, secure: true, httpOnly: true, sameSite: 'Strict' }]);
    await run(url);
  } finally {
    // Release Chrome's persistent TLS connections before joining Uvicorn.
    try { await context.close(); } finally {
      lines.close();
      server.stdin.end();
      await exit;
    }
  }
}
