import { useCallback, useEffect, useRef } from 'react';
import { useAuth } from '../../auth/AuthProvider';

type Events = {
  ready?: (socket: WebSocket) => void;
  message: (kind: string, value: string) => void;
  closed: () => void;
};

export function useAgySocket(kind: 'login' | 'lifecycle') {
  const { api } = useAuth();
  const current = useRef<WebSocket | null>(null);

  const close = useCallback(() => {
    const socket = current.current;
    current.current = null;
    if (socket) {
      socket.onopen = socket.onmessage = socket.onclose = null;
      socket.close();
    }
  }, []);

  useEffect(() => close, [close]);

  function open(events: Events) {
    if (current.current) return;
    try {
      const socket = api.openAgySocket(kind, ws => events.ready?.(ws));
      current.current = socket;
      socket.onmessage = event => {
        if (current.current !== socket) return;
        try {
          const frame = JSON.parse(event.data);
          if (typeof frame?.type === 'string' && typeof frame.value === 'string') {
            events.message(frame.type, frame.value);
            return;
          }
        } catch { /* Discard malformed or private evidence. */ }
        socket.close();
      };
      socket.onclose = () => {
        if (current.current !== socket) return;
        current.current = null;
        events.closed();
      };
    } catch {
      events.closed();
    }
  }

  function send(frame: { type: 'cancel' } | { type: 'code'; code: string }) {
    const socket = current.current;
    if (!socket || socket.readyState !== WebSocket.OPEN) return false;
    socket.send(JSON.stringify(frame));
    return true;
  }
  return { open, close, send };
}
