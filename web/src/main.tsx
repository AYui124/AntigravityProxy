import '@mantine/core/styles.css';
import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { BrowserRouter } from 'react-router';
import { App } from './app/App';

const container = document.getElementById('root')!;
function mount() {
  const root = createRoot(container);
  root.render(<StrictMode><BrowserRouter><App /></BrowserRouter></StrictMode>);
  return root;
}
let root = mount();
// The browser can freeze an entire document in its back/forward cache.
// Release credentials, drafts and recovery codes before that snapshot.
window.addEventListener('pagehide', () => root.unmount());
window.addEventListener('pageshow', event => { if (event.persisted) root = mount(); });
