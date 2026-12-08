import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { App } from '@/app/App';
import '@/styles.css';

// Old Svelte links were hash-based (#/sample/<sha>): keep them working.
if (location.hash.startsWith('#/')) {
  const path = location.hash.slice(1).replace(/^\/sample\//, '/samples/');
  history.replaceState(null, '', path);
}

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
