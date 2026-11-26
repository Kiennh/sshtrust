import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { BrowserRouter } from 'react-router-dom';
import { App } from './App';
import { loadConfig, type AppConfig } from './config';
import './styles.css';

let config: AppConfig | null = null;
let configError = '';
try {
  config = loadConfig(import.meta.env as Record<string, string | undefined>);
} catch (e) {
  configError = e instanceof Error ? e.message : String(e);
}

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    {config ? (
      <BrowserRouter>
        <App config={config} />
      </BrowserRouter>
    ) : (
      <main className="center-card">
        <h1>Cấu hình chưa hợp lệ</h1>
        <p>{configError}</p>
      </main>
    )}
  </StrictMode>,
);
