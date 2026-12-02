import { StrictMode } from 'react';
import { I18nextProvider } from 'react-i18next';
import { createRoot } from 'react-dom/client';
import { BrowserRouter } from 'react-router-dom';
import { App } from './App';
import { PopupCallback } from './auth/PopupCallback';
import { POPUP_CALLBACK_PATH } from './auth/AuthProvider';
import { CenterCard } from './components/ui';
import i18n, { initializeI18n } from './i18n';
import { loadConfig, type AppConfig } from './config';
import { followColorScheme } from './lib/theme';
import '@tabler/core/dist/css/tabler.min.css';
import '@tabler/icons-webfont/dist/tabler-icons.min.css';
import './styles.css';

initializeI18n();
followColorScheme(document.documentElement, window.matchMedia('(prefers-color-scheme: dark)'));

let config: AppConfig | null = null;
let configError = '';
try {
  config = loadConfig(import.meta.env as Record<string, string | undefined>);
} catch (e) {
  configError = e instanceof Error ? e.message : String(e);
}

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <I18nextProvider i18n={i18n}>
      {config && window.location.pathname === POPUP_CALLBACK_PATH ? (
        <PopupCallback config={config} />
      ) : config ? (
        <BrowserRouter>
          <App config={config} />
        </BrowserRouter>
      ) : (
        <CenterCard title={i18n.t('common.invalidConfig')}>
          <p className="mb-0">{configError}</p>
        </CenterCard>
      )}
    </I18nextProvider>
  </StrictMode>,
);
