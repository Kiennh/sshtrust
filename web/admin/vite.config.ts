import { defineConfig } from 'vitest/config';
import react from '@vitejs/plugin-react';

// Cổng 5173 cố định: redirect URI của client Keycloak và cors_origins của CA dựa vào origin này.
export default defineConfig({
  plugins: [react()],
  server: { port: 5173, strictPort: true },
  test: {
    environment: 'node',
    include: ['src/**/*.test.{ts,tsx}'],
    setupFiles: ['./src/test/setup.ts'],
  },
});
