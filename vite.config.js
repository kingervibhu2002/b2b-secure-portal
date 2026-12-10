import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// In dev the Vite server proxies API calls to Spring Boot, so the browser sees one origin (no CORS needed).
// In production put both behind the same gateway, or set CORS on the backend (b2b.cors.allowed-origins).
const backend = process.env.BACKEND_URL || 'http://localhost:8080';

// The browser talks to Vite same-origin. The forwarded request would still carry the browser's Origin header,
// which Spring would treat as a cross-origin call from an unlisted origin (403), so the proxy drops it.
const target = {
  target: backend,
  configure: (proxy) => proxy.on('proxyReq', (proxyReq) => proxyReq.removeHeader('origin')),
};

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      '/auth': target,
      '/session': target,
      '/api': target,
    },
  },
  test: {
    environment: 'node',
    include: ['src/**/*.test.js'],
  },
});
