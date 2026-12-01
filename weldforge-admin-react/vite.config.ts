import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// The admin SPA build config. Test config lives in vitest.config.ts (kept
// separate so this file carries no `test` field and type-checks cleanly).
// `VITE_API_BASE` lets the dev server point at a running backend; in the built
// image it is same-origin (the ingress forwards /api, /t/, /saml2, /scim,
// /health to the backend and everything else here).
export default defineConfig({
  plugins: [react()],
  server: {
    port: 4210,
    proxy: {
      '/api': { target: 'http://localhost:8076', changeOrigin: true },
    },
  },
  build: {
    outDir: 'dist',
    sourcemap: false,
  },
})
