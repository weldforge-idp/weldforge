/// <reference types="vitest/config" />
import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// The admin SPA. `VITE_API_BASE` lets the dev server point at a running
// backend; in the built image it is same-origin (the ingress forwards /api,
// /t/, /saml2, /scim, /health to the backend and everything else here).
//
// defineConfig is imported from 'vite' (not 'vitest/config') to keep the
// plugin types aligned with the resolved Vite; the triple-slash reference
// above augments the config type with the `test` field.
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
  test: {
    globals: true,
    environment: 'jsdom',
    setupFiles: './src/setupTests.ts',
    css: false,
  },
})
