/// <reference types="vitest/config" />
import { defineConfig } from 'vitest/config'
import react from '@vitejs/plugin-react'

// The admin SPA. `VITE_API_BASE` lets the dev server point at a running
// backend; in the built image it is same-origin (the ingress forwards /api,
// /t/, /saml2, /scim, /health to the backend and everything else here).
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
