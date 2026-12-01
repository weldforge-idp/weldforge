import { defineConfig } from 'vitest/config'

// Vitest config, separate from vite.config.ts on purpose: it does NOT load
// @vitejs/plugin-react, whose Plugin type (resolved against a second Vite copy)
// trips defineConfig's overload. JSX for the React Testing Library unit tests
// is handled by esbuild's automatic runtime, which is all they need.
export default defineConfig({
  esbuild: { jsx: 'automatic' },
  test: {
    globals: true,
    environment: 'jsdom',
    setupFiles: './src/setupTests.ts',
    css: false,
  },
})
