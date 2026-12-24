import { defineConfig } from 'vitest/config'
import react from '@vitejs/plugin-react'
import { fileURLToPath, URL } from 'node:url'
import { precompress } from './plugins/precompress'

export default defineConfig({
  plugins: [react(), precompress()],
  base: '/',
  build: {
    rollupOptions: {
      output: {
        // Kept apart so that an update of the application leaves them cached.
        manualChunks: (id) => /node_modules\/(react|react-dom|react-router|react-router-dom|scheduler)\//.test(id)
          ? 'react' : undefined,
      },
    },
  },
  resolve: {
    alias: {
      '@': fileURLToPath(new URL('./src', import.meta.url)),
    },
  },
  test: {
    environment: 'jsdom',
    environmentOptions: { jsdom: { url: 'https://link2nas.test/' } },
    // Stylesheets are stubbed in tests, except the tokens the contrast test reads.
    css: { include: [/tokens\.css/] },
  },
  server: {
    proxy: {
      '/api': 'http://localhost:5000',
    },
  },
})
