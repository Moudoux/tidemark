import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

// In dev, the Rust backend runs on :8080 and Vite proxies API + MCP calls to it.
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      '/api': 'http://localhost:8080',
      '/mcp': 'http://localhost:8080',
    },
  },
  build: {
    outDir: 'dist',
    chunkSizeWarningLimit: 900,
  },
})
