import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

export default defineConfig({
  plugins: [react()],
  build: {
    outDir: '../src/attack_forecasting/web_dist',
    emptyOutDir: true,
    sourcemap: false,
    target: 'es2022',
  },
  server: {
    port: 5173,
    strictPort: true,
    proxy: {
      // attack-demo serves the API on 8799; the proxy pointed at a port
      // nothing has ever listened on, so `npm run dev` failed every request.
      '/api': 'http://127.0.0.1:8799',
    },
  },
})
