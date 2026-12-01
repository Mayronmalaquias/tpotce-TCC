import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// Backend que o `npm run dev` usa. Padrão: a VM local. Para testar com o
// backend rodando no próprio PC: BEEIA_BACKEND=http://127.0.0.1:8000
const BACKEND = process.env.BEEIA_BACKEND || 'http://192.168.56.101:8000'

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      '/api': BACKEND,
      '/ws':  { target: BACKEND.replace(/^http/, 'ws'), ws: true },
    },
  },
})
