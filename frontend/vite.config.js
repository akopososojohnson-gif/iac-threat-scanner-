import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// Get API URL from environment or use default
const API_URL = process.env.VITE_API_URL || 'http://127.0.0.1:8000'

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    host: '0.0.0.0',
    proxy: {
      '/api': {
        target: API_URL,
        changeOrigin: true,
      },
      '/auth': {
        target: API_URL,
        changeOrigin: true,
      },
    },
  },
})
