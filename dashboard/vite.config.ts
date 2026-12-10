import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

const engineTarget = process.env.VITE_ENGINE_PROXY || 'http://127.0.0.1:9000';

export default defineConfig({
  plugins: [react()],
  server: {
    host: '0.0.0.0',
    port: 3001,
    proxy: {
      '/api': {
        target: engineTarget,
        changeOrigin: true,
      },
      '/health': {
        target: engineTarget,
        changeOrigin: true,
      },
      '/ws': {
        target: engineTarget.replace(/^http/, 'ws'),
        ws: true,
        changeOrigin: true,
      },
    },
  },
  preview: {
    host: '0.0.0.0',
    port: 3001,
  },
});
