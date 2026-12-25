import { defineConfig } from 'vite';

// The built UI goes where the dashboard service serves it from (dashboard/static, not committed).
export default defineConfig({
  build: { outDir: '../static', emptyOutDir: true, sourcemap: false },
  server: { proxy: { '/api': 'http://127.0.0.1:8090' } },
});
