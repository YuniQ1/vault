import { defineConfig } from 'vite';

// 部署在 https://linkee.top/vault/（base 固定，避免资源 404）。
// M0 不引入 React 插件：Vite 内置 esbuild 可转 TSX；M4 再按需加插件。
export default defineConfig({
  base: '/vault/',
  server: {
    proxy: { '/vault/api': 'http://127.0.0.1:18080' },
  },
});
