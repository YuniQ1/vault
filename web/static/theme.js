// Linkee Vault 主题切换（060 棱镜）：浅色 / 深色手动切换，未选择时跟随系统。
// 主题偏好只存 localStorage 的这个键；页面 secret 相关代码（app.js）不使用任何本地存储。
(() => {
  'use strict';
  const KEY = 'prism-theme';
  const root = document.documentElement;
  const darkMq = window.matchMedia('(prefers-color-scheme: dark)');

  // 在绘制前恢复用户选择，避免主题闪烁；未选择时不写属性，交给系统偏好。
  try {
    const stored = window.localStorage.getItem(KEY);
    if (stored === 'light' || stored === 'dark') root.setAttribute('data-theme', stored);
  } catch { /* 本地存储不可用（如隐私模式）时静默跟随系统 */ }

  const currentMode = () => root.getAttribute('data-theme') || (darkMq.matches ? 'dark' : 'light');

  function syncButtons() {
    const dark = currentMode() === 'dark';
    for (const btn of document.querySelectorAll('.theme-toggle')) {
      btn.setAttribute('aria-pressed', String(dark));
      btn.setAttribute('aria-label', dark ? '切换到浅色模式' : '切换到深色模式');
      const label = btn.querySelector('.theme-toggle-label');
      if (label) label.textContent = dark ? '浅色' : '深色';
    }
  }

  function bind() {
    for (const btn of document.querySelectorAll('.theme-toggle')) {
      btn.addEventListener('click', () => {
        const next = currentMode() === 'dark' ? 'light' : 'dark';
        root.setAttribute('data-theme', next);
        try { window.localStorage.setItem(KEY, next); } catch { /* 忽略 */ }
        syncButtons();
      });
    }
    syncButtons();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', bind);
  } else {
    bind();
  }
  if (darkMq.addEventListener) {
    darkMq.addEventListener('change', () => {
      try {
        if (!window.localStorage.getItem(KEY)) syncButtons();
      } catch { /* 忽略 */ }
    });
  }
})();
