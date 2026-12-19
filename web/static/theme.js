// Linkee Vault 主题切换与统一外壳（060/071 棱镜 2.0）：浅色 / 深色手动切换、跨站 linkee_theme 桥接、应用切换器与 ⌘K 面板。
// 主题偏好只存 localStorage 的主题键；页面 secret 相关代码（app.js）不使用任何本地存储。
(() => {
  'use strict';
  const SHARED_KEY = 'linkee_theme';
  const LEGACY_KEY = 'prism-theme';
  const root = document.documentElement;
  const darkMq = window.matchMedia('(prefers-color-scheme: dark)');

  function readStoredTheme() {
    try {
      const shared = window.localStorage.getItem(SHARED_KEY);
      if (shared === 'light' || shared === 'dark') return shared;
      const legacy = window.localStorage.getItem(LEGACY_KEY);
      if (legacy === 'light' || legacy === 'dark') return legacy;
    } catch { /* 本地存储不可用（如隐私模式）时静默跟随系统 */ }
    return null;
  }

  function writeStoredTheme(next) {
    try {
      window.localStorage.setItem(SHARED_KEY, next);
      window.localStorage.setItem(LEGACY_KEY, next);
    } catch { /* 忽略 */ }
  }

  // 在绘制前恢复用户选择，避免主题闪烁；未选择时不写属性，交给系统偏好。
  const initial = readStoredTheme();
  if (initial) root.setAttribute('data-theme', initial);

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

  function toggleTheme() {
    const next = currentMode() === 'dark' ? 'light' : 'dark';
    root.setAttribute('data-theme', next);
    writeStoredTheme(next);
    syncButtons();
  }

  function bindAppSwitchers() {
    const switchers = Array.from(document.querySelectorAll('details.app-switcher'));
    if (!switchers.length) return;
    document.addEventListener('click', (event) => {
      for (const sw of switchers) {
        if (sw.open && !sw.contains(event.target)) sw.open = false;
      }
    });
    document.addEventListener('keydown', (event) => {
      if (event.key !== 'Escape') return;
      for (const sw of switchers) {
        if (sw.open) {
          sw.open = false;
          const summary = sw.querySelector('summary');
          if (summary) summary.focus();
        }
      }
    });
  }

  function bindCommandPalette() {
    const overlay = document.getElementById('vault-cmd-overlay');
    if (!overlay) return;
    const input = document.getElementById('vault-cmd-input');
    const closeBtn = document.getElementById('vault-cmd-close');
    const items = Array.from(overlay.querySelectorAll('[data-cmd-item]'));
    let lastFocus = null;
    let activeIdx = 0;

    function visibleItems() {
      return items.filter((item) => !item.classList.contains('hidden'));
    }

    function highlight(idx) {
      const vis = visibleItems();
      if (!vis.length) { activeIdx = 0; return; }
      activeIdx = ((idx % vis.length) + vis.length) % vis.length;
      vis.forEach((el, i) => el.setAttribute('data-active', String(i === activeIdx)));
    }

    function filter(raw) {
      const q = (raw || '').trim().toLowerCase();
      for (const item of items) {
        const hay = (item.dataset.cmdKeywords || item.textContent || '').toLowerCase();
        item.classList.toggle('hidden', Boolean(q) && !hay.includes(q));
      }
      highlight(0);
    }

    function openPalette() {
      lastFocus = document.activeElement;
      overlay.classList.remove('hidden');
      if (input) { input.value = ''; }
      filter('');
      setTimeout(() => { if (input) input.focus(); }, 0);
    }

    function closePalette(restore = true) {
      if (overlay.classList.contains('hidden')) return;
      overlay.classList.add('hidden');
      if (restore && lastFocus && lastFocus.isConnected) lastFocus.focus();
      lastFocus = null;
    }

    function runItem(el) {
      if (!el) return;
      const action = el.dataset.cmdAction;
      const href = el.dataset.cmdHref;
      closePalette(false);
      if (action === 'toggle-theme') {
        toggleTheme();
        return;
      }
      if (href) {
        if (href.startsWith('#/')) window.location.hash = href;
        else window.location.assign(href);
      }
    }

    for (const btn of document.querySelectorAll('[data-cmd-open]')) {
      btn.addEventListener('click', openPalette);
    }
    if (closeBtn) closeBtn.addEventListener('click', () => closePalette(true));
    overlay.addEventListener('click', (event) => { if (event.target === overlay) closePalette(true); });
    items.forEach((item) => item.addEventListener('click', () => runItem(item)));
    if (input) {
      input.addEventListener('input', () => filter(input.value));
      input.addEventListener('keydown', (event) => {
        if (event.key === 'ArrowDown') { event.preventDefault(); highlight(activeIdx + 1); }
        else if (event.key === 'ArrowUp') { event.preventDefault(); highlight(activeIdx - 1); }
        else if (event.key === 'Enter') {
          event.preventDefault();
          const vis = visibleItems();
          if (vis[activeIdx]) runItem(vis[activeIdx]);
        }
      });
    }
    document.addEventListener('keydown', (event) => {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault();
        if (overlay.classList.contains('hidden')) openPalette();
        else closePalette(true);
      } else if (event.key === 'Escape' && !overlay.classList.contains('hidden')) {
        event.preventDefault();
        closePalette(true);
      }
    });
  }

  function bind() {
    for (const btn of document.querySelectorAll('.theme-toggle')) {
      btn.addEventListener('click', toggleTheme);
    }
    syncButtons();
    bindAppSwitchers();
    bindCommandPalette();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', bind);
  } else {
    bind();
  }
  if (darkMq.addEventListener) {
    darkMq.addEventListener('change', () => {
      if (!readStoredTheme()) syncButtons();
    });
  }
})();
