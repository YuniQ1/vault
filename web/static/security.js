/* 066 安全中心：同屏标签、深链与验证命令复制。 */
(() => {
  'use strict';
  const tabs = Array.from(document.querySelectorAll('[data-security-tab]'));
  const ids = tabs.map((tab) => tab.dataset.securityTab);

  function select(id, { focus = false, history = true } = {}) {
    if (!ids.includes(id)) id = 'boundary';
    for (const tab of tabs) {
      const active = tab.dataset.securityTab === id;
      tab.setAttribute('aria-selected', String(active));
      tab.tabIndex = active ? 0 : -1;
      if (active && focus) tab.focus();
    }
    for (const panel of document.querySelectorAll('.security-section[role="tabpanel"]')) {
      panel.classList.toggle('hidden', panel.id !== id);
    }
    const content = document.querySelector('.security-content');
    if (content) content.scrollTop = 0;
    if (history) window.history.replaceState(null, '', `#${id}`);
    document.title = `${tabs.find((tab) => tab.dataset.securityTab === id).textContent} · 安全中心 · Linkee Vault`;
  }

  for (const tab of tabs) {
    tab.addEventListener('click', () => select(tab.dataset.securityTab));
    tab.addEventListener('keydown', (event) => {
      let index = tabs.indexOf(tab);
      if (event.key === 'ArrowRight') index = (index + 1) % tabs.length;
      else if (event.key === 'ArrowLeft') index = (index - 1 + tabs.length) % tabs.length;
      else if (event.key === 'Home') index = 0;
      else if (event.key === 'End') index = tabs.length - 1;
      else return;
      event.preventDefault();
      select(tabs[index].dataset.securityTab, { focus: true });
    });
  }

  for (const link of document.querySelectorAll('a[href^="#"]')) {
    link.addEventListener('click', (event) => {
      const id = link.getAttribute('href').slice(1);
      if (!ids.includes(id)) return;
      event.preventDefault();
      select(id);
    });
  }

  function copyText(value) {
    if (navigator.clipboard && navigator.clipboard.writeText) return navigator.clipboard.writeText(value);
    return new Promise((resolve, reject) => {
      const area = document.createElement('textarea');
      area.value = value; area.className = 'clipboard-helper'; area.setAttribute('readonly', '');
      document.body.appendChild(area); area.select();
      let ok = false;
      try { ok = document.execCommand('copy'); } catch { ok = false; }
      area.remove(); ok ? resolve() : reject(new Error('copy failed'));
    });
  }

  document.querySelectorAll('.verify-steps code').forEach((code) => {
    const button = document.createElement('button');
    button.type = 'button'; button.className = 'secondary verify-copy copy-morph'; button.textContent = '复制';
    button.setAttribute('aria-label', '复制这条验证命令');
    button.addEventListener('click', async () => {
      try {
        await copyText(code.textContent.trim());
        button.dataset.copied = 'true';
        button.textContent = '已复制 ✓';
        setTimeout(() => { delete button.dataset.copied; button.textContent = '复制'; }, 1800);
      } catch {
        button.textContent = '复制失败，请手动选择';
      }
    });
    code.parentElement.insertBefore(button, code.nextSibling);
  });

  select(location.hash.slice(1), { history: false });
})();
