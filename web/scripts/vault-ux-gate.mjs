/* Vault 066 UX 质量门：只能由 ego-browser 执行浏览器操作。
 * 用法一：vault-ux-gate.sh <BASE_URL> <OUT_DIR>
 * 用法二：node scripts/vault-ux-gate.mjs --local（自动调用 ego-browser）
 */
import fs from 'node:fs/promises';
import { spawn } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const local = typeof process !== 'undefined' && process.argv.includes('--local') && typeof taskSpace === 'undefined';
if (local) {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const source = await fs.readFile(path.join(here, 'vault-ux-gate.mjs'), 'utf8');
  const base = process.env.VAULT_UX_BASE || 'http://127.0.0.1:38181';
  const out = process.env.VAULT_UX_OUT || path.resolve(here, '../../../../tasks/20261212-02-vault-single-viewport-workspace/verification/ux-gate');
  const rendered = source.replaceAll('__BASE__', base).replaceAll('__OUT__', out);
  const child = spawn('ego-browser', ['nodejs'], { stdio: ['pipe', 'inherit', 'inherit'] });
  child.stdin.end(rendered);
  const code = await new Promise((resolve) => child.on('close', resolve));
  process.exitCode = code || 0;
} else {
  const BASE = '__BASE__';
  const OUT = '__OUT__';
  const VIEWPORTS = [
    ['desktop', 1440, 900], ['laptop', 1024, 768], ['tablet', 768, 1024],
    ['mobile', 390, 844], ['small-mobile', 360, 800],
  ];
  const ROUTES = [
    ['home', '/vault/#/home'], ['credentials', '/vault/#/credentials'], ['ai', '/vault/#/ai'],
    ['audit', '/vault/#/audit'], ['devices', '/vault/#/devices'], ['changes', '/vault/#/changes'],
  ];
  await fs.mkdir(OUT, { recursive: true });
  const task = await taskSpace('066 vault single viewport quality gate');
  const page = task.page('p1');
  console.log(`ego taskSpaceId=${task.spaceId}`);
  await page.cdp('Network.setCacheDisabled', { cacheDisabled: true });
  await page.cdp('Runtime.enable');

  async function viewport(w, h) {
    await page.cdp('Emulation.setDeviceMetricsOverride', { width: w, height: h, deviceScaleFactor: 1, mobile: w < 500 });
  }
  async function settle(ms = 650) { await page.waitForTimeout(ms); }
  async function evaluate(fn, arg = null) { return await page.evaluate(fn, arg); }
  async function key(key, code, virtualKey) {
    await page.cdp('Input.dispatchKeyEvent', { type: 'keyDown', key, code, windowsVirtualKeyCode: virtualKey });
    await page.cdp('Input.dispatchKeyEvent', { type: 'keyUp', key, code, windowsVirtualKeyCode: virtualKey });
  }

  async function measure(name, mode) {
    return await evaluate(({ name, mode }) => {
      const visible = (el) => {
        const rect = el.getBoundingClientRect(); const style = getComputedStyle(el);
        return rect.width > 0 && rect.height > 0 && style.visibility !== 'hidden' && style.display !== 'none';
      };
      const label = (el) => (el.getAttribute('aria-label') || el.innerText || el.textContent || el.id || el.tagName).trim().replace(/\s+/g, ' ').slice(0, 80);
      const active = document.querySelector('.tab-panel:not(.hidden), #login-gate:not(.hidden), .security-main') || document.querySelector('main');
      const doc = document.documentElement;
      const before = { x: scrollX, y: scrollY };
      window.scrollTo(80, 160); doc.scrollTop = 160; document.body.scrollTop = 160;
      const afterScrollTo = { x: scrollX, y: scrollY };
      const smallTargets = Array.from(document.querySelectorAll('a[href],button,input,select,summary,[role="tab"]')).filter(visible).map((el) => {
        const r = el.getBoundingClientRect(); return { label: label(el), w: +r.width.toFixed(1), h: +r.height.toFixed(1) };
      }).filter((r) => r.w < 43.9 || r.h < 43.9);
      const offscreenControls = Array.from(document.querySelectorAll('a[href],button,input,select,summary,[role="tab"]')).filter(visible).filter((el) => !el.closest('[data-scroll-region], .support-panel, .sidebar')).filter((el) => !el.classList.contains('skip-link') || el === document.activeElement).map((el) => {
        const r = el.getBoundingClientRect(); return { label: label(el), rect: [r.left, r.top, r.right, r.bottom] };
      }).filter((r) => r.rect[0] < -1 || r.rect[1] < -1 || r.rect[2] > innerWidth + 1 || r.rect[3] > innerHeight + 1);
      const unexpectedScrollers = Array.from(document.querySelectorAll('body *')).filter(visible).filter((el) => {
        const style = getComputedStyle(el); const scrollable = /(auto|scroll)/.test(style.overflowY) && el.scrollHeight > el.clientHeight + 1;
        return scrollable && !el.closest('[data-scroll-region], .support-root, .sidebar');
      }).map(label);
      const clippedRows = [];
      const failures = [];
      for (const viewport of document.querySelectorAll('.list-viewport')) {
        if (!visible(viewport)) continue;
        const outer = viewport.getBoundingClientRect();
        for (const row of viewport.querySelectorAll('.item-card,.event-row,.device-card,.change-row')) {
          const r = row.getBoundingClientRect();
          if (r.top < outer.top - 1 || r.bottom > outer.bottom + 1 || r.bottom > innerHeight + 1) clippedRows.push({ list: viewport.id, top: r.top, bottom: r.bottom, outerTop: outer.top, outerBottom: outer.bottom });
        }
      }
      for (const panel of document.querySelectorAll('.recent-panel')) {
        if (!visible(panel)) continue;
        const outer = panel.getBoundingClientRect();
        for (const row of panel.querySelectorAll('.recent-row')) {
          if (!visible(row)) continue;
          const r = row.getBoundingClientRect();
          if (r.top < outer.top - 1 || r.bottom > outer.bottom + 1 || r.bottom > innerHeight + 1) clippedRows.push({ list: panel.id || 'recent-panel', top: r.top, bottom: r.bottom, outerTop: outer.top, outerBottom: outer.bottom });
        }
      }
      const primary = Array.from(active.querySelectorAll('.btn:not(.secondary):not(.danger)')).filter(visible).map(label);
      const support = document.querySelector('.support-toggle');
      if (support && visible(support)) {
        const a = support.getBoundingClientRect();
        for (const button of document.querySelectorAll('.tab-panel:not(.hidden) .pager button')) {
          if (!visible(button)) continue; const b = button.getBoundingClientRect();
          if (Math.min(a.right, b.right) > Math.max(a.left, b.left) && Math.min(a.bottom, b.bottom) > Math.max(a.top, b.top)) failures.push(`support overlaps pager: ${label(button)}`);
        }
      }
      const h1 = Array.from(active.querySelectorAll('h1')).filter(visible).map(label);
      const credentialCount = document.querySelectorAll('#credential-list .item-card').length;
      if (doc.scrollWidth > innerWidth + 1 || doc.scrollHeight > innerHeight + 1) failures.push(`document ${doc.scrollWidth}x${doc.scrollHeight} > ${innerWidth}x${innerHeight}`);
      if (afterScrollTo.x !== 0 || afterScrollTo.y !== 0) failures.push(`scrollTo moved to ${afterScrollTo.x},${afterScrollTo.y}`);
      if (smallTargets.length) failures.push(`${smallTargets.length} small targets`);
      if (offscreenControls.length) failures.push(`${offscreenControls.length} offscreen controls`);
      if (unexpectedScrollers.length) failures.push(`unexpected scrollers: ${unexpectedScrollers.join(',')}`);
      if (clippedRows.length) failures.push(`${clippedRows.length} clipped rows`);
      if (primary.length > 1) failures.push(`${primary.length} primary actions`);
      if (h1.length !== 1) failures.push(`${h1.length} visible h1`);
      if (name === 'credentials' && mode === 'desktop' && credentialCount < 12) failures.push(`desktop credential rows ${credentialCount} < 12`);
      if (name === 'credentials' && mode === 'mobile' && (credentialCount < 4 || credentialCount > 6)) failures.push(`mobile credential rows ${credentialCount} outside 4-6`);
      return {
        name, mode, url: location.href, viewport: [innerWidth, innerHeight], document: [doc.scrollWidth, doc.scrollHeight],
        before, afterScrollTo, smallTargets, offscreenControls, unexpectedScrollers, clippedRows,
        primary, h1, credentialCount, failures,
        pager: document.querySelector('.tab-panel:not(.hidden) .pager') ? getComputedStyle(document.querySelector('.tab-panel:not(.hidden) .pager')).display : null,
      };
    }, { name, mode });
  }

  const results = [];
  async function snap(name, mode) {
    await settle();
    const result = await measure(name, mode);
    await key('End', 'End', 35); await page.waitForTimeout(60);
    result.afterEndKey = await evaluate(() => scrollY);
    await page.cdp('Input.dispatchMouseEvent', { type: 'mouseWheel', x: 100, y: 200, deltaX: 0, deltaY: 500 }); await page.waitForTimeout(60);
    result.afterWheel = await evaluate(() => scrollY);
    if (result.afterEndKey !== 0 || result.afterWheel !== 0) result.failures.push(`keyboard/wheel scroll: ${result.afterEndKey}/${result.afterWheel}`);
    results.push(result);
    await evaluate(() => { if (document.activeElement?.classList.contains('skip-link')) document.activeElement.blur(); });
    await page.screenshot({ path: `${OUT}/${mode}-${name}.png` });
    return result;
  }

  for (const [mode, w, h] of VIEWPORTS) {
    await viewport(w, h);
    await page.goto(`${BASE}/vault/`, { timeout: 45000 }); await snap('login', mode);
    await page.goto(`${BASE}/vault/security`, { timeout: 45000 }); await snap('security', mode);
  }
  if (BASE.includes('127.0.0.1') || BASE.includes('localhost')) {
    await page.goto(`${BASE}/vault/auth/dev-login?account=aaaaaaaa-1111-2222-3333-444444444444`, { timeout: 30000 }); await settle(300);
  }
  for (const [mode, w, h] of VIEWPORTS) {
    await viewport(w, h);
    for (const [name, route] of ROUTES) { await page.goto(`${BASE}${route}`, { timeout: 45000 }); await snap(name, mode); }
  }

  const interactions = [];
  async function scenario(name, fn) {
    try { const detail = await fn(); interactions.push({ name, pass: true, detail }); }
    catch (error) { interactions.push({ name, pass: false, error: String(error && error.message || error) }); }
  }
  const assert = (condition, message) => { if (!condition) throw new Error(message); };

  await viewport(1440, 900);
  await scenario('login-guide-focus-return', async () => {
    await page.goto(`${BASE}/vault/`, { timeout: 30000 }); await settle();
    await evaluate(() => document.getElementById('gate-guide-open').click());
    assert(await evaluate(() => !document.getElementById('task-overlay').classList.contains('hidden')), 'guide did not open');
    await key('Escape', 'Escape', 27);
    assert(await evaluate(() => document.getElementById('task-overlay').classList.contains('hidden')), 'guide did not close');
    return '使用指南可打开并用 Escape 关闭';
  });

  await scenario('home-search-empty-and-detail-unlock', async () => {
    await page.goto(`${BASE}/vault/#/home`, { timeout: 30000 }); await settle();
    await evaluate(() => { const input = document.getElementById('home-search'); input.value = '不存在'; input.dispatchEvent(new Event('input', { bubbles: true })); }); await settle(700);
    assert(await evaluate(() => document.querySelector('#home-credential-list .empty-title')?.textContent.includes('没有符合')), 'empty search missing');
    assert(await evaluate(() => document.getElementById('home-pager').getBoundingClientRect().height > 0), 'pager disappeared');
    await evaluate(() => { document.querySelector('#home-credential-list .empty-state button').click(); }); await settle(700);
    await evaluate(() => document.querySelector('#home-credential-list .cred-action button').click());
    assert(await evaluate(() => !document.getElementById('task-overlay').classList.contains('hidden')), 'detail did not open');
    await evaluate(() => document.querySelector('#task-content [data-copy-field]').click());
    assert(await evaluate(() => !document.getElementById('unlock-overlay').classList.contains('hidden')), 'unlock did not open');
    await evaluate(() => { document.getElementById('master-password').value = 'example-not-a-real-password'; document.getElementById('unlock-btn').click(); }); await settle(1500);
    const failure = await evaluate(() => ({ open: !document.getElementById('unlock-overlay').classList.contains('hidden'), error: document.getElementById('unlock-error').textContent, search: document.getElementById('home-search').value }));
    assert(failure.open && failure.error, `expected honest unlock failure: ${JSON.stringify(failure)}`);
    await key('Escape', 'Escape', 27); await settle(100);
    assert(await evaluate(() => !document.getElementById('task-overlay').classList.contains('hidden')), 'selected detail was not restored');
    await key('Escape', 'Escape', 27);
    return failure;
  });

  await scenario('credential-pagination-and-filter', async () => {
    await page.goto(`${BASE}/vault/#/credentials`, { timeout: 30000 }); await settle(900);
    const first = await evaluate(() => document.querySelector('#credential-list .item-title').textContent);
    await evaluate(() => document.getElementById('credential-next').click()); await settle(700);
    const second = await evaluate(() => document.querySelector('#credential-list .item-title').textContent);
    assert(first !== second, 'next page did not replace rows');
    await evaluate(() => { const input = document.getElementById('credential-search'); input.value = '业务条目-01'; input.dispatchEvent(new Event('input', { bubbles: true })); }); await settle(700);
    assert(await evaluate(() => document.getElementById('credential-page-info').textContent.includes('第 1')), 'filter did not reset page');
    return { first, second };
  });

  await scenario('audit-and-device-pagination', async () => {
    await page.goto(`${BASE}/vault/#/audit`, { timeout: 30000 }); await settle(900);
    await evaluate(() => document.getElementById('audit-next').click()); await settle(600);
    assert(await evaluate(() => document.getElementById('audit-page-info').textContent.includes('第 2')), 'audit next failed');
    await page.goto(`${BASE}/vault/#/devices`, { timeout: 30000 }); await settle(900);
    await evaluate(() => document.getElementById('device-next').click()); await settle(200);
    assert(await evaluate(() => document.getElementById('device-page-info').textContent.includes('第 2')), 'device next failed');
    await evaluate(() => document.querySelector('#device-list .device-card button').click());
    assert(await evaluate(() => !document.getElementById('modal-overlay').classList.contains('hidden')), 'device confirmation missing');
    await key('Escape', 'Escape', 27); return '审计与设备翻页、危险确认正常';
  });

  await scenario('changes-cursor-roundtrip', async () => {
    await page.goto(`${BASE}/vault/#/changes`, { timeout: 30000 }); await settle(900);
    const first = await evaluate(() => document.querySelector('#change-list .change-title').textContent);
    await evaluate(() => document.getElementById('change-next').click()); await settle(650);
    const next = await evaluate(() => document.querySelector('#change-list .change-title').textContent);
    assert(first !== next, 'change next did not replace page');
    assert(await evaluate(() => !document.getElementById('change-prev').disabled), 'previous cursor unavailable');
    await evaluate(() => document.getElementById('change-prev').click()); await settle(650);
    const restored = await evaluate(() => document.querySelector('#change-list .change-title').textContent);
    assert(first === restored, 'cursor previous did not restore first page');
    return { first, next, restored };
  });

  await scenario('ai-tabs-and-recent-pagination', async () => {
    await page.goto(`${BASE}/vault/#/ai`, { timeout: 30000 }); await settle();
    await evaluate(() => document.getElementById('ai-tab-boundary').click());
    assert(await evaluate(() => !document.getElementById('ai-panel-boundary').classList.contains('hidden')), 'AI boundary tab failed');
    await evaluate(() => document.getElementById('ai-tab-recent').click()); await settle(700);
    assert(await evaluate(() => !document.getElementById('ai-panel-recent').classList.contains('hidden')), 'AI recent tab failed');
    assert(await evaluate(() => document.getElementById('ai-pager').getBoundingClientRect().height > 0), 'AI pager missing');
    return '三个标签与自动分页可达';
  });

  await scenario('security-tabs-keyboard-and-deeplink', async () => {
    await page.goto(`${BASE}/vault/security#threat-model`, { timeout: 30000 }); await settle();
    assert(await evaluate(() => !document.getElementById('threat-model').classList.contains('hidden')), 'deep link failed');
    await evaluate(() => document.getElementById('security-tab-threat-model').focus()); await key('Home', 'Home', 36);
    assert(await evaluate(() => !document.getElementById('boundary').classList.contains('hidden')), 'Home key failed');
    await key('End', 'End', 35);
    assert(await evaluate(() => !document.getElementById('threat-model').classList.contains('hidden')), 'End key failed');
    await evaluate(() => { document.getElementById('security-tab-open-source').click(); document.querySelector('#open-source .evidence-disclosure summary').click(); });
    assert(await evaluate(() => document.querySelector('#open-source .evidence-disclosure').open), 'evidence did not expand');
    assert(await evaluate(() => document.querySelectorAll('#open-source .verify-copy').length === 4), 'copy controls missing');
    return '深链、方向键/Home/End、证据展开正常';
  });

  await scenario('mobile-small-height-and-zoom', async () => {
    await viewport(390, 844); await page.goto(`${BASE}/vault/#/credentials`, { timeout: 30000 }); await settle(800);
    const normal = await measure('credentials-zoom', 'mobile');
    await page.cdp('Emulation.setPageScaleFactor', { pageScaleFactor: 2 }); await settle(300);
    const zoom = await evaluate(() => ({ doc: [document.documentElement.scrollWidth, document.documentElement.scrollHeight], viewport: [innerWidth, innerHeight], visual: [visualViewport.width, visualViewport.height], scroll: scrollY }));
    assert(zoom.scroll === 0 && zoom.doc[0] <= zoom.viewport[0] + 1 && zoom.doc[1] <= zoom.viewport[1] + 1, '200% zoom caused document overflow');
    await page.cdp('Emulation.setPageScaleFactor', { pageScaleFactor: 1 }); await viewport(390, 420); await settle(500);
    await evaluate(() => document.getElementById('credential-search').focus());
    const keyboard = await evaluate(() => { const input = document.getElementById('credential-search').getBoundingClientRect(); const button = document.getElementById('credential-search-btn').getBoundingClientRect(); return { input: [input.top, input.bottom], button: [button.top, button.bottom], height: innerHeight }; });
    assert(keyboard.input[0] >= 0 && keyboard.input[1] <= keyboard.height && keyboard.button[1] <= keyboard.height, 'soft keyboard obscured search controls');
    return { normalRows: normal.credentialCount, zoom, keyboard };
  });

  await scenario('empty-error-and-retry-recovery', async () => {
    if (!BASE.includes('127.0.0.1') && !BASE.includes('localhost')) return '仅本地模拟夹具执行';
    const setMode = async (mode) => {
      const response = await fetch('http://127.0.0.1:38182/__mode', { method: 'POST', body: mode });
      assert(response.ok, `fixture mode ${mode} failed`);
    };
    await viewport(390, 844);
    try {
      await setMode('empty'); await page.goto(`${BASE}/vault/?state=empty#/credentials`, { timeout: 30000 }); await settle(850);
      assert(await evaluate(() => document.querySelector('#credential-list .empty-title')?.textContent.includes('还没有条目')), 'empty state missing');
      assert(await evaluate(() => document.getElementById('credential-pager').getBoundingClientRect().height > 0), 'empty state pager missing');
      await setMode('error'); await page.goto(`${BASE}/vault/?state=error#/credentials`, { timeout: 30000 }); await settle(850);
      assert(await evaluate(() => !document.getElementById('credential-error').classList.contains('hidden')), 'error panel missing');
      assert(await evaluate(() => document.querySelector('#credential-list .empty-title')?.textContent.includes('加载失败')), 'error list feedback missing');
      await setMode('normal'); await evaluate(() => document.getElementById('credential-retry').click()); await settle(900);
      assert(await evaluate(() => document.querySelectorAll('#credential-list .item-card').length >= 4), 'retry did not restore rows');
      assert(await evaluate(() => document.getElementById('credential-error').classList.contains('hidden')), 'error panel did not close');
      return '空态、错误态、原位重试与固定分页正常';
    } finally { await setMode('normal'); }
  });

  await scenario('slow-response-cannot-overwrite-new-search', async () => {
    if (!BASE.includes('127.0.0.1') && !BASE.includes('localhost')) return '仅本地模拟夹具执行';
    await viewport(1440, 900); await page.goto(`${BASE}/vault/?state=slow#/credentials`, { timeout: 30000 }); await settle(800);
    await evaluate(() => { const input = document.getElementById('credential-search'); input.value = '__slow__'; input.dispatchEvent(new Event('input', { bubbles: true })); });
    await settle(450);
    await evaluate(() => { const input = document.getElementById('credential-search'); input.value = '业务条目-02'; input.dispatchEvent(new Event('input', { bubbles: true })); });
    await settle(1500);
    const current = await evaluate(() => ({ query: document.getElementById('credential-search').value, titles: Array.from(document.querySelectorAll('#credential-list .item-title')).map((el) => el.textContent) }));
    assert(current.query === '业务条目-02' && current.titles.length === 1 && current.titles[0].includes('02'), `stale response won: ${JSON.stringify(current)}`);
    return current;
  });

  await scenario('dark-long-title-and-reduced-motion', async () => {
    await page.cdp('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-reduced-motion', value: 'reduce' }] });
    await viewport(390, 844); await page.goto(`${BASE}/vault/?state=dark#/credentials`, { timeout: 30000 }); await settle(800);
    await evaluate(() => { if (document.documentElement.getAttribute('data-theme') !== 'dark') document.querySelector('.theme-toggle').click(); });
    await evaluate(() => { const input = document.getElementById('credential-search'); input.value = '超长名称'; input.dispatchEvent(new Event('input', { bubbles: true })); }); await settle(850);
    await evaluate(() => document.querySelector('#credential-list .cred-action button').click()); await settle(100);
    const detail = await evaluate(() => ({ title: document.getElementById('task-title').textContent, reduced: matchMedia('(prefers-reduced-motion: reduce)').matches, dark: document.documentElement.getAttribute('data-theme'), overflow: document.documentElement.scrollWidth > innerWidth || document.documentElement.scrollHeight > innerHeight }));
    assert(detail.title.includes('完整标题') && detail.reduced && detail.dark && !detail.overflow, `dark/long/reduced failed: ${JSON.stringify(detail)}`);
    await key('Escape', 'Escape', 27);
    await page.cdp('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-reduced-motion', value: '' }] });
    return detail;
  });

  await fs.writeFile(`${OUT}/metrics.json`, JSON.stringify(results, null, 2));
  await fs.writeFile(`${OUT}/interactions.json`, JSON.stringify(interactions, null, 2));
  const failed = results.filter((result) => result.failures.length);
  const failedInteractions = interactions.filter((result) => !result.pass);
  const summary = results.map((r) => `| ${r.name} | ${r.mode} | ${r.document.join('×')} | ${r.credentialCount || '—'} | ${r.failures.length ? `FAIL: ${r.failures.join('; ')}` : 'PASS'} |`).join('\n');
  const interactionText = interactions.map((r) => `- ${r.pass ? 'PASS' : 'FAIL'} · ${r.name}: ${r.pass ? JSON.stringify(r.detail) : r.error}`).join('\n');
  const report = `# 066 单屏 UX 质量门\n\n- Base: ${BASE}\n- At: ${new Date().toISOString()}\n- 基础组合：${results.length}/40；通过 ${results.length - failed.length}，失败 ${failed.length}。\n- 交互：通过 ${interactions.length - failedInteractions.length}，失败 ${failedInteractions.length}。\n- 真实 WASM 解锁、系统剪贴板、真实 5 分钟等待不在本模拟门内冒称通过。\n\n| 页面 | 视口 | 文档尺寸 | 条目行数 | 结果 |\n|---|---|---:|---:|---|\n${summary}\n\n## 交互回归\n\n${interactionText}\n`;
  await fs.writeFile(`${OUT}/REPORT.md`, report);
  console.log(report);
  if (failed.length || failedInteractions.length || results.length !== 40) process.exitCode = 1;
}
