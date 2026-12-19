// Linkee Vault · 066 单屏工作台。主密码与明文只存在本页内存，不持久化。
(() => {
  'use strict';

  const $ = (id) => document.getElementById(id);
  const esc = (value) => String(value ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const show = (el) => { if (el) el.classList.remove('hidden'); };
  const hide = (el) => { if (el) el.classList.add('hidden'); };
  const text = (el, value) => { if (el) el.textContent = String(value ?? ''); };
  const pad2 = (n) => String(n).padStart(2, '0');
  const clamp = (n, min, max) => Math.min(max, Math.max(min, n));
  const isAbort = (e) => !!e && (e.name === 'AbortError' || e.code === 20);
  const IDLE_LIMIT_MS = 5 * 60 * 1000;
  const PAGES = ['home', 'credentials', 'ai', 'audit', 'devices', 'changes'];
  const PAGE_TITLES = { home: '首页取用', credentials: '密码条目', ai: 'AI 接入', audit: '访问记录', devices: '设备', changes: '变更历史' };
  const ACTION_NAMES = { exec: 'AI 取用', read: '查看密码', copy: '复制', set: '写入密码', item_create: '新建条目', item_update: '更新条目', item_delete: '删除条目', permission_change: '修改 AI 权限', unlock: '解锁', sync: '同步', device_approve: '批准设备', device_revoke: '撤销设备', device_lock_all: '锁定所有设备' };
  const ITEM_ACTIONS = new Set(['exec', 'read', 'copy', 'set', 'item_create', 'item_update', 'item_delete', 'permission_change']);
  const WHOLE_ITEM_ACTIONS = new Set(['item_create', 'item_update', 'item_delete', 'permission_change']);
  const RECENT_ACTIONS = new Set(['exec', 'read', 'copy']);
  const REASON_NAMES = { AI_NOT_ALLOWED: '这条条目不允许 AI 使用', ITEM_NOT_FOUND: '条目不存在或已删除', NOT_FOUND: '找不到对应记录', NO_PERMISSION: '没有权限', PERMISSION_DENIED: '没有权限', DEVICE_LIMIT: '设备数量已达上限', DEVICE_NOT_ACTIVE: '设备尚未授权', DEVICE_LOCKED: '设备已被锁定', LOCKED: '已锁定，需要重新解锁', PASSWORD_WRONG: '主密码不正确', DECRYPT_FAILED: '解密失败', BAD_REQUEST: '请求内容有误', EXPIRED: '已过期' };
  const actionName = (action) => ACTION_NAMES[action] || action || '未知动作';
  const reasonText = (code) => code ? (REASON_NAMES[code] || `原因代码 ${code}`) : '';

  function fmtTime(value) {
    if (!value) return '—';
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return String(value).replace('T', ' ').slice(0, 19);
    return `${date.getFullYear()}-${pad2(date.getMonth() + 1)}-${pad2(date.getDate())} ${pad2(date.getHours())}:${pad2(date.getMinutes())}:${pad2(date.getSeconds())}`;
  }

  const state = {
    account: '', page: 'home',
    cred: {
      query: '', page: 1, pageSize: 12, loaded: false, loading: false, seq: 0, ctrl: null,
      serverRows: [], serverTotal: 0, indexPending: false, unlocked: false, plain: [],
      idleUntil: 0, lastError: '', lastErrorDetail: '', selectedId: '', unlocking: false, unlockSeq: 0,
    },
    home: { loaded: false, loading: false, seq: 0, devices: null, deviceTotal: null, auditRows: [], error: '' },
    audit: { page: 1, pageSize: 10, total: 0, rows: [], loaded: false, loading: false, seq: 0, ctrl: null, error: '', errorDetail: '' },
    ai: { page: 1, pageSize: 8, total: 0, loaded: false, loading: false, rows: [], error: '', seq: 0, ctrl: null, tab: 'guide' },
    dev: { page: 1, pageSize: 8, rows: [], loaded: false, loading: false, error: '', errorDetail: '', seq: 0 },
    changes: {
      currentBefore: null, beforeStack: [], nextBefore: null, items: [], pageNumber: 1,
      pageSize: 10, loaded: false, loading: false, error: '', errorDetail: '', notice: '', seq: 0, ctrl: null, lastDirection: 'reset',
    },
  };
  let idleTimer = null;
  let countdownTimer = null;
  let searchTimer = null;
  let vaultWasm = null;

  function friendlyMessage(status) {
    if (status === 401) return '登录状态已失效，请重新登录。';
    if (status === 403) return '没有权限执行这个操作。';
    if (status === 404) return '没有找到对应的数据。';
    if (status === 409) return '数据已被其他设备修改，请刷新后重试。';
    if (status === 429) return '操作太频繁，请稍后再试。';
    if (status >= 500) return '服务暂时不可用，请稍后重试。';
    return '请求没有成功，请稍后重试。';
  }

  async function api(path, opts = {}) {
    const res = await fetch(path, { credentials: 'same-origin', ...opts, headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) } });
    const raw = await res.text();
    let body = null;
    try { body = raw ? JSON.parse(raw) : null; } catch { body = { raw }; }
    if (!res.ok) {
      const code = body && body.error && body.error.code ? body.error.code : '';
      const err = new Error(friendlyMessage(res.status));
      err.status = res.status;
      err.code = code;
      err.detail = `HTTP ${res.status}${code ? ` · ${code}` : ''}`;
      throw err;
    }
    return body;
  }

  function toast(message) {
    const region = $('toast-region');
    if (!region) return;
    region.innerHTML = '';
    const el = document.createElement('div');
    el.className = 'toast';
    el.textContent = message;
    region.appendChild(el);
    setTimeout(() => { if (el.isConnected) el.remove(); }, 2800);
  }

  function setError(message) {
    const el = $('error');
    if (!el) return;
    text(el, message || '');
    message ? show(el) : hide(el);
  }

  function visibleFocusables(container) {
    return Array.from(container.querySelectorAll('a[href], button, input, select, textarea, [tabindex]:not([tabindex="-1"])'))
      .filter((el) => !el.disabled && el.getClientRects().length > 0 && getComputedStyle(el).visibility !== 'hidden' && !el.closest('[inert]'));
  }

  function trapFocus(event, container) {
    if (event.key !== 'Tab' || !container) return;
    const focusables = visibleFocusables(container);
    if (!focusables.length) { event.preventDefault(); container.focus(); return; }
    const first = focusables[0];
    const last = focusables[focusables.length - 1];
    if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last.focus(); }
    else if (!event.shiftKey && (document.activeElement === last || !container.contains(document.activeElement))) { event.preventDefault(); first.focus(); }
  }

  function syncOverlayBackground() {
    const open = ['task-overlay', 'unlock-overlay', 'modal-overlay'].some((id) => $(id) && !$(id).classList.contains('hidden'));
    document.body.classList.toggle('overlay-open', open);
    for (const el of document.querySelectorAll('.app-shell, #bottom-nav, .support-root')) {
      if (open) el.setAttribute('inert', ''); else el.removeAttribute('inert');
    }
  }

  let taskLastFocus = null;
  function taskOpen() { return $('task-overlay') && !$('task-overlay').classList.contains('hidden'); }
  function openTask(title, content, opts = {}) {
    if (modalOpen()) closeModal(false);
    if (unlockOpen()) closeUnlock(false, false);
    if (!taskOpen() && !opts.keepFocus) taskLastFocus = document.activeElement;
    text($('task-title'), title);
    const target = $('task-content');
    target.replaceChildren(content);
    target.scrollTop = 0;
    show($('task-overlay'));
    syncOverlayBackground();
    const focusTarget = opts.focus || $('task-close');
    setTimeout(() => { if (focusTarget && focusTarget.isConnected) focusTarget.focus(); }, 0);
  }

  function closeTask(returnFocus = true) {
    if (!taskOpen()) return;
    hide($('task-overlay'));
    $('task-content').replaceChildren();
    syncOverlayBackground();
    if (returnFocus && taskLastFocus && taskLastFocus.isConnected) taskLastFocus.focus();
    taskLastFocus = null;
  }

  let modalResolve = null;
  let modalLastFocus = null;
  let dangerGuardTimer = null;
  function clearDangerGuard() {
    if (dangerGuardTimer) { clearInterval(dangerGuardTimer); dangerGuardTimer = null; }
  }
  function modalOpen() { return $('modal-overlay') && !$('modal-overlay').classList.contains('hidden'); }
  function showModal({ title, body = '', confirmText = '确认', cancelText = '取消', danger = false, inputLabel = '', inputValue = '' }) {
    return new Promise((resolve) => {
      if (taskOpen()) closeTask(false);
      if (unlockOpen()) closeUnlock(false, false);
      if (modalOpen()) closeModal(false);
      clearDangerGuard();
      modalLastFocus = document.activeElement;
      text($('modal-title'), title);
      text($('modal-body'), body);
      text($('modal-cancel'), cancelText);
      const confirmBtn = $('modal-confirm');
      text(confirmBtn, confirmText);
      confirmBtn.className = danger ? 'btn danger' : 'btn';
      confirmBtn.disabled = false;
      if (danger && !inputLabel) {
        let remain = 2;
        confirmBtn.disabled = true;
        text(confirmBtn, `${confirmText} (${remain}s)`);
        dangerGuardTimer = setInterval(() => {
          remain -= 1;
          if (remain <= 0) {
            clearDangerGuard();
            confirmBtn.disabled = false;
            text(confirmBtn, confirmText);
          } else {
            text(confirmBtn, `${confirmText} (${remain}s)`);
          }
        }, 1000);
      }
      const wrap = $('modal-input-wrap');
      const input = $('modal-input');
      if (inputLabel) { show(wrap); text($('modal-input-label'), inputLabel); input.value = inputValue; }
      else { hide(wrap); input.value = ''; }
      show($('modal-overlay'));
      syncOverlayBackground();
      modalResolve = resolve;
      setTimeout(() => (inputLabel ? input : (danger ? $('modal-cancel') : confirmBtn)).focus(), 0);
    });
  }

  function closeModal(ok) {
    if (!modalOpen()) return;
    clearDangerGuard();
    $('modal-confirm').disabled = false;
    const hadInput = !$('modal-input-wrap').classList.contains('hidden');
    const value = $('modal-input').value;
    $('modal-input').value = '';
    hide($('modal-overlay'));
    hide($('modal-input-wrap'));
    syncOverlayBackground();
    if (modalLastFocus && modalLastFocus.isConnected) modalLastFocus.focus();
    modalLastFocus = null;
    const resolve = modalResolve;
    modalResolve = null;
    if (resolve) resolve(ok ? (hadInput ? value : true) : false);
  }

  let unlockLastFocus = null;
  let unlockReturn = null;
  function unlockOpen() { return $('unlock-overlay') && !$('unlock-overlay').classList.contains('hidden'); }
  function openUnlock(context = null) {
    if (state.cred.unlocked) { toast('保险箱已解锁，可以直接查看或复制字段'); return; }
    if (modalOpen()) closeModal(false);
    if (taskOpen()) closeTask(false);
    unlockLastFocus = document.activeElement;
    unlockReturn = context && context.itemId ? { itemId: context.itemId, fieldKey: context.fieldKey || '', page: state.page } : null;
    $('master-password').value = '';
    setUnlockStatus('主密码不上传，也不写入本地存储。');
    show($('unlock-overlay'));
    syncOverlayBackground();
    setTimeout(() => $('master-password').focus(), 0);
  }

  function closeUnlock(restore = true, restoreFocus = true) {
    if (!unlockOpen()) return;
    hide($('unlock-overlay'));
    $('master-password').value = '';
    hide($('unlock-error'));
    syncOverlayBackground();
    const context = unlockReturn;
    unlockReturn = null;
    if (restore && context && context.itemId && state.page === context.page) {
      openItemDetailById(context.itemId, context.fieldKey);
      return;
    }
    if (restoreFocus && unlockLastFocus && unlockLastFocus.isConnected) unlockLastFocus.focus();
    unlockLastFocus = null;
  }

  function renderSkeletons(container, count = 3) {
    if (!container) return;
    container.innerHTML = '';
    container.setAttribute('aria-busy', 'true');
    for (let i = 0; i < count; i += 1) {
      const card = document.createElement('div');
      card.className = 'skeleton-card';
      card.innerHTML = '<span class="skeleton skeleton-title"></span><span class="skeleton skeleton-text"></span><span class="skeleton skeleton-text short"></span>';
      container.appendChild(card);
    }
  }

  function renderEmpty(container, { title, detail = '', actionText = '', onAction = null }) {
    if (!container) return;
    container.innerHTML = '';
    container.setAttribute('aria-busy', 'false');
    const box = document.createElement('div');
    box.className = 'empty-state';
    const heading = document.createElement('p');
    heading.className = 'empty-title';
    heading.textContent = title;
    box.appendChild(heading);
    if (detail) { const p = document.createElement('p'); p.textContent = detail; box.appendChild(p); }
    if (actionText && onAction) {
      const button = document.createElement('button');
      button.type = 'button'; button.className = 'secondary'; button.textContent = actionText;
      button.addEventListener('click', onAction); box.appendChild(button);
    }
    container.appendChild(box);
  }

  function showInlineError(prefix, message, detail, onRetry) {
    text($(`${prefix}-error-text`), message);
    const det = $(`${prefix}-error-detail`);
    const code = $(`${prefix}-error-code`);
    if (det && code) { if (detail) { text(code, detail); show(det); } else { hide(det); text(code, ''); } }
    const retry = $(`${prefix}-retry`);
    if (retry) { retry.onclick = onRetry || null; onRetry ? show(retry) : hide(retry); }
    show($(`${prefix}-error`));
  }
  function hideInlineError(prefix) { hide($(`${prefix}-error`)); }

  async function initVaultWasm() {
    if (vaultWasm) return vaultWasm;
    const res = await fetch('/vault/lkv.wasm');
    if (!res.ok) throw new Error('加载解密模块失败，请刷新页面重试。');
    const bytes = await res.arrayBuffer();
    const result = await WebAssembly.instantiate(bytes, {});
    vaultWasm = result.instance.exports;
    return vaultWasm;
  }

  function wasmCall(fn, args) {
    const exports = vaultWasm;
    const allocated = [];
    const write = (data) => { const pointer = exports.lkv_alloc(data.length); allocated.push([pointer, data.length]); new Uint8Array(exports.memory.buffer).set(data, pointer); return pointer; };
    const out = fn(...args.flatMap((arg) => arg.num !== undefined ? [arg.num] : [write(arg.data), arg.data.length]));
    const memory = new Uint8Array(exports.memory.buffer);
    let end = out;
    while (memory[end] !== 0) end += 1;
    const result = new TextDecoder().decode(memory.subarray(out, end));
    exports.lkv_free_string(out);
    for (const [pointer, length] of allocated) exports.lkv_dealloc(pointer, length);
    return result;
  }

  function buildPlainItems(decrypted) {
    return decrypted.map((item) => {
      const fields = [];
      const seen = new Set();
      const push = (key, value) => { if (!key || seen.has(key)) return; seen.add(key); fields.push({ key, value: value == null ? '' : String(value), visible: false }); };
      if (item.secret && item.secret.username) push('username', item.secret.username);
      if (item.secret && item.secret.password) push('password', item.secret.password);
      for (const field of (item.secret && item.secret.fields) || []) push(field.key, field.value);
      return { id: item.item_id || '', rev: item.rev, title: item.title || '未命名', agent_scope: item.agent_scope || '', fields };
    });
  }

  function matchItem(item, query) {
    if (!query) return true;
    const q = query.toLowerCase();
    return String(item.title || '').toLowerCase().includes(q) || (item.fields || []).some((field) => String(field.key || '').toLowerCase().includes(q));
  }

  function credentialView() {
    const c = state.cred;
    const size = clamp(Number(c.pageSize) || 1, 1, 100);
    if (!c.unlocked) return { mode: 'locked', rows: c.serverRows, total: c.serverTotal, page: c.page, pages: Math.max(1, Math.ceil(c.serverTotal / size)), size };
    const filtered = c.plain.filter((item) => matchItem(item, c.query));
    const pages = Math.max(1, Math.ceil(filtered.length / size));
    c.page = clamp(c.page, 1, pages);
    const start = (c.page - 1) * size;
    return { mode: 'unlocked', rows: filtered.slice(start, start + size), total: filtered.length, pages, page: c.page, size };
  }

  function pageItems(page, pages) {
    const items = [];
    const lo = Math.max(1, page - 2);
    const hi = Math.min(pages, page + 2);
    for (let i = 1; i <= pages; i += 1) {
      if (i === 1 || i === pages || (i >= lo && i <= hi)) items.push(i);
      else if (items[items.length - 1] !== '…') items.push('…');
    }
    return items;
  }

  function renderPager(prefix, view, onGo) {
    const pager = $(`${prefix}-pager`);
    if (!pager || !view) return;
    show(pager);
    text($(`${prefix}-page-size`), `自动（${view.size} 条/页）`);
    const prev = $(`${prefix}-prev`);
    const next = $(`${prefix}-next`);
    if (prev) { prev.disabled = view.page <= 1; prev.onclick = () => { if (view.page > 1) onGo(view.page - 1); }; }
    if (next) { next.disabled = view.page >= view.pages; next.onclick = () => { if (view.page < view.pages) onGo(view.page + 1); }; }
    text($(`${prefix}-page-info`), `第 ${view.page} / ${view.pages} 页`);
    const numbers = $(`${prefix}-page-numbers`);
    if (numbers) {
      numbers.innerHTML = '';
      for (const item of pageItems(view.page, view.pages)) {
        if (item === '…') { const gap = document.createElement('span'); gap.textContent = '…'; gap.setAttribute('aria-hidden', 'true'); numbers.appendChild(gap); continue; }
        const button = document.createElement('button');
        button.type = 'button'; button.textContent = String(item); button.setAttribute('aria-label', `第 ${item} 页`);
        if (item === view.page) button.setAttribute('aria-current', 'page');
        button.onclick = () => onGo(item); numbers.appendChild(button);
      }
    }
  }

  function scopeBadge(value) {
    const badge = document.createElement('span'); badge.className = 'cred-scope';
    const labels = { allowed: '允许', needs_approval: '需批准', prohibited: '禁止' };
    badge.textContent = labels[value] || (value ? String(value) : '未接入');
    badge.title = value ? `AI 权限：${badge.textContent}` : 'AI 权限数据由客户端维护，网页端暂未接入';
    return badge;
  }

  function makeItemCard(item) {
    const id = item.id || item.item_id || '';
    const title = item.title || '未命名';
    const fields = item.fields ? item.fields.map((field) => field.key) : (item.field_keys || []);
    const card = document.createElement('article');
    card.className = 'item-card'; card.dataset.itemId = id;
    const head = document.createElement('div'); head.className = 'item-head';
    const heading = document.createElement('h3'); heading.className = 'item-title'; heading.textContent = title; heading.title = title;
    head.appendChild(heading); card.appendChild(head);
    const keys = document.createElement('div'); keys.className = 'item-keys';
    for (const key of fields.slice(0, 3)) { const chip = document.createElement('span'); chip.className = 'field-chip'; chip.textContent = key; keys.appendChild(chip); }
    card.appendChild(keys);
    card.appendChild(scopeBadge(item.agent_scope));
    const rev = document.createElement('span'); rev.className = 'cred-rev'; rev.textContent = item.rev ? `v${item.rev}` : '—'; card.appendChild(rev);
    const action = document.createElement('div'); action.className = 'cred-action';
    const button = document.createElement('button'); button.type = 'button'; button.className = 'link-btn';
    button.textContent = state.cred.unlocked ? '查看' : '详情';
    button.setAttribute('aria-label', `查看${title}的详情`); button.onclick = () => openItemDetail(item);
    action.appendChild(button); card.appendChild(action);
    return card;
  }

  function renderLockedCard(row) { const card = makeItemCard(row); card.classList.add('item-card-locked'); return card; }
  function renderUnlockedCard(item) { return makeItemCard(item); }

  function clearSearch() {
    $('credential-search').value = ''; $('home-search').value = ''; applyQuery('');
  }

  function renderCredentialCollection(prefix, view) {
    const list = $(prefix === 'credential' ? 'credential-list' : `${prefix}-credential-list`);
    if (!list) return;
    list.innerHTML = ''; list.setAttribute('aria-busy', 'false');
    renderPager(prefix, view, goCredentialPage);
    if (!view.rows.length) {
      renderEmpty(list, state.cred.query ? { title: '没有符合条件的结果', detail: `没有和「${state.cred.query}」匹配的条目。`, actionText: '清空搜索', onAction: clearSearch } : { title: '密码库里还没有条目', detail: '在客户端新建条目后，这里会出现。' });
    } else {
      for (const row of view.rows) list.appendChild(view.mode === 'unlocked' ? renderUnlockedCard(row) : renderLockedCard(row));
    }
    text($(`${prefix}-total`), state.cred.query ? `筛选出 ${view.total} 条` : `共 ${view.total} 条`);
  }

  function renderCredentials() {
    const view = credentialView();
    renderCredentialCollection('credential', view);
    const status = $('credential-status');
    if (state.cred.lastError) text(status, state.cred.lastError);
    else if (!state.cred.unlocked && state.cred.indexPending) text(status, '部分旧条目尚未建立索引，请先用新版客户端同步。');
    else text(status, state.cred.unlocked ? '明文仅在详情中按需显示；立即锁定可清除。' : '');
  }

  function findItem(id) {
    if (state.cred.unlocked) return state.cred.plain.find((item) => item.id === id) || null;
    const row = state.cred.serverRows.find((item) => item.item_id === id);
    if (row) return row;
    const event = state.home.auditRows.find((item) => item.item_id === id && item.title);
    return event ? { item_id: id, title: event.title, field_keys: event.field ? [event.field] : [] } : null;
  }

  function openItemDetailById(id, fieldKey = '') {
    const item = findItem(id);
    if (item) openItemDetail(item, fieldKey);
    else { toast('当前页没有这条记录，请重新搜索'); closeTask(false); }
  }

  function makeFieldRow(item, field) {
    const row = document.createElement('div'); row.className = 'field-row';
    const key = document.createElement('span'); key.className = 'field-key'; key.textContent = field.key;
    const value = document.createElement('span'); value.className = 'field-val';
    value.textContent = field.value ? (field.visible ? field.value : '••••••••••••') : '（空）';
    const actions = document.createElement('div'); actions.className = 'field-actions';
    if (field.value) {
      const toggle = document.createElement('button'); toggle.type = 'button'; toggle.className = 'secondary'; toggle.textContent = field.visible ? '隐藏' : '显示';
      toggle.setAttribute('aria-pressed', String(field.visible)); toggle.setAttribute('aria-label', `${field.visible ? '隐藏' : '显示'}${item.title}的${field.key}`);
      toggle.onclick = () => { field.visible = !field.visible; renderItemDetail(item, field.key, false); };
      const copy = document.createElement('button'); copy.type = 'button'; copy.className = 'copy-morph'; copy.textContent = '复制'; copy.dataset.copyField = field.key;
      copy.setAttribute('aria-label', `复制${item.title}的${field.key}`); copy.onclick = () => copyField(item, field, copy);
      actions.append(toggle, copy);
    }
    row.append(key, value, actions); return row;
  }

  function renderItemDetail(item, focusKey = '', newOverlay = true) {
    const id = item.id || item.item_id || '';
    state.cred.selectedId = id;
    const unlockedItem = state.cred.unlocked ? state.cred.plain.find((entry) => entry.id === id) : null;
    const source = unlockedItem || item;
    const fragment = document.createElement('div');
    const meta = document.createElement('dl'); meta.className = 'detail-meta';
    const fields = unlockedItem ? unlockedItem.fields : (source.fields || source.field_keys || []);
    meta.innerHTML = `<div><dt>条目</dt><dd>${esc(source.title || '未命名')}</dd></div><div><dt>状态</dt><dd>${state.cred.unlocked ? '已在本机解锁' : '未解锁 · 仅显示元数据'}</dd></div>`;
    fragment.appendChild(meta);
    const note = document.createElement('p'); note.className = 'detail-note';
    note.textContent = state.cred.unlocked ? '显示与复制都是独立动作；关闭详情不会延长解锁时间。' : '点击任一字段的“解锁后复制”会打开解锁对话框。解锁成功只回到这里，不会自动复制。';
    fragment.appendChild(note);
    if (!fields.length) { const empty = document.createElement('p'); empty.textContent = '这条条目没有可用字段。'; fragment.appendChild(empty); }
    if (unlockedItem) {
      for (const field of unlockedItem.fields) fragment.appendChild(makeFieldRow(unlockedItem, field));
    } else {
      for (const key of (source.field_keys || source.fields || [])) {
        const row = document.createElement('div'); row.className = 'field-row';
        const keyEl = document.createElement('span'); keyEl.className = 'field-key'; keyEl.textContent = typeof key === 'string' ? key : key.key;
        const value = document.createElement('span'); value.className = 'field-val'; value.textContent = '••••••••••••';
        const actions = document.createElement('div'); actions.className = 'field-actions';
        const button = document.createElement('button'); button.type = 'button'; button.textContent = '解锁后复制'; button.dataset.copyField = keyEl.textContent;
        button.onclick = () => openUnlock({ itemId: id, fieldKey: keyEl.textContent });
        actions.appendChild(button); row.append(keyEl, value, actions); fragment.appendChild(row);
      }
    }
    const error = document.createElement('p'); error.id = 'detail-copy-error'; error.className = 'field-error hidden'; error.setAttribute('role', 'alert'); fragment.appendChild(error);
    let focus = $('task-close');
    if (newOverlay || !taskOpen()) openTask(source.title || '条目详情', fragment, { focus });
    else $('task-content').replaceChildren(fragment);
    if (focusKey) setTimeout(() => { const button = $('task-content').querySelector(`[data-copy-field="${CSS.escape(focusKey)}"]`); if (button) button.focus(); }, 0);
  }

  function openItemDetail(item, fieldKey = '') { renderItemDetail(item, fieldKey, true); }

  async function copyField(item, field, button = null) {
    if (!state.cred.unlocked) { openUnlock({ itemId: item.id || item.item_id, fieldKey: field.key }); return; }
    if (!field.value) { toast('这个字段是空的，没有可复制的内容'); return; }
    let ok = false;
    try { await navigator.clipboard.writeText(field.value); ok = true; } catch { /* 使用本机回退 */ }
    if (!ok) {
      const area = document.createElement('textarea'); area.value = field.value; area.className = 'clipboard-helper'; area.setAttribute('readonly', ''); document.body.appendChild(area); area.select();
      try { ok = document.execCommand('copy'); } catch { ok = false; }
      area.remove();
    }
    if (ok) {
      hide($('detail-copy-error'));
      if (button) {
        button.dataset.copied = 'true';
        button.textContent = '已复制 ✓';
        setTimeout(() => { if (button.isConnected) { delete button.dataset.copied; button.textContent = '复制'; } }, 1800);
      }
      toast(`已复制「${item.title}」的 ${field.key}（建议 30 秒内使用并清空剪贴板）`);
    } else {
      const error = $('detail-copy-error');
      if (error) { text(error, '复制失败。请检查剪贴板权限，或点击“显示”后手动选择字段值。'); show(error); }
      field.visible = true;
    }
    bumpIdleTimer();
  }

  function renderHomeCountdown() {
    const bar = $('home-unlock-progress');
    if (!state.cred.unlocked) {
      text($('home-countdown'), '');
      if (bar) bar.value = 0;
      return;
    }
    const left = Math.max(0, state.cred.idleUntil - Date.now());
    text($('home-countdown'), `剩余 ${Math.floor(left / 60000)}:${pad2(Math.floor((left % 60000) / 1000))}`);
    if (bar) bar.value = Math.ceil(left / 1000);
  }

  function renderHomeStatus() {
    const unlocked = state.cred.unlocked;
    $('home-state-dot').className = `state-dot ${unlocked ? 'unlocked' : 'locked'}`;
    text($('home-state-text'), unlocked ? '已解锁' : '未解锁');
    text($('home-status-hint'), unlocked ? '明文只在内存中，可立即锁定清除。' : '只能查看非敏感条目信息。');
    text($('home-lock-cta'), unlocked ? '立即锁定' : '去解锁');
    renderHomeCountdown();
  }

  function renderModeLine() {
    const unlocked = state.cred.unlocked;
    document.querySelector('#mode-line .state-dot').className = `state-dot ${unlocked ? 'unlocked' : 'locked'}`;
    text($('credential-mode'), unlocked ? '已解锁' : '未解锁');
    document.querySelector('#mobile-lock-action .state-dot').className = `state-dot ${unlocked ? 'unlocked' : 'locked'}`;
    text($('mobile-state-text'), unlocked ? '已解锁 · 点击锁定' : '未解锁 · 点击解锁');
    text($('unlock-summary'), unlocked ? '明文只在本机内存；5 分钟无操作会清除。' : '明文只在本机内存中出现。');
    unlocked ? (hide($('sidebar-unlock-btn')), show($('lock-btn'))) : (show($('sidebar-unlock-btn')), hide($('lock-btn')));
    $('credential-locked-note').classList.toggle('hidden', unlocked);
    text($('credential-heading'), unlocked ? '条目列表 · 已解锁' : '条目列表');
    if (!unlocked) { text($('unlock-countdown'), ''); hide($('unlock-error')); }
    renderHomeStatus();
  }

  function renderCountdown() {
    if (!state.cred.unlocked) return;
    const left = Math.max(0, state.cred.idleUntil - Date.now());
    text($('unlock-countdown'), `剩余 ${Math.floor(left / 60000)}:${pad2(Math.floor((left % 60000) / 1000))}`);
    renderHomeCountdown();
  }

  function bumpIdleTimer() {
    if (!state.cred.unlocked) return;
    state.cred.idleUntil = Date.now() + IDLE_LIMIT_MS;
    if (idleTimer) clearTimeout(idleTimer);
    idleTimer = setTimeout(() => lockCredentials({ reason: 'idle' }), IDLE_LIMIT_MS);
    renderCountdown();
  }
  function startCountdown() { if (countdownTimer) clearInterval(countdownTimer); countdownTimer = setInterval(renderCountdown, 1000); }
  function stopTimers() { if (idleTimer) clearTimeout(idleTimer); if (countdownTimer) clearInterval(countdownTimer); idleTimer = null; countdownTimer = null; }

  function clearPlaintext() {
    for (const item of state.cred.plain) { for (const field of item.fields) field.value = ''; item.fields = []; }
    state.cred.plain = []; state.cred.unlocked = false; state.cred.idleUntil = 0; state.cred.unlocking = false; state.cred.unlockSeq += 1;
    if ($('master-password')) $('master-password').value = '';
    stopTimers();
  }

  function setUnlockStatus(message, isError = false) {
    if (isError) { text($('unlock-error'), message); show($('unlock-error')); $('master-password').setAttribute('aria-invalid', 'true'); text($('unlock-status'), ''); }
    else { hide($('unlock-error')); $('master-password').removeAttribute('aria-invalid'); text($('unlock-status'), message || ''); }
  }

  function lockCredentials(opts = {}) {
    const wasUnlocked = state.cred.unlocked || state.cred.unlocking;
    clearPlaintext();
    closeTask(false); closeUnlock(false, false);
    if (!wasUnlocked) return;
    state.cred.loaded = false; state.cred.page = Math.max(1, state.cred.page);
    renderModeLine(); renderCredentials(); renderHome();
    loadCredentials({ keepPage: true });
    toast(opts.reason === 'idle' ? '5 分钟没有操作，已自动锁定并清除明文' : opts.reason === 'hidden' ? '页面已切到后台，明文已清除' : '已锁定，主密码和明文已清除');
  }

  async function unlockCredentials() {
    const c = state.cred;
    if (c.unlocking || c.unlocked) return;
    const input = $('master-password');
    const password = input.value;
    if (!password) { setUnlockStatus('请先输入主密码。', true); input.focus(); return; }
    c.unlocking = true;
    const seq = ++c.unlockSeq;
    const returnContext = unlockReturn ? { ...unlockReturn } : null;
    $('unlock-btn').disabled = true; setUnlockStatus('正在本机解密，请稍候…');
    try {
      await initVaultWasm();
      const secure = await api('/vault/bffapi/v1/credentials/secure');
      if (seq !== c.unlockSeq) return;
      const payload = JSON.stringify({ password, account: state.account, salt: secure.salt, master_wrap: secure.master_wrap, meta_wrap: secure.meta_wrap, items: secure.items || [] });
      input.value = '';
      const resultText = wasmCall(vaultWasm.lkv_unlock_json, [{ data: new TextEncoder().encode(payload) }]);
      const result = JSON.parse(resultText);
      if (result && result.error) throw new Error(String(result.error));
      if (seq !== c.unlockSeq) return;
      c.plain = buildPlainItems(Array.isArray(result) ? result : []); c.unlocked = true; c.lastError = ''; c.lastErrorDetail = '';
      c.page = credentialView().page; bumpIdleTimer(); startCountdown(); renderModeLine(); renderCredentials(); renderHome();
      closeUnlock(false, false);
      if (returnContext && state.page === returnContext.page) openItemDetailById(returnContext.itemId, returnContext.fieldKey);
      toast('已解锁；请再次主动点击复制，不会自动复制');
    } catch (e) {
      if (seq !== c.unlockSeq) return;
      c.plain = []; c.unlocked = false;
      if (e && e.status === 401) { setLoggedOut(); return; }
      const message = String((e && e.message) || e);
      const wrong = /password|kek|unwrap|decrypt|aead|json|unexpected|syntax/i.test(message);
      setUnlockStatus(wrong ? '主密码不正确，请重新输入。' : `解锁失败：${message}`, true);
      input.focus();
    } finally {
      if (seq === c.unlockSeq) { c.unlocking = false; $('unlock-btn').disabled = false; }
    }
  }

  async function loadCredentials(opts = {}) {
    const c = state.cred;
    if (c.unlocked) { c.loaded = true; renderCredentials(); renderHome(); return; }
    if (opts.resetPage) c.page = 1;
    c.seq += 1; const seq = c.seq;
    if (c.ctrl) c.ctrl.abort(); c.ctrl = new AbortController();
    c.loading = true; c.lastError = ''; c.lastErrorDetail = ''; hideInlineError('credential');
    if (!c.loaded || opts.skeleton) { renderSkeletons($('credential-list'), 3); renderSkeletons($('home-credential-list'), 3); }
    const size = clamp(Number(c.pageSize) || 12, 1, 100);
    const params = new URLSearchParams({ q: c.query, page: String(c.page), page_size: String(size) });
    try {
      const data = await api(`/vault/bffapi/v1/items/search?${params}`, { signal: c.ctrl.signal });
      if (seq !== c.seq || c.unlocked) return;
      const rows = data.items || []; const total = Number(data.total || 0); const pages = Math.max(1, Math.ceil(total / size));
      if (!rows.length && total > 0 && c.page > pages && !opts._retried) { c.page = pages; c.loading = false; await loadCredentials({ keepPage: true, _retried: true }); return; }
      c.serverRows = rows; c.serverTotal = total; c.indexPending = !!data.index_pending; c.page = Number(data.page) > 0 ? Number(data.page) : c.page; c.loaded = true;
      renderCredentials(); renderHome(); scheduleCapacity(state.page === 'home' ? 'home' : 'credential');
    } catch (e) {
      if (isAbort(e) || seq !== c.seq) return;
      if (e && e.status === 401) { setLoggedOut(); return; }
      c.lastErrorDetail = e && e.detail;
      showInlineError('credential', String((e && e.message) || e), e && e.detail, () => loadCredentials({ keepPage: true }));
      if (state.page === 'home') { text($('home-error-text'), '条目加载失败，搜索条件已保留。'); show($('home-error')); }
      if (!c.loaded) { renderEmpty($('credential-list'), { title: '列表加载失败', detail: '请重试；搜索条件已保留。' }); renderEmpty($('home-credential-list'), { title: '列表加载失败', detail: '请重试；搜索条件已保留。' }); }
    } finally { if (seq === c.seq) c.loading = false; }
  }

  function applyQuery(query) {
    const c = state.cred; c.query = query; c.page = 1;
    $('home-search').value = query; $('credential-search').value = query;
    if (c.unlocked) { renderCredentials(); renderHome(); scheduleCapacity(state.page === 'home' ? 'home' : 'credential'); }
    else loadCredentials({ resetPage: true });
  }

  function goCredentialPage(page) {
    const c = state.cred; const view = credentialView(); const target = clamp(Number(page) || 1, 1, view.pages);
    if (target === c.page) return; c.page = target;
    if (c.unlocked) { renderCredentials(); renderHome(); } else loadCredentials({ keepPage: true });
  }

  function deviceLabel(hostname, platform, id) {
    const name = String(hostname || '').trim(); const os = String(platform || '').trim(); const short = String(id || '').slice(0, 8);
    if (name) return { main: name, sub: os };
    if (os) return { main: os, sub: short ? `ID ${short}` : '' };
    return { main: short ? `设备 ${short}` : '未知设备', sub: '' };
  }

  function resultInfo(result) {
    if (result === 'ok' || result === 'success') return { label: '成功', cls: 'badge-ok' };
    if (result === 'denied') return { label: '已拒绝', cls: 'badge-danger' };
    if (['error', 'failure', 'failed', 'fail'].includes(result)) return { label: '失败', cls: 'badge-danger' };
    return { label: '未知', cls: 'badge-muted', raw: String(result || '') };
  }

  function itemInfo(event) {
    if (!ITEM_ACTIONS.has(event.action)) return { title: '—', field: '' };
    const title = String(event.title || '').trim(); const field = String(event.field || '').trim();
    if (!title) return { title: event.item_id ? '条目信息不可用' : '—', field: '' };
    if (field) return { title, field };
    return { title, field: WHOLE_ITEM_ACTIONS.has(event.action) ? '整个条目' : '未记录字段' };
  }

  function buildEventRow(event) {
    const row = document.createElement('div'); row.className = 'event-row';
    const time = document.createElement('div'); time.className = 'event-cell event-time'; time.textContent = fmtTime(event.ts_server);
    const device = deviceLabel(event.device_hostname, event.device_platform, event.device_id);
    const deviceCell = document.createElement('div'); deviceCell.className = 'event-cell event-device'; deviceCell.title = `${device.main} ${device.sub}`;
    deviceCell.innerHTML = `<span class="event-device-name">${esc(device.main)}</span><span class="event-device-platform">${esc(device.sub)}</span>`;
    const action = document.createElement('div'); action.className = 'event-cell event-action-cell'; action.innerHTML = `<span class="event-action">${esc(actionName(event.action))}</span>`;
    const info = itemInfo(event); const item = document.createElement('div'); item.className = 'event-cell event-item'; item.title = `${info.title} ${info.field}`;
    item.innerHTML = `<span class="event-item-title">${esc(info.title)}</span><span class="event-item-field">${esc(info.field)}</span>`;
    const result = resultInfo(event.result); const resultCell = document.createElement('div'); resultCell.className = 'event-cell event-result';
    const badge = document.createElement('span'); badge.className = `badge ${result.cls}`; badge.textContent = result.raw ? `${result.label}（${result.raw}）` : result.label; resultCell.appendChild(badge);
    const reason = reasonText(String(event.reason_code || '').trim()); if (reason) { const r = document.createElement('span'); r.className = 'event-reason'; r.textContent = reason; resultCell.appendChild(r); }
    if (event.context_ct) { const context = document.createElement('span'); context.className = 'event-context'; context.textContent = '另有加密上下文'; resultCell.appendChild(context); }
    row.append(time, deviceCell, action, item, resultCell); return row;
  }

  function auditFilters() { return { action: $('audit-action').value, device: $('audit-device').value.trim(), since: $('audit-since').value, until: $('audit-until').value }; }
  const auditHasFilters = (f) => !!(f.action || f.device || f.since || f.until);
  function validateAuditDates(filters) {
    const invalid = filters.since && filters.until && filters.until < filters.since;
    invalid ? show($('audit-date-error')) : hide($('audit-date-error'));
    if (invalid) $('audit-until').setAttribute('aria-invalid', 'true'); else $('audit-until').removeAttribute('aria-invalid');
    return !invalid;
  }
  function auditParams(page, size, filters) {
    const params = new URLSearchParams({ page: String(page), page_size: String(size) });
    if (filters.action) params.set('action', filters.action); if (filters.device) params.set('device_id', filters.device);
    if (filters.since) params.set('since', new Date(`${filters.since}T00:00:00`).toISOString()); if (filters.until) params.set('until', new Date(`${filters.until}T23:59:59.999`).toISOString());
    return params;
  }

  async function loadAuditDeviceOptions() {
    const select = $('audit-device'); if (select.dataset.loaded === '1') return;
    try {
      const data = await api('/vault/bffapi/v1/devices');
      for (const item of data.devices || []) { const option = document.createElement('option'); option.value = String(item.id || ''); option.textContent = deviceLabel(item.hostname, item.platform, item.id).main; select.appendChild(option); }
      select.dataset.loaded = '1';
    } catch { text($('audit-total'), '设备筛选暂不可用'); }
  }

  async function loadAudit(opts = {}) {
    const a = state.audit; const filters = auditFilters(); loadAuditDeviceOptions(); if (!validateAuditDates(filters)) return;
    const page = opts.resetPage ? 1 : a.page; const size = clamp(a.pageSize, 1, 100);
    a.seq += 1; const seq = a.seq; if (a.ctrl) a.ctrl.abort(); a.ctrl = new AbortController(); a.loading = true; a.error = ''; hideInlineError('audit');
    if (!a.loaded) renderSkeletons($('audit-list'), 3); else $('audit-list').setAttribute('aria-busy', 'true');
    try {
      const data = await api(`/vault/bffapi/v1/audit?${auditParams(page, size, filters)}`, { signal: a.ctrl.signal });
      if (seq !== a.seq) return;
      a.rows = data.events || []; a.total = Number(data.total || 0); a.page = Number(data.page) > 0 ? Number(data.page) : page; a.loaded = true; renderAudit();
    } catch (e) {
      if (isAbort(e) || seq !== a.seq) return; if (e && e.status === 401) { setLoggedOut(); return; }
      a.error = String((e && e.message) || e); a.errorDetail = e && e.detail; showInlineError('audit', a.error, a.errorDetail, () => loadAudit({}));
      if (!a.loaded) renderEmpty($('audit-list'), { title: '记录加载失败', detail: '筛选条件已保留，请重试。' });
    } finally { if (seq === a.seq) { a.loading = false; $('audit-list').setAttribute('aria-busy', 'false'); } }
  }

  function renderAudit() {
    const a = state.audit; const list = $('audit-list'); list.innerHTML = ''; list.setAttribute('aria-busy', 'false');
    const pages = Math.max(1, Math.ceil(a.total / Math.max(1, a.pageSize)));
    renderPager('audit', { page: a.page, pages, total: a.total, size: a.pageSize }, goAuditPage);
    if (a.rows.length) { const head = document.createElement('div'); head.className = 'event-head'; head.innerHTML = '<span>时间</span><span>设备</span><span>动作</span><span>条目</span><span>结果</span>'; list.appendChild(head); }
    if (!a.rows.length) renderEmpty(list, auditHasFilters(auditFilters()) ? { title: '没有符合条件的结果', detail: '当前筛选下没有访问记录。', actionText: '清空筛选', onAction: clearAuditFilters } : { title: '暂无访问记录', detail: '有取用或管理动作后，这里会出现记录。' });
    else for (const event of a.rows) list.appendChild(buildEventRow(event));
    text($('audit-total'), `共 ${a.total} 条`); scheduleCapacity('audit');
  }
  function goAuditPage(page) { const a = state.audit; const pages = Math.max(1, Math.ceil(a.total / a.pageSize)); const target = clamp(Number(page) || 1, 1, pages); if (target === a.page) return; a.page = target; loadAudit({}); }
  function clearAuditFilters() { for (const id of ['audit-action', 'audit-device', 'audit-since', 'audit-until']) $(id).value = ''; state.audit.page = 1; loadAudit({ resetPage: true }); }

  function deviceBadge(status) { const info = status === 'active' ? ['正常', 'badge-ok'] : status === 'locked' ? ['已锁定', 'badge-warn'] : status === 'revoked' ? ['已撤销', 'badge-danger'] : [status || '未知', 'badge-muted']; return `<span class="badge ${info[1]}">${esc(info[0])}</span>`; }
  async function loadDevices() {
    const d = state.dev; d.seq += 1; const seq = d.seq; d.loading = true; hideInlineError('device'); if (!d.loaded) renderSkeletons($('device-list'), 3);
    try {
      const data = await api('/vault/bffapi/v1/devices'); if (seq !== d.seq) return;
      d.rows = data.devices || []; d.loaded = true; d.error = ''; renderDevices();
    } catch (e) {
      if (seq !== d.seq) return; if (e && e.status === 401) { setLoggedOut(); return; }
      d.error = String((e && e.message) || e); d.errorDetail = e && e.detail; showInlineError('device', d.error, d.errorDetail, loadDevices);
      if (!d.loaded) renderEmpty($('device-list'), { title: '设备列表加载失败', detail: '请重试。' });
    } finally { if (seq === d.seq) d.loading = false; }
  }

  function renderDevices() {
    const d = state.dev; const list = $('device-list'); list.innerHTML = '';
    const pages = Math.max(1, Math.ceil(d.rows.length / d.pageSize)); d.page = clamp(d.page, 1, pages);
    const rows = d.rows.slice((d.page - 1) * d.pageSize, d.page * d.pageSize);
    renderPager('device', { page: d.page, pages, total: d.rows.length, size: d.pageSize }, (page) => { d.page = page; renderDevices(); });
    text($('device-count'), `共 ${d.rows.length} 台`);
    if (!rows.length) renderEmpty(list, { title: '暂无已授权设备', detail: '在客户端登录后，设备会出现在这里。' });
    for (const item of rows) {
      const card = document.createElement('article'); card.className = 'device-card';
      const label = deviceLabel(item.hostname, item.platform, item.id);
      card.innerHTML = `<div class="device-icon" aria-hidden="true">${esc(String(item.platform || '?').slice(0, 2).toUpperCase())}</div><div class="device-info"><div class="device-name" title="${esc(label.main)}">${esc(label.main)} ${deviceBadge(item.status)}</div><div class="device-meta">${esc(item.platform || '未知')} · 授权于 ${esc(fmtTime(item.created_at))}</div></div><button type="button" class="secondary" aria-label="管理设备 ${esc(label.main)}">管理</button>`;
      card.querySelector('button').onclick = () => manageDevice(item); list.appendChild(card);
    }
    scheduleCapacity('device');
  }

  async function manageDevice(item) {
    const label = deviceLabel(item.hostname, item.platform, item.id).main;
    const ok = await showModal({ title: `管理设备：${label}`, body: `设备 ID：${item.id}\n系统：${item.platform || '未知'}\n状态：${item.status || '未知'}\n最近使用：${fmtTime(item.last_seen_at)}\n\n撤销后，该设备将无法再同步或取用密码。如需恢复，必须重新走设备授权流程。`, confirmText: '撤销设备', cancelText: '关闭', danger: true });
    if (!ok) return;
    try { await api(`/vault/bffapi/v1/devices/${encodeURIComponent(item.id)}`, { method: 'DELETE' }); toast('设备已撤销'); await loadDevices(); }
    catch (e) { if (e && e.status === 401) { setLoggedOut(); return; } showInlineError('device', String((e && e.message) || e), e && e.detail, loadDevices); }
  }

  async function loadChanges(opts = {}) {
    const c = state.changes; const direction = opts.direction || 'reset'; c.lastDirection = direction;
    let targetBefore = c.currentBefore; let targetStack = [...c.beforeStack]; let targetPage = c.pageNumber;
    if (direction === 'reset') { targetBefore = null; targetStack = []; targetPage = 1; }
    else if (direction === 'next') { if (!c.nextBefore) return; targetBefore = c.nextBefore; targetStack = [...c.beforeStack, c.currentBefore]; targetPage += 1; }
    else if (direction === 'prev') { if (!c.beforeStack.length) return; targetBefore = c.beforeStack[c.beforeStack.length - 1]; targetStack = c.beforeStack.slice(0, -1); targetPage = Math.max(1, targetPage - 1); }
    c.seq += 1; const seq = c.seq; if (c.ctrl) c.ctrl.abort(); c.ctrl = new AbortController(); c.loading = true; hideInlineError('change');
    if (!c.loaded) renderSkeletons($('change-list'), 3); else $('change-list').setAttribute('aria-busy', 'true');
    const params = new URLSearchParams({ limit: String(c.pageSize) }); if (targetBefore) params.set('before', targetBefore);
    try {
      const data = await api(`/vault/bffapi/v1/changes?${params}`, { signal: c.ctrl.signal }); if (seq !== c.seq) return;
      c.items = data.changes || []; c.currentBefore = targetBefore; c.beforeStack = targetStack; c.nextBefore = data.next_before || null; c.pageNumber = targetPage; c.loaded = true; c.notice = direction === 'reset' && opts.notice ? opts.notice : '';
      renderChanges();
    } catch (e) {
      if (isAbort(e) || seq !== c.seq) return; if (e && e.status === 401) { setLoggedOut(); return; }
      c.error = String((e && e.message) || e); c.errorDetail = e && e.detail; showInlineError('change', c.error, c.errorDetail, () => loadChanges({ direction: c.lastDirection }));
      if (!c.loaded) renderEmpty($('change-list'), { title: '变更历史加载失败', detail: '当前列表和分页位置已保留，请重试。' });
    } finally { if (seq === c.seq) { c.loading = false; $('change-list').setAttribute('aria-busy', 'false'); } }
  }

  function renderChanges() {
    const c = state.changes; const list = $('change-list'); list.innerHTML = ''; list.setAttribute('aria-busy', 'false');
    text($('change-page-size'), `自动（${c.pageSize} 条/页）`); text($('change-page-info'), `第 ${c.pageNumber} 页`); text($('change-notice'), c.notice);
    $('change-prev').disabled = !c.beforeStack.length; $('change-prev').onclick = () => loadChanges({ direction: 'prev' });
    $('change-next').disabled = !c.nextBefore; $('change-next').onclick = () => loadChanges({ direction: 'next' });
    if (!c.items.length) renderEmpty(list, { title: '暂无变更记录', detail: '同步或修改条目后，这里会记录每次变更。' });
    for (const change of c.items) {
      const row = document.createElement('article'); row.className = 'change-row'; row.dataset.day = String(change.created_at || '').slice(0, 10);
      const device = deviceLabel(change.device_hostname, change.device_platform, change.device_id);
      row.innerHTML = `<span class="change-time">${esc(fmtTime(change.created_at).slice(5, 16))}</span><span class="change-title" title="${esc(change.title || '条目信息不可用')}">${esc(change.title || '条目信息不可用')}</span><span class="change-device" title="${esc(device.main)}">${esc(device.main)}</span><span class="badge badge-muted change-rev">版本 ${esc(change.rev)}</span>`;
      list.appendChild(row);
    }
    scheduleCapacity('change');
  }

  function recentItems() {
    const seen = new Set(); const result = [];
    for (const event of state.home.auditRows) {
      if (!RECENT_ACTIONS.has(event.action) || !event.item_id || !event.title || !['ok', 'success'].includes(event.result) || seen.has(event.item_id)) continue;
      seen.add(event.item_id); result.push(event);
      if (result.length >= 4) break;
    }
    return result;
  }

  function renderHome() {
    renderHomeStatus();
    if (state.page === 'home') renderCredentialCollection('home', credentialView());
    const recent = $('home-recent-list'); recent.innerHTML = '';
    const rows = recentItems();
    if (!state.home.loaded) { const p = document.createElement('p'); p.className = 'recent-empty'; p.textContent = '正在核对审计记录…'; recent.appendChild(p); }
    else if (!rows.length) { const p = document.createElement('p'); p.className = 'recent-empty'; p.textContent = '暂无最近使用'; recent.appendChild(p); }
    else for (const event of rows) {
      const row = document.createElement('div'); row.className = 'recent-row';
      const button = document.createElement('button'); button.type = 'button'; button.textContent = event.title; button.title = event.title; button.onclick = () => openItemDetailById(event.item_id);
      const time = document.createElement('span'); time.textContent = fmtTime(event.ts_server).slice(5, 16); row.append(button, time); recent.appendChild(row);
    }
    if (state.home.devices) {
      const locked = state.home.devices.filter((status) => status === 'locked').length; const revoked = state.home.devices.filter((status) => status === 'revoked').length;
      text($('home-device-fact'), `${state.home.deviceTotal} 台${locked ? ` · ${locked} 锁定` : ''}${revoked ? ` · ${revoked} 撤销` : ''}`);
    } else text($('home-device-fact'), state.home.loaded ? '暂不可用' : '加载中');
    if (state.home.loaded) {
      const lastUnlock = state.home.auditRows.find((event) => event.action === 'unlock' && ['ok', 'success'].includes(event.result));
      text($('home-last-unlock'), lastUnlock ? fmtTime(lastUnlock.ts_server) : '—');
      const issues = state.home.auditRows.filter((event) => ['denied', 'error', 'failure', 'failed', 'fail'].includes(event.result)).length;
      text($('home-anomaly'), state.home.auditRows.length ? `${issues} 次 / 最近 ${state.home.auditRows.length} 条` : '暂无记录');
    }
    if (state.home.error) { text($('home-error-text'), state.home.error); show($('home-error')); }
  }

  async function loadHome() {
    const h = state.home; if (h.loading) return; h.loading = true; h.seq += 1; const seq = h.seq; h.error = ''; hide($('home-error'));
    const jobs = [
      api('/vault/bffapi/v1/devices').then((data) => { if (seq !== h.seq) return; const devices = data.devices || []; h.devices = devices.map((item) => String(item.status || '')); h.deviceTotal = devices.length; }),
      api('/vault/bffapi/v1/audit?page=1&page_size=50').then((data) => { if (seq !== h.seq) return; h.auditRows = data.events || []; }),
    ];
    try { await Promise.all(jobs); } catch (e) { if (e && e.status === 401) { h.loading = false; setLoggedOut(); return; } h.error = '部分安全状态暂不可用；条目搜索仍可使用，可点击重试。'; }
    if (seq !== h.seq) return; h.loaded = true; h.loading = false; renderHome();
  }

  async function loadAi() {
    const a = state.ai; a.seq += 1; const seq = a.seq; if (a.ctrl) a.ctrl.abort(); a.ctrl = new AbortController(); a.loading = true;
    if (!a.loaded) renderSkeletons($('ai-audit-list'), 3);
    try {
      const params = new URLSearchParams({ action: 'exec', page: String(a.page), page_size: String(a.pageSize) });
      const data = await api(`/vault/bffapi/v1/audit?${params}`, { signal: a.ctrl.signal }); if (seq !== a.seq) return;
      a.rows = data.events || []; a.total = Number(data.total || 0); a.loaded = true; a.error = ''; renderAi();
    } catch (e) {
      if (isAbort(e) || seq !== a.seq) return; if (e && e.status === 401) { setLoggedOut(); return; }
      a.error = String((e && e.message) || e); if (!a.loaded) renderEmpty($('ai-audit-list'), { title: 'AI 取用记录加载失败', detail: '请稍后重试。', actionText: '重试', onAction: loadAi });
      text($('ai-audit-status'), '暂时无法加载 AI 取用记录；当前页码已保留。');
    } finally { if (seq === a.seq) a.loading = false; }
  }

  function renderAi() {
    const a = state.ai; const list = $('ai-audit-list'); list.innerHTML = '';
    const pages = Math.max(1, Math.ceil(a.total / a.pageSize));
    renderPager('ai', { page: a.page, pages, total: a.total, size: a.pageSize }, (page) => { a.page = page; loadAi(); });
    if (!a.rows.length) renderEmpty(list, { title: '还没有 AI 取用记录', detail: 'AI 第一次调用 vault_exec 后会出现在这里。' });
    else for (const event of a.rows) list.appendChild(buildEventRow(event));
    text($('ai-audit-status'), `共 ${a.total} 条 AI 取用记录`); scheduleCapacity('ai');
  }

  function switchAiTab(name, focus = false) {
    if (!['guide', 'boundary', 'recent'].includes(name)) name = 'guide'; state.ai.tab = name;
    for (const button of document.querySelectorAll('[data-ai-tab]')) {
      const active = button.dataset.aiTab === name; button.setAttribute('aria-selected', String(active)); button.tabIndex = active ? 0 : -1;
      if (active && focus) button.focus();
    }
    for (const panel of document.querySelectorAll('.ai-topic')) panel.classList.toggle('hidden', panel.id !== `ai-panel-${name}`);
    if (name === 'recent') { if (!state.ai.loaded) loadAi(); else scheduleCapacity('ai'); }
  }

  function pageFromHash() { const match = /^#\/([a-z]+)/.exec(location.hash || ''); return match && PAGES.includes(match[1]) ? match[1] : 'home'; }
  function markCurrent(name) { for (const link of document.querySelectorAll('[data-tab]')) link.dataset.tab === name ? link.setAttribute('aria-current', 'page') : link.removeAttribute('aria-current'); }
  function loadPageData(name) {
    if (name === 'home') { if (!state.cred.loaded) loadCredentials({}); else renderHome(); if (!state.home.loaded) loadHome(); }
    if (name === 'credentials' && !state.cred.loaded) loadCredentials({}); else if (name === 'credentials') renderCredentials();
    if (name === 'ai' && state.ai.tab === 'recent' && !state.ai.loaded) loadAi();
    if (name === 'audit' && !state.audit.loaded) loadAudit({ resetPage: true });
    if (name === 'devices' && !state.dev.loaded) loadDevices();
    if (name === 'changes' && !state.changes.loaded) loadChanges({ direction: 'reset' });
  }

  function switchPage(name) {
    if (!PAGES.includes(name)) name = 'home';
    closeTask(false); closeUnlock(false, false); if (modalOpen()) closeModal(false);
    state.page = name; markCurrent(name);
    for (const section of document.querySelectorAll('.tab-panel')) section.classList.toggle('hidden', section.id !== `tab-${name}`);
    document.title = `${PAGE_TITLES[name]} · Linkee Vault 管理中心`; text($('crumb-page'), PAGE_TITLES[name]); hide($('login-gate')); closeDrawer();
    $('home-search').value = state.cred.query; $('credential-search').value = state.cred.query;
    $('main').dataset.page = name; loadPageData(name);
    requestAnimationFrame(() => scheduleCapacity(name === 'credentials' ? 'credential' : name === 'devices' ? 'device' : name === 'changes' ? 'change' : name));
  }

  for (const link of document.querySelectorAll('[data-tab]')) link.addEventListener('click', (event) => { const name = link.dataset.tab; if (PAGES.includes(name) && pageFromHash() === name) { event.preventDefault(); switchPage(name); } });
  window.addEventListener('hashchange', () => { if (document.body.classList.contains('logged-in')) switchPage(pageFromHash()); });

  const mqMobile = matchMedia('(max-width: 767px)');
  const isMobile = () => mqMobile.matches;
  function setSidebarInert(inert) { if (inert) $('sidebar').setAttribute('inert', ''); else $('sidebar').removeAttribute('inert'); }
  function drawerIsOpen() { return document.body.classList.contains('drawer-open'); }
  function openDrawer() { if (!isMobile()) return; document.body.classList.add('drawer-open'); show($('drawer-scrim')); setSidebarInert(false); $('drawer-open').setAttribute('aria-expanded', 'true'); $('drawer-close').focus(); }
  function closeDrawer(returnFocus = false) { if (!drawerIsOpen()) return; document.body.classList.remove('drawer-open'); hide($('drawer-scrim')); if (isMobile()) setSidebarInert(true); $('drawer-open').setAttribute('aria-expanded', 'false'); if (returnFocus) $('drawer-open').focus(); }
  function applyLayout() { if (isMobile()) { if (!drawerIsOpen()) setSidebarInert(true); } else { document.body.classList.remove('drawer-open'); hide($('drawer-scrim')); setSidebarInert(false); $('drawer-open').setAttribute('aria-expanded', 'false'); } scheduleCapacityForPage(); }
  if (mqMobile.addEventListener) mqMobile.addEventListener('change', applyLayout);

  const CAPACITY = {
    home: { viewport: 'home-list-viewport', row: 'item-card item-card-locked' },
    credential: { viewport: 'credential-list-viewport', row: 'item-card item-card-locked' },
    audit: { viewport: 'audit-list-viewport', row: 'event-row' },
    ai: { viewport: 'ai-list-viewport', row: 'event-row' },
    device: { viewport: 'device-list-viewport', row: 'device-card' },
    change: { viewport: 'change-list-viewport', row: 'change-row' },
  };
  const capacityFrames = new Map();

  function measureCapacity(prefix) {
    const config = CAPACITY[prefix]; const viewport = config && $(config.viewport);
    if (!viewport || viewport.getClientRects().length === 0 || viewport.clientHeight < 20) return null;
    const probe = document.createElement('div'); probe.className = `${config.row} measure-probe`; probe.setAttribute('aria-hidden', 'true');
    probe.innerHTML = '<span>测量</span><span>password</span><span>未接入</span><span>v1</span><span>详情</span>';
    viewport.appendChild(probe); const rect = probe.getBoundingClientRect(); const style = getComputedStyle(probe);
    const rowHeight = rect.height + parseFloat(style.marginTop || 0) + parseFloat(style.marginBottom || 0); probe.remove();
    if (!rowHeight || !Number.isFinite(rowHeight)) return null;
    const header = viewport.querySelector('.event-head');
    const availableHeight = viewport.clientHeight - (header ? header.getBoundingClientRect().height : 0);
    return clamp(Math.floor(availableHeight / rowHeight), 1, 100);
  }

  function applyCapacity(prefix) {
    const size = measureCapacity(prefix); if (!size) return;
    if (prefix === 'home' || prefix === 'credential') {
      const c = state.cred; if (c.pageSize === size) { text($(`${prefix}-page-size`), `自动（${size} 条/页）`); return; }
      const firstIndex = (c.page - 1) * c.pageSize; c.pageSize = size; c.page = Math.floor(firstIndex / size) + 1;
      if (c.unlocked) { renderCredentials(); renderHome(); } else loadCredentials({ keepPage: true });
      return;
    }
    if (prefix === 'audit') { const a = state.audit; if (a.pageSize === size) return; const first = (a.page - 1) * a.pageSize; a.pageSize = size; a.page = Math.floor(first / size) + 1; loadAudit({}); return; }
    if (prefix === 'ai') { const a = state.ai; if (a.pageSize === size) return; const first = (a.page - 1) * a.pageSize; a.pageSize = size; a.page = Math.floor(first / size) + 1; loadAi(); return; }
    if (prefix === 'device') { const d = state.dev; if (d.pageSize === size) return; const first = (d.page - 1) * d.pageSize; d.pageSize = size; d.page = Math.floor(first / size) + 1; if (d.loaded) renderDevices(); return; }
    if (prefix === 'change') { const c = state.changes; if (c.pageSize === size) return; c.pageSize = size; c.notice = '已按当前屏幕重新分页'; loadChanges({ direction: 'reset', notice: '已按当前屏幕重新分页' }); }
  }

  function scheduleCapacity(prefix) {
    if (!CAPACITY[prefix] || capacityFrames.has(prefix)) return;
    capacityFrames.set(prefix, requestAnimationFrame(() => { capacityFrames.delete(prefix); applyCapacity(prefix); }));
  }
  function scheduleCapacityForPage() { const prefix = state.page === 'credentials' ? 'credential' : state.page === 'devices' ? 'device' : state.page === 'changes' ? 'change' : state.page; scheduleCapacity(prefix); }

  if ('ResizeObserver' in window) {
    const observer = new ResizeObserver((entries) => { for (const entry of entries) { const prefix = Object.keys(CAPACITY).find((key) => $(CAPACITY[key].viewport) === entry.target); if (prefix) scheduleCapacity(prefix); } });
    for (const config of Object.values(CAPACITY)) { if ($(config.viewport)) observer.observe($(config.viewport)); }
  }
  if (window.visualViewport) window.visualViewport.addEventListener('resize', scheduleCapacityForPage);
  window.addEventListener('resize', scheduleCapacityForPage);

  function bindSearch(formId, inputId) {
    $(formId).addEventListener('submit', (event) => { event.preventDefault(); clearTimeout(searchTimer); applyQuery($(inputId).value.trim()); });
    $(inputId).addEventListener('input', (event) => { clearTimeout(searchTimer); const value = event.target.value.trim(); searchTimer = setTimeout(() => { if (value !== state.cred.query) applyQuery(value); }, 300); });
  }
  bindSearch('credential-search-form', 'credential-search'); bindSearch('home-search-form', 'home-search');
  $('goto-unlock').onclick = () => openUnlock(); $('sidebar-unlock-btn').onclick = () => openUnlock(); $('unlock-btn').onclick = unlockCredentials;
  $('master-password').addEventListener('keydown', (event) => { if (event.key === 'Enter') { event.preventDefault(); unlockCredentials(); } });
  $('lock-btn').onclick = () => lockCredentials({ reason: 'manual' });
  $('mobile-lock-action').onclick = () => state.cred.unlocked ? lockCredentials({ reason: 'manual' }) : openUnlock();
  $('home-lock-cta').onclick = () => state.cred.unlocked ? lockCredentials({ reason: 'manual' }) : openUnlock();
  $('home-retry').onclick = () => { state.home.loaded = false; loadHome(); if (!state.cred.unlocked) loadCredentials({ keepPage: true }); };
  $('unlock-close').onclick = () => closeUnlock(true); $('unlock-cancel').onclick = () => closeUnlock(true);
  $('task-close').onclick = () => closeTask(true);
  $('task-overlay').addEventListener('click', (event) => { if (event.target.id === 'task-overlay') closeTask(true); });
  $('unlock-overlay').addEventListener('click', (event) => { if (event.target.id === 'unlock-overlay' && !state.cred.unlocking) closeUnlock(true); });
  $('gate-guide-open').onclick = () => { const content = $('gate-guide-template').content.cloneNode(true); const wrapper = document.createElement('div'); wrapper.appendChild(content); openTask('3 分钟开始使用 Vault', wrapper); };

  for (const id of ['audit-action', 'audit-device', 'audit-since', 'audit-until']) $(id).addEventListener('change', () => { if (!validateAuditDates(auditFilters())) return; state.audit.page = 1; loadAudit({ resetPage: true }); });
  for (const button of document.querySelectorAll('[data-audit-range]')) button.addEventListener('click', () => {
    const days = Number(button.dataset.auditRange || 0); const now = new Date();
    if (days) { $('audit-since').value = new Date(now.getTime() - (days - 1) * 86400000).toISOString().slice(0, 10); $('audit-until').value = now.toISOString().slice(0, 10); }
    else { $('audit-since').value = ''; $('audit-until').value = ''; }
    for (const item of document.querySelectorAll('[data-audit-range]')) item.setAttribute('aria-pressed', String(item === button));
    state.audit.page = 1; loadAudit({ resetPage: true });
  });
  $('audit-refresh').onclick = () => { state.audit.page = 1; loadAudit({ resetPage: true }); };
  $('audit-export').onclick = async () => {
    const filters = auditFilters(); if (!validateAuditDates(filters)) return; const params = new URLSearchParams();
    if (filters.action) params.set('action', filters.action); if (filters.device) params.set('device_id', filters.device); if (filters.since) params.set('since', new Date(`${filters.since}T00:00:00`).toISOString()); if (filters.until) params.set('until', new Date(`${filters.until}T23:59:59.999`).toISOString());
    try { const res = await fetch(`/vault/bffapi/v1/audit/export?${params}`, { credentials: 'same-origin' }); if (!res.ok) throw new Error(friendlyMessage(res.status)); const blob = await res.blob(); const link = document.createElement('a'); link.href = URL.createObjectURL(blob); link.download = 'linkee-vault-audit.csv'; link.click(); setTimeout(() => URL.revokeObjectURL(link.href), 1000); toast('访问记录已导出为 CSV'); }
    catch (e) { showInlineError('audit', String((e && e.message) || e), '', () => loadAudit({})); }
  };
  $('dev-refresh').onclick = loadDevices; $('chg-refresh').onclick = () => loadChanges({ direction: 'reset' });
  $('lock-all').onclick = async () => {
    const ok = await showModal({ title: '锁定所有设备？', body: '所有已解锁的设备都会被要求重新输入主密码。它们暂时无法继续同步或取用密码；此操作用于怀疑主密码泄露时的紧急处置。', confirmText: '锁定所有设备', danger: true }); if (!ok) return;
    try { const value = await api('/vault/bffapi/v1/devices/lock-all', { method: 'POST' }); toast(`所有设备已锁定（批次 ${value.lock_epoch}）`); loadDevices(); }
    catch (e) { if (e && e.status === 401) { setLoggedOut(); return; } showInlineError('device', String((e && e.message) || e), e && e.detail, loadDevices); }
  };
  $('delete-account').onclick = async () => {
    const input = await showModal({ title: '删除云端账户', body: '删除后云端密码库数据会被清空且不可恢复。请输入你的账户 ID 确认。', confirmText: '继续', inputLabel: '请输入账户 ID' });
    if (!input || input !== state.account) { toast('账户 ID 不匹配，已取消删除'); return; }
    const final = await showModal({ title: '最后确认', body: '删除后无法恢复（备份保留期后彻底消失）。这是最后一步，确认删除？', confirmText: '确认删除', danger: true }); if (!final) return;
    try { await api('/vault/bffapi/v1/account', { method: 'DELETE' }); location.href = '/vault/'; } catch (e) { setError(String((e && e.message) || e)); }
  };
  $('logout').onclick = async () => { clearPlaintext(); try { await fetch('/vault/auth/logout', { method: 'POST', credentials: 'same-origin' }); } catch { /* 忽略 */ } location.reload(); };
  $('drawer-open').onclick = openDrawer; $('drawer-close').onclick = () => closeDrawer(true); $('drawer-scrim').onclick = () => closeDrawer(true);
  $('modal-cancel').onclick = () => closeModal(false); $('modal-confirm').onclick = () => closeModal(true);
  $('modal-input').addEventListener('keydown', (event) => { if (event.key === 'Enter') { event.preventDefault(); closeModal(true); } });
  $('modal-overlay').addEventListener('click', (event) => { if (event.target.id === 'modal-overlay') closeModal(false); });

  for (const button of document.querySelectorAll('[data-ai-tab]')) {
    button.onclick = () => switchAiTab(button.dataset.aiTab);
    button.addEventListener('keydown', (event) => {
      const tabs = Array.from(document.querySelectorAll('[data-ai-tab]')); let index = tabs.indexOf(button);
      if (event.key === 'ArrowRight') index = (index + 1) % tabs.length; else if (event.key === 'ArrowLeft') index = (index - 1 + tabs.length) % tabs.length; else if (event.key === 'Home') index = 0; else if (event.key === 'End') index = tabs.length - 1; else return;
      event.preventDefault(); switchAiTab(tabs[index].dataset.aiTab, true);
    });
  }

  document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape') { if (modalOpen()) { closeModal(false); return; } if (unlockOpen() && !state.cred.unlocking) { closeUnlock(true); return; } if (taskOpen()) { closeTask(true); return; } if (drawerIsOpen()) { closeDrawer(true); return; } }
    if (modalOpen()) trapFocus(event, $('modal-overlay')); else if (unlockOpen()) trapFocus(event, $('unlock-overlay')); else if (taskOpen()) trapFocus(event, $('task-overlay')); else if (drawerIsOpen() && isMobile()) trapFocus(event, $('sidebar'));
  });
  for (const eventName of ['pointerdown', 'keydown']) document.addEventListener(eventName, () => { if (state.cred.unlocked) bumpIdleTimer(); }, { passive: true });
  window.addEventListener('pagehide', clearPlaintext);
  document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'hidden' && (state.cred.unlocked || state.cred.unlocking)) lockCredentials({ reason: 'hidden' }); });

  function setLoggedOut() {
    state.account = ''; clearPlaintext(); closeTask(false); closeUnlock(false, false); if (modalOpen()) closeModal(false);
    document.body.classList.add('logged-out'); document.body.classList.remove('logged-in'); document.title = '登录 · Linkee Vault';
    show($('login-gate')); for (const id of ['side-nav', 'unlock-card', 'account-block', 'bottom-nav', 'mobile-bar', 'logout']) hide($(id));
    for (const section of document.querySelectorAll('.tab-panel')) section.classList.add('hidden'); setError(''); applyLayout();
  }

  function setLoggedIn(account) {
    state.account = account; document.body.classList.remove('logged-out'); document.body.classList.add('logged-in'); hide($('login-gate'));
    for (const id of ['side-nav', 'unlock-card', 'account-block', 'bottom-nav', 'mobile-bar', 'logout']) show($(id));
    text($('who'), account ? `${account.slice(0, 8)}…（已登录）` : '已登录'); renderModeLine(); applyLayout(); switchPage(pageFromHash());
  }

  function bindCopyButtons() {
    for (const button of document.querySelectorAll('[data-copy-target]')) {
      const idleLabel = button.textContent || '复制命令';
      button.classList.add('copy-morph');
      button.addEventListener('click', async () => {
        const target = $(button.dataset.copyTarget); if (!target) return; const value = target.innerText || target.textContent || ''; let ok = false;
        try { await navigator.clipboard.writeText(value); ok = true; } catch { /* 回退 */ }
        if (!ok) { const area = document.createElement('textarea'); area.value = value; area.className = 'clipboard-helper'; document.body.appendChild(area); area.select(); try { ok = document.execCommand('copy'); } catch { ok = false; } area.remove(); }
        if (ok) {
          button.dataset.copied = 'true';
          button.textContent = '已复制 ✓';
          setTimeout(() => { if (button.isConnected) { delete button.dataset.copied; button.textContent = idleLabel; } }, 1800);
        }
        toast(ok ? '命令已复制' : '复制失败，请手动选择命令');
      });
    }
  }

  async function init() { try { const me = await api('/vault/auth/me'); setLoggedIn(me.account || ''); } catch { setLoggedOut(); } }
  renderModeLine(); applyLayout(); bindCopyButtons(); switchAiTab('guide'); init();
})();
