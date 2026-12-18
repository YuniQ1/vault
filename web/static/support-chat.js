/* 046：Vault 咨询与反馈。无框架、严格 CSP；用户内容一律 textContent，不拼 HTML。 */
(() => {
  'use strict';
  const categories = [
    ['question', '使用问题'],
    ['bug', '遇到问题'],
    ['feature', '功能建议'],
  ];
  let category = 'question';
  let messages = [];
  let busy = false;
  let source = null;

  const root = document.createElement('div');
  root.className = 'support-root';
  root.innerHTML = `
    <section class="support-panel hidden" role="dialog" aria-label="Vault 咨询与反馈">
      <header class="support-head">
        <div><strong>咨询与反馈</strong><small>使用问题、功能建议都可以说</small></div>
        <button type="button" class="support-icon" data-close aria-label="关闭咨询窗">×</button>
      </header>
      <div class="support-categories" aria-label="反馈类型"></div>
      <div class="support-log" aria-live="polite"></div>
      <form class="support-form">
        <div class="support-compose">
          <label class="sr-only" for="support-input">输入你的问题或建议</label>
          <input id="support-input" maxlength="2000" placeholder="说说你遇到的问题…" autocomplete="off" />
          <button type="submit" class="support-send" aria-label="发送">发送</button>
        </div>
        <small>请不要发送密码、恢复密钥或 API Key。</small>
      </form>
    </section>
    <button type="button" class="support-toggle" aria-label="打开帮助与反馈" aria-expanded="false">帮助</button>`;
  document.body.appendChild(root);

  const panel = root.querySelector('.support-panel');
  const toggle = root.querySelector('.support-toggle');
  const log = root.querySelector('.support-log');
  const form = root.querySelector('.support-form');
  const input = root.querySelector('#support-input');
  const send = root.querySelector('.support-send');
  const categoryBar = root.querySelector('.support-categories');

  categories.forEach(([value, label]) => {
    const button = document.createElement('button');
    button.type = 'button';
    button.textContent = label;
    button.dataset.category = value;
    button.setAttribute('aria-pressed', String(value === category));
    button.addEventListener('click', () => {
      category = value;
      categoryBar.querySelectorAll('button').forEach((item) => {
        item.setAttribute('aria-pressed', String(item.dataset.category === category));
      });
    });
    categoryBar.appendChild(button);
  });

  function setOpen(open) {
    const wasOpen = !panel.classList.contains('hidden');
    panel.classList.toggle('hidden', !open);
    toggle.setAttribute('aria-expanded', String(open));
    toggle.setAttribute('aria-label', open ? '收起帮助与反馈' : '打开帮助与反馈');
    toggle.textContent = open ? '×' : '帮助';
    if (open) input.focus();
    else if (wasOpen) toggle.focus();
  }
  toggle.addEventListener('click', () => setOpen(panel.classList.contains('hidden')));
  root.querySelector('[data-close]').addEventListener('click', () => setOpen(false));
  document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape') setOpen(false);
  });

  function bubble(role, content) {
    const item = document.createElement('div');
    item.className = `support-message ${role}`;
    item.textContent = content;
    log.appendChild(item);
    log.scrollTop = log.scrollHeight;
    return item;
  }
  function showError(content) {
    const old = log.querySelector('.support-error');
    if (old) old.remove();
    const item = document.createElement('p');
    item.className = 'support-error';
    item.setAttribute('role', 'alert');
    item.textContent = content;
    log.appendChild(item);
  }
  function conversationId() {
    const key = 'vault_support_conversation';
    try {
      const old = sessionStorage.getItem(key);
      if (old) return old;
      const id = crypto.randomUUID();
      sessionStorage.setItem(key, id);
      return id;
    } catch (_) {
      return crypto.randomUUID();
    }
  }
  async function createJob(history) {
    const response = await fetch('/grove/api/support/chat', {
      method: 'POST',
      credentials: 'include',
      headers: { 'content-type': 'application/json', accept: 'application/json' },
      body: JSON.stringify({ productLine: 'vault', category, conversationId: conversationId(), messages: history }),
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(data.error?.message || `发送失败（${response.status}）`);
    return data.jobId;
  }
  function subscribe(jobId, history, streaming) {
    source = new EventSource(`/grove/api/support/chat/${jobId}/stream`);
    let settled = false;
    source.addEventListener('delta', (event) => {
      const data = JSON.parse(event.data);
      streaming.textContent += data.delta;
      log.scrollTop = log.scrollHeight;
    });
    source.addEventListener('done', (event) => {
      settled = true;
      const data = JSON.parse(event.data);
      streaming.remove();
      messages = [...history, { role: 'assistant', content: data.reply }];
      bubble('assistant', data.reply);
      busy = false;
      send.disabled = false;
      source.close();
    });
    source.addEventListener('failed', (event) => {
      settled = true;
      const data = JSON.parse(event.data);
      streaming.remove();
      showError(data.message || '暂时没有回答成功，请稍后重试');
      busy = false;
      send.disabled = false;
      source.close();
    });
    source.onerror = () => {
      if (settled) return;
      streaming.remove();
      showError('连接中断了，请重新发送');
      busy = false;
      send.disabled = false;
      source.close();
    };
  }

  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    const content = input.value.trim();
    if (!content || busy) return;
    const history = [...messages, { role: 'user', content }].slice(-12);
    messages = history;
    log.querySelector('.support-empty')?.remove();
    log.querySelector('.support-error')?.remove();
    bubble('user', content);
    input.value = '';
    busy = true;
    send.disabled = true;
    const streaming = bubble('assistant', '正在整理回答…');
    try {
      const jobId = await createJob(history);
      streaming.textContent = '';
      subscribe(jobId, history, streaming);
    } catch (error) {
      streaming.remove();
      showError(error instanceof Error ? error.message : '发送失败，请稍后重试');
      busy = false;
      send.disabled = false;
    }
  });

  const empty = document.createElement('div');
  empty.className = 'support-message assistant support-empty';
  empty.textContent = '你好，我是 Vault 助手。可以问同步、设备或本机取用问题，也可以告诉我哪里不好用。';
  log.appendChild(empty);
})();
