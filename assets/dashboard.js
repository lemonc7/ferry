const home = new URL(document.querySelector('.dashboard').dataset.home, location.href);
let busy = false;
let queuedVisit = null;
let returnHost = '';

function mountDialog() {
  const dialog = document.querySelector('dialog');
  if (!dialog) return;
  const close = () => visit(home.href);
  dialog.close();
  dialog.showModal();
  dialog.addEventListener('cancel', event => {
    event.preventDefault();
    close();
  });
  dialog.addEventListener('click', event => {
    if (event.target !== dialog) return;
    const rect = dialog.getBoundingClientRect();
    if (event.clientX < rect.left || event.clientX > rect.right ||
        event.clientY < rect.top || event.clientY > rect.bottom) close();
  });
}

function findRuleRow(root, host) {
  return [...root.querySelectorAll('tr[data-rule-host]')].find(row => row.dataset.ruleHost === host);
}

function updateSwitch(main, next, host, revision) {
  // A concurrent administrator may have changed other rows after this save.
  // In that case render the full returned snapshot before using its revision.
  const nextRevision = next.querySelector('input[name="revision"]')?.value;
  if (nextRevision !== (BigInt(revision) + 1n).toString()) return false;
  const row = findRuleRow(main, host);
  const updated = findRuleRow(next, host);
  if (!row || !updated) return false;
  const button = row.querySelector('.switch');
  const newButton = updated.querySelector('.switch');
  button.setAttribute('aria-checked', newButton.getAttribute('aria-checked'));
  button.setAttribute('aria-label', newButton.getAttribute('aria-label'));
  row.querySelector('.domain-cell').replaceChildren(
    ...[...updated.querySelector('.domain-cell').childNodes].map(node => document.importNode(node, true)),
  );
  // All forms share one list revision. Refresh it after this save,
  // without recreating the other rows or interrupting their controls.
  main.querySelectorAll('input[name="revision"]').forEach(input => { input.value = nextRevision; });
  main.querySelector('[data-rule-error]')?.remove();
  return true;
}

function showError(text) {
  const main = document.querySelector('.dashboard');
  main.querySelector('[data-rule-error]')?.remove();
  const message = document.createElement('p');
  message.className = 'message error';
  message.setAttribute('role', 'alert');
  message.dataset.ruleError = '';
  message.textContent = text;
  const container = main.querySelector('dialog') || main;
  const anchor = container.querySelector('form, .rules-panel');
  if (anchor) anchor.before(message);
  else container.append(message);
}

// Reuse server-rendered HTML without replacing the document or its assets.
// Serialize mutations so rapid actions cannot submit the same revision twice.
async function visit(url, options = {}) {
  const mutation = options.body !== undefined;
  if (busy) {
    if (!mutation) queuedVisit = [url, options];
    return;
  }
  busy = true;
  const main = document.querySelector('.dashboard');
  const button = options.button;
  const disabled = button?.disabled;
  const position = [scrollX, scrollY];
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 10000);
  main.setAttribute('aria-busy', 'true');
  if (button) button.disabled = true;

  try {
    const response = await fetch(url, {
      method: mutation ? 'POST' : 'GET', body: options.body,
      credentials: 'same-origin', cache: 'no-store', redirect: 'error',
      signal: controller.signal, headers: { 'X-Ferry-Partial': '1' },
    });
    const text = await response.text();
    const page = new DOMParser().parseFromString(text, 'text/html');
    const next = page.querySelector('.dashboard[data-home]');
    if (!next || next.dataset.home !== home.pathname) {
      const plain = response.headers.get('content-type')?.startsWith('text/plain');
      throw new Error(plain ? text.slice(0, 500) : '无法加载页面，请刷新后重试。');
    }
    // A later navigation wins, but an in-flight save is allowed to finish.
    if (queuedVisit) return;
    const patched = options.toggle && response.ok &&
      updateSwitch(main, next, options.focusHost, options.body.get('revision'));
    if (!patched) {
      main.replaceWith(document.importNode(next, true));
      mountDialog();
    }
    if (button) button.disabled = disabled;
    if (!document.querySelector('dialog')) {
      const row = findRuleRow(document, options.focusHost || returnHost);
      const focus = row?.querySelector(options.toggle ? '.switch' : '.service-link');
      (focus || document.querySelector('.brand'))?.focus({ preventScroll: true });
    }
    window.scrollTo(...position);
  } catch (error) {
    if (queuedVisit) return;
    const networkError = error.name === 'TypeError' || error.name === 'AbortError';
    showError(networkError
      ? (mutation ? '未能确认保存结果，请刷新页面核对后再试。' : '页面暂时无法加载，请重试。')
      : error.message);
  } finally {
    clearTimeout(timeout);
    main.removeAttribute('aria-busy');
    if (button) button.disabled = disabled;
    busy = false;
    if (queuedVisit) {
      const nextVisit = queuedVisit;
      queuedVisit = null;
      visit(...nextVisit);
    }
  }
}

document.addEventListener('click', event => {
  if (event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey ||
      event.shiftKey || event.altKey) return;
  const link = event.target.closest('a[href]');
  if (!link || link.hasAttribute('download') || (link.target && link.target !== '_self')) return;
  const url = new URL(link.href);
  if (url.origin !== home.origin || url.pathname !== home.pathname || url.hash) return;
  event.preventDefault();
  const host = link.closest('tr[data-rule-host]')?.dataset.ruleHost;
  if (host) returnHost = host;
  visit(url.href);
});

document.addEventListener('submit', event => {
  const form = event.target;
  if (!form.matches('[data-rule-form]')) return;
  event.preventDefault();
  if (busy) return;
  const body = new URLSearchParams(new FormData(form));
  const button = event.submitter;
  if (button?.name) body.set(button.name, button.value);
  const action = body.get('action');
  if (!['save', 'toggle', 'remove'].includes(action)) return;
  visit(form.getAttribute('action'), {
    body, button, toggle: action === 'toggle',
    focusHost: action === 'save' ? body.get('host')?.trim().toLowerCase() : body.get('original'),
  });
});

mountDialog();
