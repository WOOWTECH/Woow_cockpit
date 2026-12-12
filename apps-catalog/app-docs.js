/* The Documents tab (相關文件): the guide and the changelog the app's Podman package provides (settings protocol 2,
   app-settings-doc), rendered by markdown.js with textContent only, and the package's homepage. */
window.woowAppDocs = (() => {
  'use strict';
  const NAMES = { guide: '說明', changelog: '變更紀錄' };

  function el(tag, text, cls) { const n = document.createElement(tag); if (text !== undefined) n.textContent = text; if (cls) n.className = cls; return n; }
  function button(text, cls, fn) { const b = el('button', text, cls); b.type = 'button'; b.addEventListener('click', fn); return b; }

  /** ctx.doc: the document to show first ('guide' or 'changelog'); ctx.select(name) remembers the choice. */
  function render(panel, app, ctx = {}) {
    const settings = window.woowPackageSettings, box = el('section', undefined, 'app-docs');
    box.setAttribute('aria-label', '相關文件');
    panel.append(box);
    if (app.unmanaged || !settings?.supports(app)) {
      box.append(el('p', '這個應用沒有提供可在這裡閱讀的文件；說明請參考應用本身的網站或介面。', 'muted'));
      return;
    }
    let generation = 0;
    const paint = s => {
      if (!box.isConnected) return;
      const mine = ++generation;
      box.replaceChildren();
      if (!s || (!s.data && s.loading)) { box.append(el('p', '正在讀取文件清單…', 'muted')); return; }
      if (!s.data) { box.append(el('p', `無法讀取文件：${s.error || '未知原因'}`, 'bad')); return; }
      const docs = s.data.schema === 2 && s.data.docs && typeof s.data.docs === 'object' ? s.data.docs : {};
      const available = Object.keys(NAMES).filter(name => docs[name]);
      const homepage = typeof docs.homepage === 'string' ? window.woowMarkdown.safeUrl(docs.homepage) : '';
      const bar = el('div', undefined, 'doc-bar');
      const chosen = available.includes(ctx.doc) ? ctx.doc : available[0];
      if (available.length) {
        const switcher = el('div', undefined, 'doc-switch');
        switcher.setAttribute('role', 'group');
        switcher.setAttribute('aria-label', '選擇文件');
        for (const name of available) {
          const b = button(NAMES[name], 'action', () => { ctx.doc = name; ctx.select?.(name); paint(s); });
          b.setAttribute('aria-pressed', String(name === chosen));
          switcher.append(b);
        }
        bar.append(switcher);
      }
      if (homepage) {
        const a = el('a', '專案網站', 'doc-home');
        a.href = homepage; a.target = '_blank'; a.rel = 'noopener noreferrer';
        bar.append(a);
      }
      if (bar.childNodes.length) box.append(bar);
      if (!available.length) {
        box.append(el('p', s.data.schema === 2 ? '這個應用套件沒有提供說明文件。' : '這個應用套件版本沒有提供文件；更新應用套件後會顯示說明與變更紀錄。', 'muted'));
        return;
      }
      const body = el('div', undefined, 'markdown');
      body.setAttribute('aria-label', NAMES[chosen]);
      body.append(el('p', `正在讀取${NAMES[chosen]}…`, 'muted'));
      box.append(body);
      settings.doc(app, chosen).then(result => {
        if (mine !== generation || !body.isConnected) return;
        body.replaceChildren();
        if (result.error) { body.append(el('p', `無法讀取${NAMES[chosen]}：${result.error}`, 'bad')); return; }
        if (!result.markdown.trim()) { body.append(el('p', '文件是空的。', 'muted')); return; }
        body.append(window.woowMarkdown.render(result.markdown));
        if (result.truncated) body.append(el('p', '文件太長，只顯示前 256 KiB。完整內容請到專案網站查看。', 'muted'));
      });
    };
    const loading = settings.load(app);
    paint(settings.peek(app));
    loading.then(paint);
  }

  return { render };
})();
