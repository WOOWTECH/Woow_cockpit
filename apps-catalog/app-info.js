/* The Info tab's package version, resource usage and start-up behaviour. Usage comes from app-stats (systemd's
   MemoryCurrent and CPUUsageNSec of the app's units; never the journal): CPU is the difference of two samples, taken
   again every 30 s only while this tab is on screen. Start at boot and restart on failure come from app-boot-get and
   are shown only: the package's Quadlet units decide them. */
window.woowAppInfo = (() => {
  'use strict';
  const REFRESH_MS = 30000, FIRST_MS = 3000, FRESH_MS = 5000;
  const RESTART = {
    always: '一律自動重新啟動', 'on-failure': '異常結束時自動重新啟動', 'on-abnormal': '被訊號終止或逾時時自動重新啟動',
    'on-abort': '被未處理的訊號終止時自動重新啟動', 'on-watchdog': '看門狗逾時時自動重新啟動', 'on-success': '只在正常結束時重新啟動'
  };
  const ACTIVE = { active: '執行中', inactive: '已停止', failed: '發生錯誤', activating: '啟動中', deactivating: '停止中' };
  const samples = new Map(), boots = new Map();

  function el(tag, text, cls) { const n = document.createElement(tag); if (text !== undefined) n.textContent = text; if (cls) n.className = cls; return n; }
  function button(text, cls, fn) { const b = el('button', text, cls); b.type = 'button'; b.addEventListener('click', fn); return b; }
  const key = app => `${app.scope}/${app.main.id}`;
  const call = (args, timeout = 30000) => window.woowPackageSettings.run(args, undefined, timeout);
  // On screen: still in the page and not inside the hidden detail view (going back to the list only hides it).
  const onScreen = node => Boolean(node?.isConnected && !node.closest('[hidden]'));

  function bytes(value) {
    if (typeof value !== 'number') return '未提供';
    const mib = value / 1024 / 1024;
    return mib >= 1024 ? `${(mib / 1024).toFixed(2)} GiB` : `${mib >= 10 ? Math.round(mib) : mib.toFixed(1)} MiB`;
  }
  const percent = value => typeof value === 'number' ? `${value < 10 ? value.toFixed(1) : Math.round(value)}%` : '';

  /** The 版本 row: the package version from app-settings-get, and a link to its changelog. */
  function version(app, ctx = {}) {
    const row = el('div', undefined, 'row version-row'), value = el('span', undefined, 'version-value');
    row.append(el('span', '版本'), value);
    const settings = window.woowPackageSettings;
    const paint = s => {
      const data = s?.data;
      value.replaceChildren(document.createTextNode(data?.package_version || (s?.loading ? '讀取中…' : '—')));
      if (data?.schema === 2 && data.docs?.changelog && ctx.openDocs) {
        value.append(document.createTextNode(' · '), button('變更紀錄', 'link', () => ctx.openDocs('changelog')));
      }
    };
    if (!settings?.supports(app)) { value.textContent = '—'; return row; }
    const loading = settings.load(app);
    paint(settings.peek(app));
    loading.then(paint);
    return row;
  }

  // ---- resource usage -------------------------------------------------------------------------------------------
  function sampleOf(app) {
    if (!samples.has(key(app))) samples.set(key(app), { last: null, usage: null, error: '', timer: 0, busy: false, card: null, waiting: false });
    const st = samples.get(key(app));
    st.app = app;
    return st;
  }

  /** CPU percent of the whole machine between two samples (total and per unit); a restarted unit counts from 0. */
  function usage(before, after) {
    const span = after.ns - before.ns, cpus = after.cpus || 1, units = {};
    if (!(span > 0)) return null;
    const previous = new Map(before.units.map(unit => [unit.id, unit]));
    let used = 0, known = false;
    for (const unit of after.units) {
      const old = previous.get(unit.id);
      if (!old || typeof unit.cpu_nsec !== 'number' || typeof old.cpu_nsec !== 'number') continue;
      const delta = Math.max(0, unit.cpu_nsec - old.cpu_nsec);
      units[unit.id] = delta / span / cpus * 100;
      used += delta;
      known = true;
    }
    return known ? { total: used / span / cpus * 100, units } : null;
  }

  async function sample(app, st) {
    if (st.busy) return;
    st.busy = true; st.waiting = false;
    try {
      const data = await call(['app-stats', app.scope, app.main.id]);
      const now = { at: Date.now(), ns: Number(data.sampled_ns), cpus: Number(data.cpus) || 1, units: Array.isArray(data.units) ? data.units : [] };
      if (st.last) st.usage = usage(st.last, now);
      st.last = now; st.error = '';
    } catch (e) {
      st.error = e.message;
    }
    st.busy = false;
    if (!onScreen(st.card)) return;  // the tab or the app was left: no more samples
    paintUsage(st);
    schedule(st, st.usage || st.error ? REFRESH_MS : FIRST_MS);
  }

  function schedule(st, delay) {
    clearTimeout(st.timer);
    st.timer = setTimeout(() => {
      st.timer = 0;
      if (!onScreen(st.card)) return;
      if (document.hidden) { st.waiting = true; return; }  // sampled again when the page is shown
      sample(st.app, st);
    }, delay);
  }

  document.addEventListener('visibilitychange', () => {
    if (document.hidden) return;
    for (const st of samples.values()) if (st.waiting && onScreen(st.card)) sample(st.app, st);
  });

  function paintUsage(st) {
    const card = st.card;
    if (!card?.isConnected) return;
    card.replaceChildren(el('h3', '資源用量'));
    if (!st.last) {
      card.append(el('p', st.error ? `無法讀取資源用量：${st.error}` : '正在讀取資源用量…', st.error ? 'bad' : 'muted'));
      return;
    }
    const memory = st.last.units.map(unit => unit.memory).filter(value => typeof value === 'number');
    const grid = el('div', undefined, 'usage');
    const cpu = el('div', undefined, 'usage-item'), mem = el('div', undefined, 'usage-item');
    cpu.append(el('span', 'CPU', 'usage-label'), el('strong', st.usage ? percent(st.usage.total) : '計算中…', 'usage-value'),
      el('span', `全機 ${st.last.cpus} 核心 = 100%`, 'muted'));
    mem.append(el('span', '記憶體', 'usage-label'), el('strong', memory.length ? bytes(memory.reduce((a, b) => a + b, 0)) : '未提供', 'usage-value'),
      el('span', `${st.last.units.length} 個元件合計`, 'muted'));
    grid.append(cpu, mem);
    card.append(grid);
    if (st.last.units.length > 1) {
      const details = el('details', undefined, 'usage-units'), list = el('dl', undefined, 'details');
      details.append(el('summary', '各元件'));
      for (const unit of st.last.units) {
        const parts = [ACTIVE[unit.active] || unit.active, bytes(unit.memory)];
        if (st.usage && typeof st.usage.units[unit.id] === 'number') parts.push(`CPU ${percent(st.usage.units[unit.id])}`);
        list.append(el('dt', unit.id), el('dd', parts.join(' · ')));
      }
      details.append(list);
      card.append(details);
    }
    const time = new Date(st.last.at).toLocaleTimeString('zh-TW', { hour12: false });
    card.append(el('p', `每 30 秒更新（只在這個分頁開著時）· 更新時間 ${time}${st.error ? ` · 上次讀取失敗：${st.error}` : ''}`, 'muted usage-note'));
  }

  function usageCard(panel, app) {
    const st = sampleOf(app), card = el('section', undefined, 'info-card');
    card.setAttribute('aria-label', '資源用量');
    st.card = card;
    panel.append(card);
    paintUsage(st);
    clearTimeout(st.timer); st.timer = 0;
    const age = st.last ? Date.now() - st.last.at : Infinity;
    if (age > FRESH_MS || st.error) sample(app, st);
    else schedule(st, st.usage ? REFRESH_MS - age : FIRST_MS);
  }

  // ---- start at boot, restart on failure ------------------------------------------------------------------------
  function bootCard(panel, app, ctx) {
    const card = el('section', undefined, 'info-card');
    card.setAttribute('aria-label', '開機與當機');
    panel.append(card);
    const k = key(app);
    // Up to four systemctl show reads on the helper side (the unit, then targets that want it).
    if (!boots.has(k)) boots.set(k, call(['app-boot-get', app.scope, app.main.id], 60000).then(data => ({ data }), e => ({ error: e.message })));
    const paint = got => {
      if (!card.isConnected) return;
      card.replaceChildren(el('h3', '開機與當機'));
      if (!got) { card.append(el('p', '正在讀取…', 'muted')); return; }
      if (got.error) {
        card.append(el('p', `無法讀取：${got.error}`, 'bad'), button('重新讀取', 'link', () => { boots.delete(k); card.remove(); bootCard(panel, app, ctx); }));
        return;
      }
      const d = got.data, list = el('dl', undefined, 'details');
      let boot, bootNote;
      if (d.starts_at_boot) {
        boot = '會';
        bootNote = d.linger === true ? `由 ${d.boot_target} 啟動；帳號 ${ctx.owner || ''} 已開啟 linger，不必登入。` : `由 ${d.boot_target} 啟動。`;
      } else if (d.boot_target && d.linger === false) {
        boot = '要等帳號登入';
        bootNote = `帳號 ${ctx.owner || ''} 沒有開啟 linger：開機後要等這個帳號登入，服務才會啟動。管理員可執行 sudo loginctl enable-linger ${ctx.owner || '<帳號>'}。`;
      } else {
        boot = '不會';
        bootNote = '服務沒有設定開機啟動（[Install] WantedBy）。';
      }
      const restart = d.restart && d.restart !== 'no' ? `會：${RESTART[d.restart] || d.restart}` : '不會';
      const restartNote = [`Restart=${d.restart || '未提供'}`, d.restart && d.restart !== 'no' && d.restart_sec ? `間隔 ${d.restart_sec}` : '',
        typeof d.restarts === 'number' ? `已自動重新啟動 ${d.restarts} 次` : ''].filter(Boolean).join(' · ');
      const value = (text, note) => { const dd = el('dd'); dd.append(el('strong', text), el('span', note, 'muted')); return dd; };
      list.append(el('dt', '開機自動啟動'), value(boot, bootNote), el('dt', '當機自動重啟'), value(restart, restartNote));
      card.append(list, el('p', d.kind === 'quadlet'
        ? '這兩項由應用套件的服務設定（Quadlet 的 [Install] 與 Restart=）決定，這裡只顯示目前狀態；需要變更時請由應用套件調整後重新安裝。'
        : '這兩項由服務的單元檔（[Install] 與 Restart=）決定，這裡只顯示目前狀態；需要變更時請由系統管理員調整。', 'muted'));
    };
    paint(null);
    boots.get(k).then(paint);
  }

  /** The cards below the buttons of the Info tab. */
  function render(panel, app, ctx = {}) {
    usageCard(panel, app);
    bootCard(panel, app, ctx);
  }

  /** A newly opened app reads its start-up settings again. */
  function forget(app) { boots.delete(key(app)); }

  return { version, render, forget };
})();
