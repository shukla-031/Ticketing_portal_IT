/* Redesign helper: fills the new layout blocks from data already on the page.
   Does not call the API and does not touch app.js logic. */
(() => {
  /* ---- Anti-flash on refresh: if a session exists, hide the login page until the app has restored it ---- */
  const root = document.documentElement;
  const hasToken = () => { try { return !!sessionStorage.getItem('inn_session'); } catch (e) { return false; } };
  if (hasToken()) {
    root.classList.add('booting');
    const stop = () => { root.classList.remove('booting'); clearInterval(bootTimer); };
    const bootTimer = setInterval(() => {
      const shown = ['adminPanel', 'engineerPanel', 'userPanel'].some((id) => { const p = document.getElementById(id); return p && !p.classList.contains('hidden'); });
      if (shown || !hasToken()) stop();
    }, 100);
    setTimeout(stop, 15000);
  }

  /* ---- Login page: never show old / autofilled values after a refresh or back navigation ---- */
  let typedOnLogin = false;
  const loginFields = () => ['loginEmpCode', 'loginPassword'].map((id) => document.getElementById(id)).filter(Boolean);
  function clearLogin() { if (!typedOnLogin) loginFields().forEach((el) => { el.value = ''; }); }
  loginFields().forEach((el) => {
    el.setAttribute('readonly', '');               // browsers do not autofill read-only fields
    const unlock = () => el.removeAttribute('readonly');
    el.addEventListener('focus', unlock); el.addEventListener('pointerdown', unlock);
    el.addEventListener('keydown', () => { typedOnLogin = true; });
    el.addEventListener('paste', () => { typedOnLogin = true; });
  });
  clearLogin();
  [60, 250, 700, 1500].forEach((ms) => setTimeout(clearLogin, ms));
  window.addEventListener('load', clearLogin);
  window.addEventListener('pageshow', () => { typedOnLogin = false; clearLogin(); });

  const $ = (s) => document.querySelector(s);
  const panel = () => ['adminPanel', 'engineerPanel'].map((id) => document.getElementById(id)).find((p) => p && !p.classList.contains('hidden'));


  /* Sidebar minimise / expand toggle (state remembered) */
  const KEY = 'sbCollapsed';
  const ICON = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 6h18M3 12h18M3 18h18"/></svg>';
  const isCollapsed = () => { try { return localStorage.getItem(KEY) === '1'; } catch (e) { return false; } };
  function applyCollapse(on) {
    ['adminPanel', 'engineerPanel'].forEach((id) => { const p = document.getElementById(id); if (p) p.classList.toggle('sb-collapsed', on); });
  }
  function ensureToggle() {
    ['adminPanel', 'engineerPanel'].forEach((id) => {
      const p = document.getElementById(id); if (!p) return;
      const bar = p.querySelector('.topbar');
      if (bar && !bar.querySelector('.sb-toggle')) {
        const b = document.createElement('button');
        b.type = 'button'; b.className = 'sb-toggle'; b.title = 'Minimise / expand menu'; b.innerHTML = ICON;
        bar.insertBefore(b, bar.firstChild);
      }
      p.querySelectorAll('.admin-menu-bar .menu-item').forEach((m) => { if (!m.title) { const c = m.cloneNode(true); c.querySelectorAll('.bell-count,.nav-badge,svg').forEach((x) => x.remove()); m.title = c.textContent.trim(); } });
    });
    applyCollapse(isCollapsed());
  }
  document.addEventListener('click', (e) => {
    if (!e.target.closest || !e.target.closest('.sb-toggle')) return;
    const on = !isCollapsed();
    try { localStorage.setItem(KEY, on ? '1' : '0'); } catch (err) {}
    applyCollapse(on);
  });

  function sync() {
    ensureToggle();
    const p = panel();
    if (!p) return;
    const admin = p.id === 'adminPanel';
    const name = (admin ? $('#adminNameLabel') : $('#engNameLabel'))?.textContent.trim() || '';
    const role = admin ? ($('#adminRoleLabel')?.textContent.trim() || 'Admin') : 'Engineer';
    const logo = p.querySelector('.topbar .brand-logo-img')?.src;
    p.querySelectorAll('.sb-name').forEach((e) => { e.textContent = name; });
    p.querySelectorAll('.sb-role').forEach((e) => { e.textContent = role; });
    p.querySelectorAll('.sb-av').forEach((e) => { if (!e.dataset.photo) e.textContent = (name[0] || '?').toUpperCase(); });
    if (logo) p.querySelectorAll('.sb-logo').forEach((e) => { if (e.src !== logo) e.src = logo; });
    document.querySelectorAll('.qa-btn[data-tab]').forEach((b) => {
      const m = document.querySelector(`#adminMenu [data-arg="${b.dataset.tab}"]`);
      b.classList.toggle('hidden', !m || m.classList.contains('hidden'));
    });
    const now = new Date(); const h = now.getHours();
    const g = $('#heroGreeting');
    if (g) g.textContent = `${h < 12 ? 'Good morning' : h < 17 ? 'Good afternoon' : 'Good evening'}, ${name.split(' ')[0]}`;
    const d = $('#heroDate'); const t = $('#heroTime');
    if (d) d.textContent = now.toLocaleDateString(undefined, { weekday: 'short', day: 'numeric', month: 'short', year: 'numeric' });
    if (t) t.textContent = now.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' });
  }


  /* Analytics "Tickets by Main Category": re-draws the app's pie as a modern donut.
     Reads the data from the legend text ("Hardware: 5"); if nothing is found it leaves the original chart alone. */
  const PIE_COLORS = [['#3b82f6', '#6366f1'], ['#14b8a6', '#06b6d4'], ['#f59e0b', '#f97316'], ['#a855f7', '#ec4899'], ['#10b981', '#84cc16'], ['#ef4444', '#f43f5e']];
  const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  function readPie(el) {
    const out = []; const seen = new Set();
    el.querySelectorAll('*').forEach((n) => {
      const own = Array.from(n.childNodes).filter((x) => x.nodeType === 3).map((x) => x.nodeValue).join('').trim();
      const m = own.match(/^(.+?):\s*(\d+(?:\.\d+)?)$/);
      if (m && !seen.has(m[1].trim())) { seen.add(m[1].trim()); out.push({ label: m[1].trim(), value: +m[2] }); }
    });
    return out;
  }
  function buildPie(el, data, label, sig) {
    label = label || 'Tickets';
    const total = data.reduce((a, d) => a + d.value, 0);
    if (!total) return;
    const R = 78, C = 2 * Math.PI * R, GAP = data.length > 1 ? 4 : 0;
    let acc = 0, defs = '', segs = '', rows = '';
    data.forEach((d, i) => {
      const [c1, c2] = PIE_COLORS[i % PIE_COLORS.length];
      const len = (d.value / total) * C;
      const pct = Math.round((d.value / total) * 100);
      defs += `<linearGradient id="ppg${i}" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="${c1}"/><stop offset="1" stop-color="${c2}"/></linearGradient>`;
      segs += `<circle class="pp-seg" data-i="${i}" cx="110" cy="110" r="${R}" fill="none" stroke="${c1}" stroke-width="26" style="--c:${c1}" stroke-dasharray="${Math.max(len - GAP, 0.5).toFixed(2)} ${C.toFixed(2)}" stroke-dashoffset="${(-acc).toFixed(2)}"/>`;
      rows += `<div class="pp-row" data-i="${i}"><span class="pp-dot" style="background:linear-gradient(135deg,${c1},${c2})"></span><span class="pp-name">${esc(d.label)}</span><b class="pp-val">${d.value}</b><span class="pp-pct">${pct}%</span><i class="pp-bar"><u style="width:${pct}%;background:linear-gradient(90deg,${c1},${c2})"></u></i></div>`;
      acc += len;
    });
    el.innerHTML = `<div class="pie-pro"><div class="pp-ring"><svg viewBox="0 0 220 220" aria-hidden="true"><defs>${defs}</defs><circle cx="110" cy="110" r="${R}" fill="none" class="pp-track" stroke-width="26"/><g transform="rotate(-90 110 110)">${segs}</g></svg><div class="pp-center"><b>${total}</b><small>${esc(label)}</small></div></div><div class="pp-legend">${rows}</div></div>`;
    const root = el.querySelector('.pie-pro'); root.dataset.sig = sig || ''; const cb = root.querySelector('.pp-center b'); const cs = root.querySelector('.pp-center small');
    const reset = () => { root.classList.remove('hov'); root.querySelectorAll('.on').forEach((x) => x.classList.remove('on')); cb.textContent = total; cs.textContent = label; };
    root.addEventListener('mouseover', (e) => {
      const t = e.target.closest('[data-i]'); if (!t) return;
      const i = t.dataset.i; const d = data[i];
      root.classList.add('hov');
      root.querySelectorAll('.on').forEach((x) => x.classList.remove('on'));
      root.querySelectorAll(`[data-i="${i}"]`).forEach((x) => x.classList.add('on'));
      cb.textContent = Math.round((d.value / total) * 100) + '%'; cs.textContent = d.label;
    });
    root.addEventListener('mouseleave', reset);
  }

  /* Overview "Ticket Categories" donut: same style, data read from its legend rows */
  function enhanceDash() {
    const el = document.getElementById('catDonut'); const lg = document.getElementById('catLegend');
    if (!el || !lg) return;
    const rows = Array.from(lg.querySelectorAll('.cl-row'));
    const sig = rows.map((r) => r.textContent.replace(/\s+/g, ' ').trim()).join('|');
    if (!rows.length) return;
    const cur = el.querySelector('.pie-pro');
    if (cur && cur.dataset.sig === sig) return;
    try {
      const data = rows.map((r) => {
        const name = (r.querySelector('.cl-name') || r).textContent.trim();
        const m = ((r.querySelector('b') || {}).textContent || '').match(/\d+(?:\.\d+)?/);
        return { label: name, value: m ? +m[0] : 0 };
      }).filter((d) => d.label && d.value > 0);
      if (data.length) buildPie(el, data, 'Total', sig);
    } catch (e) { /* keep original donut */ }
  }

  function enhancePie() {
    const el = document.getElementById('an2Pie');
    if (!el || el.querySelector('.pie-pro')) return;
    try { const data = readPie(el); if (data.length) buildPie(el, data); } catch (e) { /* keep original chart */ }
  }


  /* Ticket detail: clearly show which action (Assign / Transfer / Status ...) is currently open */
  (function ticketActions() {
    let activeLabel = '';
    const lab = (b) => b.textContent.replace(/\s+/g, ' ').trim();
    const formEl = () => document.getElementById('tdActionForm');
    function paint() {
      const box = document.getElementById('tdActions'); if (!box) return;
      const open = !!(formEl() && formEl().textContent.trim());
      if (!open) activeLabel = '';
      let any = false;
      box.querySelectorAll('button').forEach((b) => {
        const t = lab(b);
        b.classList.toggle('ta-ok', /^\W*resolve/i.test(t));
        b.classList.toggle('ta-bad', /escalat|reject|delete|cancel ticket/i.test(t));
        const on = open && !!activeLabel && t === activeLabel;
        b.classList.toggle('is-active', on);
        b.setAttribute('aria-pressed', on ? 'true' : 'false');
        if (on) any = true;
      });
      box.classList.toggle('has-active', any);
    }
    document.addEventListener('click', (e) => {
      const b = e.target.closest && e.target.closest('#tdActions button'); if (!b) return;
      const t = lab(b); const before = formEl() ? formEl().innerHTML : '';
      setTimeout(() => {
        const now = formEl() ? formEl().innerHTML.trim() : '';
        if (!now) activeLabel = ''; else if (now !== before.trim()) activeLabel = t;
        paint();
      }, 80);
    }, true);
    const mo = new MutationObserver(paint);
    ['tdActions', 'tdActionForm'].forEach((id) => { const n = document.getElementById(id); if (n) mo.observe(n, { childList: true, subtree: true }); });
    paint();
  })();

  setInterval(() => { sync(); enhancePie(); enhanceDash(); }, 1000);
  sync();
})();

/* Dark mode: cursor spotlight (page + cards) */
(function () {
  var root = document.documentElement;
  var ticking = false, lastEvt = null;

  function apply() {
    ticking = false;
    if (!lastEvt || !document.body.classList.contains('dark')) return;
    var e = lastEvt;
    root.style.setProperty('--mx', e.clientX + 'px');
    root.style.setProperty('--my', e.clientY + 'px');
    var card = e.target.closest && e.target.closest('.asset-card, .issue-card');
    if (card) {
      var r = card.getBoundingClientRect();
      card.style.setProperty('--cx', (e.clientX - r.left) + 'px');
      card.style.setProperty('--cy', (e.clientY - r.top) + 'px');
    }
  }

  document.addEventListener('mousemove', function (e) {
    lastEvt = e;
    if (!ticking) { ticking = true; requestAnimationFrame(apply); }
  }, { passive: true });

  /* card se mouse hatne pe uski light band karo */
  document.addEventListener('mouseout', function (e) {
    var card = e.target.closest && e.target.closest('.asset-card, .issue-card');
    if (card && !card.contains(e.relatedTarget)) {
      card.style.removeProperty('--cx');
      card.style.removeProperty('--cy');
    }
  });
})();