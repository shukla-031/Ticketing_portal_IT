/* =====================================================================
   Innovatiview Helpdesk — frontend (RBAC + team-based ticketing)
   ---------------------------------------------------------------------
   Security model
   • Auth = per-user session token (sessionStorage) sent as Bearer header.
   • After login the app loads  GET /api/v2/auth/me  →  { user, permissions, scope }.
     `permissions` and `scope` ONLY decide what the UI shows. Every action is
     re-validated by the backend; a 403 from the server always wins.
   • All permission logic for the UI lives in ONE place: the `Policy` object.
   • Every server value is HTML-escaped (esc) before innerHTML; strict CSP
     (no inline handlers, hash-pinned script) is the second line of defence.
   ===================================================================== */
'use strict';

(() => {
  // ================= CONFIG =================
  const API_BASE_URL = (document.querySelector('meta[name="api-base-url"]')?.content || '').trim().replace(/\/+$/, '');
  const TOKEN_KEY = 'inn_session';
  const THEME_KEY = 'inn_theme';
  const SLA_DAYS = 14;              // SLA: 14 days from creation (server may send sla_due_at)
  const SLA_WARN_DAYS = 4;          // "At risk" when fewer than 4 days remain
  const MAX_CSV_BYTES = 1024 * 1024;
  const MAX_CSV_ROWS = 500;
  const MAX_LOGO_BYTES = 200 * 1024;
  const MAX_LIST_ROWS = 500;
  const AUTO_REFRESH_MS = 60000;
  const LOGO_MIME = ['image/png', 'image/jpeg', 'image/webp', 'image/gif'];
  const EMP_CODE_RE = /^[A-Z0-9][A-Z0-9_-]{1,31}$/;
  const ASSET_CODE_RE = /^[A-Z0-9][A-Z0-9_\-/]{1,39}$/;
  const EMAIL_RE = /^[^\s@<>()[\]\\,;:"]+@[^\s@<>()[\]\\,;:"]+\.[A-Za-z]{2,}$/;
  const HEX_RE = /^#[0-9a-fA-F]{6}$/;

  const TEAMS = ['SOC', 'NOC', 'Operations', 'Inventory'];
  const ROLES = ['user', 'engineer', 'admin'];
  const ADMIN_TYPES = { operations_inventory_admin: 'Operations & Inventory Admin', soc_noc_admin: 'SOC & NOC Admin' };
  const PRIORITIES = ['Critical', 'High', 'Medium', 'Low'];
    const ACTIVE_STATUSES = ['Open', 'Assigned', 'In Progress', 'On Hold', 'Awaiting Inventory'];
  const ALL_STATUSES = ['Open', 'Assigned', 'In Progress', 'On Hold', 'Awaiting Inventory', 'Resolved', 'Closed'];
  const ASSET_TYPES = ['Laptop', 'Desktop', 'Monitor', 'Keyboard', 'Mouse', 'Charger', 'Other'];
  const ASSET_STATUSES = ['Available', 'Assigned', 'Recovered', 'Faulty', 'Retired'];

  /* Fallback category→team map, used ONLY to show the user a routing hint when
     GET /api/v2/ticket-categories is unavailable. The server decides the real team. */
  const DEFAULT_CATEGORIES = [
    ['Hardware', 'Laptop/Desktop Hardware Issue', 'Operations'],
    ['Hardware', 'Keyboard/Mouse', 'Operations'],
    ['Hardware', 'Monitor/Display', 'Operations'],
    ['Hardware', 'Battery/Charger', 'Operations'],
    ['Hardware', 'Printer', 'Operations'],
    ['Hardware', 'USB/Peripheral', 'Operations'],
    ['Hardware', 'Other Hardware Issue', 'Operations'],
    ['Hardware', 'Laptop Replacement Request', 'Inventory'],
    ['Software', 'Operating System', 'Operations'],
    ['Software', 'Application Issue', 'Operations'],
    ['Software', 'Email / Outlook', 'Operations'],
    ['Software', 'Drivers', 'Operations'],
    ['Software', 'License Request', 'Operations'],
    ['Network', 'WiFi', 'NOC'],
    ['Network', 'VPN', 'NOC'],
    ['Network', 'LAN / Ethernet', 'NOC'],
    ['Network', 'Internet Connectivity', 'NOC'],
    ['Network', 'VoIP / IP Phone', 'NOC'],
    ['Network', 'CCTV Camera', 'NOC'],
    ['Network', 'IP Camera Connectivity', 'NOC'],
    ['Network', 'Network Printer', 'NOC'],
    ['Network', 'Network Switch', 'NOC'],
    ['Network', 'Router Issues', 'NOC'],
    ['Network', 'Firewall Issues', 'NOC'],
    ['Network', 'DNS Issues', 'NOC'],
    ['Network', 'IP Address Conflict', 'NOC'],
    ['Network', 'Port Connectivity', 'NOC'],
    ['Network', 'Server Connectivity', 'NOC'],
    ['Network', 'Network Access / Permission', 'NOC'],
    ['Network', 'Slow Network', 'NOC'],
    ['Network', 'Network Disconnection', 'NOC'],
    ['Network', 'Network Cable / Patch Cord', 'NOC'],
    ['Network', 'WiFi Access Point', 'NOC'],
    ['Network', 'Network Configuration', 'NOC'],
    ['Security', 'Phishing / Suspicious Email', 'SOC'],
    ['Security', 'Malware / Virus', 'SOC'],
    ['Security', 'Account Locked / Access', 'SOC'],
    ['Security', 'Data Leak Concern', 'SOC'],
    ['Other', 'Access Request', 'Operations'],
    ['Other', 'General Query', 'Operations'],
    ['Other', 'Other', 'Operations'],
  ].map(([issue_type, name, team]) => ({ issue_type, name, team, priority: 'Medium' }));

  /* Fallback permission policy — used ONLY if an older backend's /auth/me does not
     return `permissions` / `scope`. It must mirror the backend policy module.
     The backend remains the authority. */
  const FALLBACK_POLICY = {
    user: () => ['tickets.create', 'tickets.view_own', 'assets.view_own'],
    engineer: (u) => {
      const p = ['tickets.view_all', 'tickets.self_assign', 'tickets.update_status', 'tickets.remark', 'tickets.resolve', 'tickets.close', 'tickets.escalate'];
      if (u.team === 'Operations' || u.team === 'Inventory') p.push('tickets.transfer');
      return p;
    },
    admin: (u) => {
      const p = ['tickets.view_all', 'tickets.assign', 'tickets.transfer', 'tickets.manage_escalations', 'tickets.change_priority',
        'tickets.update_status', 'tickets.remark', 'tickets.resolve', 'tickets.close', 'analytics.view', 'workload.view'];
      if (u.admin_type === 'operations_inventory_admin') {
        p.push('users.manage', 'users.create_admin', 'assets.manage', 'analytics.assets', 'audit.view', 'emails.view', 'settings.manage');
      }
      return p;
    },
  };
  function fallbackScope(u) {
    if (u.role === 'engineer') {
      return { team: u.team, assign_teams: [], transfer_teams: u.team === 'Operations' ? ['SOC', 'NOC', 'Inventory'] : u.team === 'Inventory' ? ['SOC', 'NOC', 'Operations'] : [] };
    }
    if (u.role === 'admin') {
      const t = u.admin_type === 'operations_inventory_admin' ? TEAMS.slice() : u.admin_type === 'soc_noc_admin' ? ['SOC', 'NOC'] : [];
      return { team: u.team, assign_teams: t, transfer_teams: t };
    }
    return { team: null, assign_teams: [], transfer_teams: [] };
  }

  const DEFAULT_BRANDING = {
    app_name: 'Innovatiview', company: 'Innovatiview India Limited',
    tagline: 'Raising a ticket is the first step to a 101% solution. Our IT team is here to keep your workspace running smoothly.',
    accent_color: '#2563eb', accent_color_2: '#7c3aed', theme: 'light',
    show_stats: true, show_chart: true, login_branding: true, logo_base64: '', login_bg_base64: '', login_bg_opacity: 10,
  };
  let DEFAULT_LOGO = '';

  // ================= STATE =================
  const state = {
    user: null, perms: new Set(), scope: { team: null, assign_teams: [], transfer_teams: [] },
    categories: DEFAULT_CATEGORIES.slice(), catsFromApi: false,
    selectedAsset: null, issueType: null, workLocation: { location: '', floor: '' },
    tickets: [], engineers: [], users: [], assets: [], assetHistory: new Map(),
    emailLog: [], auditLog: [],
    engView: 'mine', adminView: 'all', engPeriod: 'weekly', chartType: 'area', period: 'weekly',
    detail: null, tdTab: 'timeline', tdForm: null,
    editingUser: null, editingAsset: null, assetAction: null, pickedEmployee: null, reasonCb: null,
    expandedAssets: new Set(), activeAdminTab: 'overview',
    branding: { ...DEFAULT_BRANDING }, pendingLogo: null, busy: new Set(), refreshTimer: null,
  };

  // ================= HELPERS =================
  const $ = (id) => document.getElementById(id);
  const arr = (v) => (Array.isArray(v) ? v : []);
  const str = (v) => (v === null || v === undefined ? '' : String(v));
  const ESC_MAP = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;', '`': '&#96;' };
  function esc(v) { return str(v).replace(/[&<>"'`]/g, (c) => ESC_MAP[c]); }
  function setText(id, v) { const el = $(id); if (el) el.textContent = str(v); }
  function initial(name) { return (str(name).trim().charAt(0) || '?').toUpperCase(); }
  function ts(v) { const d = new Date(v).getTime(); return Number.isNaN(d) ? null : d; }
  function fmtDate(v) { const d = ts(v); return d === null ? '—' : new Date(d).toLocaleDateString(); }
  function fmtDateTime(v) { const d = ts(v); return d === null ? '—' : new Date(d).toLocaleString(); }
  function fmtDuration(ms) {
    if (!Number.isFinite(ms) || ms < 0) return '—';
    const h = ms / 3600000;
    return h < 24 ? `${h.toFixed(1)} h` : `${(h / 24).toFixed(1)} d`;
  }
  function lsGet(k) { try { return localStorage.getItem(k); } catch { return null; } }
  function lsSet(k, v) { try { localStorage.setItem(k, v); } catch { /* ignore */ } }
  function fillSelect(sel, options, { placeholder, value } = {}) {
    sel.innerHTML = '';
    if (placeholder !== undefined) { const o = document.createElement('option'); o.value = ''; o.textContent = placeholder; sel.appendChild(o); }
    options.forEach((opt) => {
      const o = document.createElement('option');
      if (typeof opt === 'object') { o.value = opt.value; o.textContent = opt.label; } else { o.value = opt; o.textContent = opt; }
      sel.appendChild(o);
    });
    if (value !== undefined && [...sel.options].some((o) => o.value === value)) sel.value = value;
  }

  function toast(msg, type = 'info') {
    const el = $('toast');
    el.textContent = str(msg).slice(0, 300);
    el.className = `toast ${type} show`;
    clearTimeout(toast._t);
    toast._t = setTimeout(() => el.classList.remove('show'), 4500);
  }

  async function withBusy(key, btn, label, fn) {
    if (state.busy.has(key)) return undefined;
    state.busy.add(key);
    const old = btn ? btn.textContent : '';
    if (btn) { btn.disabled = true; btn.setAttribute('aria-busy', 'true'); if (label) btn.textContent = label; }
    try { return await fn(); } finally {
      state.busy.delete(key);
      if (btn) { btn.disabled = false; btn.removeAttribute('aria-busy'); if (label) btn.textContent = old; }
    }
  }

  const session = {
    get() { try { return sessionStorage.getItem(TOKEN_KEY); } catch { return null; } },
    set(t) { try { sessionStorage.setItem(TOKEN_KEY, t); } catch { /* ignore */ } },
    clear() { try { sessionStorage.removeItem(TOKEN_KEY); } catch { /* ignore */ } },
  };

  // ================= API =================
  class ApiError extends Error { constructor(message, status) { super(message); this.status = status; } }

  async function api(endpoint, { method = 'GET', body, auth = true, timeout = 20000 } = {}) {
    const headers = { Accept: 'application/json' };
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const token = session.get();
    if (auth && token) headers.Authorization = `Bearer ${token}`;
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeout);
    let res;
    try {
      res = await fetch(API_BASE_URL + endpoint, {
        method, headers, body: body !== undefined ? JSON.stringify(body) : undefined,
        signal: ctrl.signal, cache: 'no-store', credentials: 'same-origin',
      });
    } catch (e) {
      throw new ApiError(e.name === 'AbortError' ? 'The server took too long to respond.' : 'Cannot reach the server. Please try again.', 0);
    } finally { clearTimeout(timer); }

    if (res.status === 401 && auth && state.user) { sessionExpired(); throw new ApiError('Your session has expired. Please log in again.', 401); }
    let data = null;
    if ((res.headers.get('content-type') || '').includes('application/json')) { try { data = await res.json(); } catch { data = null; } }
    if (!res.ok) {
      let msg = `Request failed (${res.status})`;
      if (data && typeof data.detail === 'string') msg = data.detail;
      else if (data && Array.isArray(data.detail) && data.detail[0] && data.detail[0].msg) msg = String(data.detail[0].msg);   // FastAPI 422 validation errors
      else if (res.status === 403) msg = 'You do not have permission to do that.';
      else if (res.status === 404) msg = 'Not found.';
      else if (res.status === 409) msg = 'Conflict — the record was changed by someone else. Refresh and try again.';
      else if (res.status === 429) msg = 'Too many requests. Please wait and try again.';
      throw new ApiError(msg.slice(0, 220), res.status);
    }
    if (Array.isArray(data)) return { items: data };   // some endpoints return a bare list
    return data && typeof data === 'object' ? data : {};
  }

  function featureError(e, endpoint) {
    if (e.status === 403) return '<div class="perm-denied"><div class="icon">⛔</div><h3>Access denied</h3><p class="muted">The server rejected this request for your account.</p></div>';
    if (e.status === 404 || e.status === 405) return `<div class="empty"><div class="icon">🧩</div><h3>Not available yet</h3><p>This view needs the backend endpoint <code>${esc(endpoint)}</code>.</p></div>`;
    return `<div class="empty"><div class="icon">⚠️</div><h3>Could not load</h3><p class="error-text">${esc(e.message)}</p></div>`;
  }

  // ================= NORMALIZERS (accept new snake_case + old camelCase API) =================
  function normRole(r) {
    const v = str(r).toLowerCase().trim();
    if (v === 'admin' || /(^|[\s_-])admin$/.test(v)) return 'admin';
    if (v === 'engineer' || /(^|[\s_-])engineer$/.test(v)) return 'engineer';
    return 'user';
  }
  function normTeam(v) {
    const s = str(v).toLowerCase().replace(/\bteam\b/g, '').replace(/[_-]+/g, ' ').trim();
    return TEAMS.find((t) => t.toLowerCase() === s) || null;
  }
  function normStatus(s) {
    const v = str(s).toLowerCase().trim();
    return ALL_STATUSES.find((x) => x.toLowerCase() === v) || (v === 'deactivate' ? 'Open' : (str(s) || 'Open'));
  }
  function normalizeUser(u) {
    if (!u || typeof u !== 'object' || !u.employee_code) return null;
    const role = normRole(u.role || u.user_type);
    return {
      employee_code: str(u.employee_code),
      full_name: str(u.full_name || u.name || u.employee_code),
      email: str(u.email), phone: str(u.phone),
      role,
      team: normTeam(u.team ?? u.team_name ?? u.support_team),
      admin_type: role === 'admin' && ADMIN_TYPES[u.admin_type] ? u.admin_type : null,
      designation: str(u.designation), department: str(u.department),
      reporting_manager: str(u.reporting_manager), office_location: str(u.office_location),
      is_active: typeof u.is_active === 'boolean' ? u.is_active : (u.status ? str(u.status).toLowerCase() === 'active' : true),
      created_at: u.created_at, updated_at: u.updated_at, deactivated_at: u.deactivated_at,
      avatar_base64: str(u.avatar_base64), force_change: u.force_change === true,
      open_count: Number(u.open_count) || 0,
    };
  }
  function normClassification(c) {
    if (!c || typeof c !== 'object' || Array.isArray(c)) return null;
    const o = {
      main_category: str(c.main_category ?? c.category), subcategory: str(c.subcategory),
      specific_issue: str(c.specific_issue ?? c.issue_type), custom_issue: str(c.custom_issue),
      issue_description: str(c.issue_description ?? c.description),
    };
    return o.main_category || o.subcategory || o.specific_issue ? o : null;
  }
  function normalizeTicket(t) {
    if (!t || typeof t !== 'object') return null;
    const id = str(t.ticket_id ?? t.id);
    if (!id) return null;
    return {
      id,
      subject: str(t.subject), description: str(t.description),
      category: str(t.category), issue_type: str(t.issue_type ?? t.type),
      priority: PRIORITIES.includes(t.priority) ? t.priority : (str(t.priority) || 'Medium'),
      status: normStatus(t.status),
      assigned_team: TEAMS.includes(t.assigned_team) ? t.assigned_team : null,
      assigned_to: str(t.assigned_to ?? t.assigned_to_code ?? t.assigned_engineer_code ?? t.assignedEngineerCode) || null,
      assigned_to_name: str(t.assigned_to_name ?? t.assignedEngineer),
      assignment_type: str(t.assignment_type),
      escalation_status: str(t.escalation_status),
      escalation_type: str(t.escalation_type),
      escalation_reason: str(t.escalation_reason),
      escalated_by: str(t.escalated_by_name || t.escalated_by), escalated_at: t.escalated_at,
      resolved_by: str(t.resolved_by), resolved_by_name: str(t.resolved_by_name || t.resolved_by), resolved_at: t.resolved_at,
      closed_by: str(t.closed_by_name || t.closed_by), closed_at: t.closed_at,
      resolution_remarks: str(t.resolution_remarks),
      raised_by: str(t.raised_by ?? t.employeeCode), raised_by_name: str(t.raised_by_name ?? t.requester),
      department: str(t.department), office_location: str(t.office_location),
      asset_code: str(t.asset_code ?? t.assetCode), asset_name: str(t.asset_name ?? t.asset),
      work_location: t.work_location ?? t.workLocation ?? null,
      created_at: t.created_at ?? t.createdAt, updated_at: t.updated_at ?? t.updatedAt,
      sla_due_at: t.sla_due_at ?? null,
      sla_category: str(t.sla_category ?? t.sla_name),
      sla_hours: numOrNull(t.sla_resolution_hours ?? t.sla_hours),
      sla_warn_hours: numOrNull(t.sla_warn_hours),
      is_overdue: typeof t.is_overdue === 'boolean' ? t.is_overdue : (typeof t.overdue === 'boolean' ? t.overdue : null),
      pending_hours: t.pending_hours !== null && t.pending_hours !== undefined && Number.isFinite(Number(t.pending_hours)) ? Number(t.pending_hours) : null,
      allowed_actions: Array.isArray(t.allowed_actions) ? t.allowed_actions : null,
      classification: normClassification(t.closure_classification ?? t.classification),
    };
  }
  function normalizeAsset(a) {
    if (!a || typeof a !== 'object' || !a.asset_code) return null;
    return {
      asset_code: str(a.asset_code), serial_number: str(a.serial_number),
      asset_type: str(a.asset_type), brand: str(a.brand), model: str(a.model),
      specifications: str(a.specifications ?? a.specs),
      status: ASSET_STATUSES.includes(a.status) ? a.status : (a.assigned_user_code || a.assigned_to ? 'Assigned' : 'Available'),
      assigned_user: str(a.assigned_user_code ?? a.assigned_to) || null,
      assigned_user_name: str(a.assigned_user_name ?? a.assigned_to_name),
      assigned_user_active: a.assigned_user_active !== false,
      assigned_user_team: str(a.assigned_user_team), assigned_user_department: str(a.assigned_user_department),
      assigned_user_location: str(a.assigned_user_location),
      assigned_at: a.assigned_at, assigned_by: str(a.assigned_by_name || a.assigned_by),
      recovered_at: a.recovered_at, recovered_by: str(a.recovered_by_name || a.recovered_by),
      created_at: a.created_at ?? a.added_at, updated_at: a.updated_at,
      history: Array.isArray(a.history) ? a.history : null,
    };
  }
  /* Ticket category rows from the API: accepts {issue_type|category, subcategory|name, assigned_team|team, default_priority|priority}. */
  function normalizeCategory(c) {
    if (!c || typeof c !== 'object' || c.is_active === false) return null;
    const name = str(c.subcategory || c.name).trim();
    if (!name) return null;
    return {
      issue_type: str(c.issue_type || c.category || 'Other').split('/')[0].trim() || 'Other',
      name,
      team: str(c.assigned_team || c.team).trim(),
      priority: str(c.default_priority || c.priority || 'Medium'),
    };
  }

  // ================= TICKET STATE HELPERS =================
  const isActiveT = (t) => ACTIVE_STATUSES.includes(t.status);
  const isEscalated = (t) => t.escalation_status.toLowerCase() === 'pending';
  const isResolvedOrClosed = (t) => t.status === 'Resolved' || t.status === 'Closed';
  const isMineT = (t) => !!state.user && !!t.assigned_to && t.assigned_to.toLowerCase() === state.user.employee_code.toLowerCase();
  const byNewest = (a, b) => (ts(b.created_at) || 0) - (ts(a.created_at) || 0);

    function fmtSpan(ms) {
    const h = Math.abs(ms) / 3600000;
    if (h < 1) return '<1h';
    if (h < 48) return `${Math.floor(h)}h`;
    return `${Math.floor(h / 24)}d`;
  }
  function numOrNull(v) { return v !== null && v !== undefined && v !== '' && Number.isFinite(Number(v)) ? Number(v) : null; }
  function slaHours(t) { return t.sla_hours !== null ? t.sla_hours : SLA_DAYS * 24; }
  function slaWarnHours(t) { return t.sla_warn_hours !== null ? t.sla_warn_hours : SLA_WARN_DAYS * 24; }
  function slaDue(t) {
    const d = ts(t.sla_due_at);
    if (d !== null) return d;
    const c = ts(t.created_at);
    return c === null ? null : c + slaHours(t) * 3600000;
  }
  function sla(t) {
    const due = slaDue(t);
    if (due === null) return { cls: 'ok', label: '—', sev: 'ok' };
    if (isResolvedOrClosed(t)) {
      const end = ts(t.resolved_at) ?? ts(t.closed_at) ?? ts(t.updated_at);
      const met = end === null || end <= due;
      return { cls: met ? 'done' : 'over', label: met ? 'SLA Met' : 'SLA Missed', sev: 'done', met };
    }
    const left = due - Date.now();
    if (left < 0) return { cls: 'over', label: `Breached · ${fmtSpan(left)}`, sev: 'over' };
    if (left < slaWarnHours(t) * 3600000) return { cls: 'warn', label: `At risk · ${fmtSpan(left)} left`, sev: 'warn' };
    return { cls: 'ok', label: `${fmtSpan(left)} left`, sev: 'ok' };
  }

  /* 48h overdue: the backend flag (is_overdue / overdue) and pending_hours are the source of truth.
     Local calculation is only a fallback for backends that do not send them yet. */
  const OVERDUE_H = 48;
  function pendingHours(t) { if (t.pending_hours !== null) return t.pending_hours; const c = ts(t.created_at); return c === null ? null : Math.floor((Date.now() - c) / 3600000); }
  const isOverdue = (t) => { if (!isActiveT(t)) return false; if (t.is_overdue !== null) return t.is_overdue; const h = pendingHours(t); return h !== null && h > OVERDUE_H; };
  const slaBadge = (t) => {
    const s = sla(t); const h = pendingHours(t);
    const od = isOverdue(t) ? `<span class="overdue-badge" title="Action required">⚠️ OVERDUE – 48H+ · ${h === null ? '?' : h}h</span>` : '';
    return `<span class="life-badge ${s.cls}">${esc(s.label)}</span>${od}`;
  };

  function statusBadge(s) {
    const cls = { open: 'open', 'in progress': 'progress', 'on hold': 'hold', 'awaiting inventory': 'hold', resolved: 'resolved', closed: 'closed', assigned: 'progress', available: 'open', recovered: 'hold', faulty: 'closed', retired: 'pending', active: 'open', delivered: 'open' }[str(s).toLowerCase()] || 'pending';
    return `<span class="badge badge-${cls}">${esc(str(s) || 'Unknown')}</span>`;
  }
  function priorityBadge(p) {
    const cls = { critical: 'high', high: 'high', medium: 'medium', low: 'low' }[str(p).toLowerCase()] || 'pending';
    return `<span class="badge badge-${cls}">${esc(str(p) || 'Medium')}</span>`;
  }
  function teamBadge(team) {
    return TEAMS.includes(team) ? `<span class="team-badge team-${team}">${esc(team)}</span>` : '<span class="team-badge team-none">Unrouted</span>';
  }
  const escBadge = (t) => (isEscalated(t) ? `<span class="badge badge-escalated">${t.escalation_type === 'reassignment_request' ? 'Reassign requested' : 'Escalated'}</span>` : '');
  function engineerCell(t) { return t.assigned_to ? `${esc(t.assigned_to_name || t.assigned_to)}` : '<span class="muted">Unassigned</span>'; }
  function locText(w) {
    if (!w || typeof w !== 'object' || !w.location) return '—';
    return str(w.location) + (w.floor ? ` - ${str(w.floor)}` : '');
  }

  const ACTION_ALIASES = {
    update_status: 'status', change_status: 'status', add_remark: 'remark', remarks: 'remark',
    change_priority: 'priority', assign_to_me: 'self_assign', 'self-assign': 'self_assign',
    escalate_to_admin: 'escalate', resolve_ticket: 'resolve', close_ticket: 'close',
    transfer_team: 'transfer', assign_engineer: 'assign',
  };
  const normAction = (a) => { const k = str(a).toLowerCase().trim(); return ACTION_ALIASES[k] || k; };

  // ================= POLICY (single source of UI permission logic) =================
  const Policy = {
    has: (p) => state.perms.has(p),
    role: () => (state.user ? state.user.role : null),
    isStaff: () => ['engineer', 'admin'].includes(Policy.role()),
    inAssignScope: (team) => state.scope.assign_teams.includes(team),
    transferTargets(t) {
      return state.scope.transfer_teams.filter((x) => x !== t.assigned_team);
    },
    canSelfAssign(t) {
      return Policy.role() === 'engineer' && Policy.has('tickets.self_assign') && isActiveT(t)
        && !t.assigned_to && !!t.assigned_team && t.assigned_team === state.user.team;
    },
    /** Returns the list of actions the current user may see for ticket t. */
    actions(t) {
      if (Array.isArray(t.allowed_actions) && t.allowed_actions.length) { // server list wins when it has content
        const mapped = t.allowed_actions.map(normAction);
        const unknown = mapped.filter((x) => !ACTION_BUTTONS[x]);
        if (unknown.length) console.warn('Unknown server actions (add to ACTION_ALIASES):', unknown);
        return mapped;
      }
      // empty/missing list -> local UI policy below (visibility only, backend still enforces)
      const a = [];
      const active = isActiveT(t);
      const role = Policy.role();
      if (role === 'engineer') {
        const mine = isMineT(t);
        const myTeamUnassigned = !t.assigned_to && t.assigned_team === state.user.team;
        if (Policy.canSelfAssign(t)) a.push('self_assign');
        if (active && mine && Policy.has('tickets.update_status')) a.push('status');
        if (active && (mine || myTeamUnassigned) && Policy.has('tickets.remark')) a.push('remark');
        if (active && mine && Policy.has('tickets.resolve')) a.push('resolve');
        if ((active || t.status === 'Resolved') && mine && Policy.has('tickets.close')) a.push('close');
        if (active && (mine || myTeamUnassigned) && Policy.has('tickets.transfer') && Policy.transferTargets(t).length) a.push('transfer');
        if (active && (mine || myTeamUnassigned) && Policy.has('tickets.escalate') && !isEscalated(t)) {
          if (!Policy.has('tickets.transfer')) a.push('request_reassign');
          a.push('escalate');
        }
      } else if (role === 'admin') {
        const scoped = !t.assigned_team || Policy.inAssignScope(t.assigned_team);
        if (scoped) {
          if (active && Policy.has('tickets.assign')) a.push('assign');
          if (active && Policy.has('tickets.transfer') && Policy.transferTargets(t).length) a.push('transfer');
          if (isEscalated(t) && Policy.has('tickets.manage_escalations')) a.push('review_escalation');
          if (active && Policy.has('tickets.update_status')) a.push('status');
          if (active && Policy.has('tickets.change_priority')) a.push('priority');
          if (t.status !== 'Closed' && Policy.has('tickets.remark')) a.push('remark');
          if (active && Policy.has('tickets.resolve')) a.push('resolve');
          if (t.status === 'Resolved' && Policy.has('tickets.close')) a.push('close');
        }
      }
      return a;
    },
    statusOptions(t) {
      const opts = ['In Progress', 'On Hold', 'Awaiting Inventory'];
      if (Policy.role() === 'admin' && !t.assigned_to) opts.unshift('Open');   // backend blocks Open while an engineer is assigned
      return opts.filter((s) => s !== t.status);
    },
  };

  // ================= EVENT DELEGATION =================
  const OVERLAYS = ['statListModal', 'reasonModal', 'assetActionModal', 'assetFormModal', 'userFormModal', 'infoModal', 'ticketModal', 'profileModal', 'resetPwModal'];
  function bindEvents() {
    document.addEventListener('click', (e) => {
      if (e.target.classList?.contains('modal-overlay')) { closeOverlay(e.target.id); return; }
      if (!e.target.closest('#notifPanel') && !e.target.closest('#bellBtn')) { $('notifPanel')?.classList.add('hidden'); $('bellBtn')?.setAttribute('aria-expanded', 'false'); }
      const el = e.target.closest('[data-action]');
      if (!el) return;
      const fn = actions[el.dataset.action];
      if (typeof fn !== 'function') { console.warn('Unknown action', el.dataset.action); return; }
      e.preventDefault();
      fn(el.dataset.arg, el, e);
    });
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') {
        const open = OVERLAYS.find((id) => !$(id).classList.contains('hidden'));
        if (open) { closeOverlay(open); return; }
        if (!$('greetOverlay').classList.contains('hidden')) { closeGreet(); return; }
        if (!$('notifPanel').classList.contains('hidden')) { $('notifPanel').classList.add('hidden'); return; }
        if ($('chatWindow').classList.contains('open')) closeChat();
        return;
      }
      const el = e.target;
      if ((e.key === 'Enter' || e.key === ' ') && el.getAttribute?.('role') === 'button' && el.dataset.action) { e.preventDefault(); el.click(); }
    });
    document.addEventListener('change', (e) => {
      const name = e.target.dataset?.change;
      if (name && typeof handlers[name] === 'function') handlers[name](e);
    });
    const timers = {};
    document.addEventListener('input', (e) => {
      const name = e.target.dataset?.input;
      if (!name || typeof handlers[name] !== 'function') return;
      clearTimeout(timers[name]);
      timers[name] = setTimeout(() => handlers[name](e), e.target.type === 'text' ? 150 : 0);
    });
    // Login button: direct click handler
$('loginBtn').addEventListener('click', (e) => {
  e.preventDefault();
  handleLogin();
});

// Allow Enter key to submit login
$('loginForm').addEventListener('keydown', (e) => {
  if (e.key === 'Enter') {
    e.preventDefault();
    handleLogin();
  }
});
    $('forgotForm').addEventListener('submit', (e) => { e.preventDefault(); submitForgot(); });
    $('userForm').addEventListener('submit', (e) => { e.preventDefault(); saveUser(); });
    $('assetForm').addEventListener('submit', (e) => { e.preventDefault(); saveAsset(); });
    $('assetActionForm').addEventListener('submit', (e) => { e.preventDefault(); submitAssetAction(); });
    $('reasonForm').addEventListener('submit', (e) => { e.preventDefault(); submitReason(); });
    $('profileForm').addEventListener('submit', (e) => { e.preventDefault(); saveProfile(); });
    $('pwForm').addEventListener('submit', (e) => { e.preventDefault(); changeMyPassword(); });
    bindGlobalSearch();
    document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'visible') autoRefresh(); });
  }

  // ================= INIT / AUTH =================
  async function init() {
    DEFAULT_LOGO = $('brandLogoImg').getAttribute('src');
    try { ['inn_user', 'inn_role'].forEach((k) => localStorage.removeItem(k)); } catch { /* ignore */ }
    bindEvents();
    applyTheme(lsGet(THEME_KEY) || 'light');
    try { const c = lsGet('inn_brand_cache'); if (c) { state.branding = sanitizeBranding(JSON.parse(c)); applyBranding(state.branding); } } catch { /* ignore */ }
    loadPublicBranding();
    try {
      if (sessionStorage.getItem('inn_expired')) { sessionStorage.removeItem('inn_expired'); toast('Your session has expired. Please log in again.', 'error'); }
    } catch { /* ignore */ }
    if (session.get()) {
      try { await loadSessionAndStart(); } catch { session.clear(); state.user = null; $('loginPage').classList.remove('hidden'); }
    }
  }

  async function loadSessionAndStart() {
    const me = await api('/api/v2/auth/me');
    const user = normalizeUser(me.user || me);
    if (!user) throw new Error('bad session');
    if (!user.is_active) throw new ApiError('This account is deactivated. Contact IT.', 403);
    state.user = user;
    if (Array.isArray(me.permissions)) state.perms = new Set(me.permissions.map(String));
    else { state.perms = new Set(FALLBACK_POLICY[user.role](user)); console.warn('Backend did not send permissions; using fallback policy (UI only).'); }
    const sc = me.scope && typeof me.scope === 'object' ? me.scope : fallbackScope(user);
    state.scope = {
      team: TEAMS.includes(sc.team) ? sc.team : user.team,
      assign_teams: arr(sc.assign_teams).filter((x) => TEAMS.includes(x)),
      transfer_teams: arr(sc.transfer_teams).filter((x) => TEAMS.includes(x)),
    };
    state.mustChange = ENFORCE_PW_CHANGE && !!me.user && me.user.force_change === true;
    showPanel();
    if (state.mustChange) openProfile(null, null, null, true);
  }

  async function handleLogin() {
    const code = $('loginEmpCode').value.trim().toUpperCase();
    const pass = $('loginPassword').value;
    if (!code || !pass) return toast('Please enter Employee Code and Password', 'error');
    if (!EMP_CODE_RE.test(code)) return toast('Invalid Employee Code or Password.', 'error');
    await withBusy('login', $('loginBtn'), 'Signing in…', async () => {
      try {
        const data = await api('/api/v2/auth/verify', { method: 'POST', body: { employee_code: code, password: pass }, auth: false });
        if (!data.ok) { toast('Invalid Employee Code or Password.', 'error'); return; }
        if (!data.token) { toast('Backend did not return a session token. Update the backend.', 'error'); return; }
        session.set(data.token);
        $('loginPassword').value = '';
        try { await loadSessionAndStart(); } catch (e) { session.clear(); state.user = null; toast(e.message || 'Could not load your profile.', 'error'); }
      } catch (e) {
        toast([400, 401].includes(e.status) ? 'Invalid Employee Code or Password.' : e.message, 'error');
      }
    });
  }

  function showPanel() {
    ['loginPage', 'userPanel', 'engineerPanel', 'adminPanel'].forEach((id) => $(id).classList.add('hidden'));
    const u = state.user;
    if (u.role === 'admin') {
      $('adminPanel').classList.remove('hidden');
      setText('adminRoleLabel', ADMIN_TYPES[u.admin_type] || 'Admin');
      setText('adminNameLabel', u.full_name); setText('adminAvatar', initial(u.full_name));
      initAdminPanel();
    } else if (u.role === 'engineer') {
      $('engineerPanel').classList.remove('hidden');
      setText('engNameLabel', u.full_name); setText('engHeroName', u.full_name);
      setText('engHeroCode', u.employee_code); setText('engHeroEmail', u.email || '—');
      setText('engHeroTeam', u.team || 'Not assigned');
      setText('engHeroRole', u.designation || (u.team ? `${u.team} Engineer` : 'IT Engineer'));
      const tb = $('engTeamBadge'); tb.textContent = u.team ? `${u.team} Team` : 'No team'; tb.className = `team-badge team-${u.team || 'none'}`;
      setText('engAvatar', initial(u.full_name)); setText('engHeroAvatar', initial(u.full_name));
      initEngineerPanel();
    } else {
      $('userPanel').classList.remove('hidden');
      setText('userNameLabel', u.full_name); setText('userAvatar', initial(u.full_name));
      initUserPanel();
    }
    paintAvatars();
    clearInterval(state.refreshTimer);
    if (Policy.isStaff()) state.refreshTimer = setInterval(autoRefresh, AUTO_REFRESH_MS);
  }

  function logout() {
    if (session.get()) api('/api/v2/auth/logout', { method: 'POST' }).catch(() => {});
    clearInterval(state.refreshTimer);
    session.clear(); state.user = null;
    setTimeout(() => window.location.replace(window.location.pathname), 50);
  }
  function sessionExpired() {
    session.clear(); state.user = null;
    try { sessionStorage.setItem('inn_expired', '1'); } catch { /* ignore */ }
    window.location.replace(window.location.pathname);
  }

  function showForgotPassword() { $('loginForm').classList.add('hidden'); $('forgotForm').classList.remove('hidden'); $('forgotResult').textContent = ''; $('forgotEmail').focus(); }
  function backToLogin() { $('forgotForm').classList.add('hidden'); $('loginForm').classList.remove('hidden'); }
  async function submitForgot() {
    const email = $('forgotEmail').value.trim();
    if (!EMAIL_RE.test(email)) return toast('Please enter a valid email address', 'error');
    const btn = $('forgotBtn');
    await withBusy('forgot', btn, 'Sending…', async () => {
      try { await api('/api/v2/auth/forgot-password', { method: 'POST', body: { email }, auth: false }); } catch { /* same message */ }
      $('forgotResult').innerHTML = '<div class="info-note green" style="margin-top:14px;">If an account exists for that email, a reset link has been sent. The link expires shortly — check your inbox.</div>';
    });
    btn.disabled = true; setTimeout(() => { btn.disabled = false; }, 30000);
  }

  // ================= THEME & BRANDING =================
  function applyTheme(theme) {
    const dark = theme === 'dark';
    document.body.classList.toggle('dark', dark);
    document.querySelectorAll('.themeIcon').forEach((el) => { el.textContent = dark ? '☀️' : '🌙'; });
  }
  function toggleTheme() { const dark = !document.body.classList.contains('dark'); applyTheme(dark ? 'dark' : 'light'); lsSet(THEME_KEY, dark ? 'dark' : 'light'); }
  function isSafeLogo(v) { return typeof v === 'string' && v.length < 400000 && /^data:image\/(png|jpeg|webp|gif);base64,[A-Za-z0-9+/]+=*$/.test(v); }
  function hexToRgb(hex) { const n = parseInt(hex.slice(1), 16); return [(n >> 16) & 255, (n >> 8) & 255, n & 255]; }
  function darken(hex, f = 0.82) { return '#' + hexToRgb(hex).map((c) => Math.round(c * f).toString(16).padStart(2, '0')).join(''); }
  function sanitizeBranding(d) {
    const b = { ...DEFAULT_BRANDING };
    if (!d || typeof d !== 'object') return b;
    if (typeof d.app_name === 'string' && d.app_name.trim()) b.app_name = d.app_name.trim().slice(0, 40);
    if (typeof d.company === 'string') b.company = d.company.trim().slice(0, 60);
    if (typeof d.tagline === 'string') b.tagline = d.tagline.trim().slice(0, 180);
    if (HEX_RE.test(d.accent_color || '')) b.accent_color = d.accent_color;
    if (HEX_RE.test(d.accent_color_2 || '')) b.accent_color_2 = d.accent_color_2;
    if (d.theme === 'dark' || d.theme === 'light') b.theme = d.theme;
    ['show_stats', 'show_chart', 'login_branding'].forEach((k) => { if (typeof d[k] === 'boolean') b[k] = d[k]; });
    b.logo_base64 = isSafeLogo(d.logo_base64) ? d.logo_base64 : '';
    b.login_bg_base64 = isSafeLogo(d.login_bg_base64) ? d.login_bg_base64 : '';
    const op = Number(d.login_bg_opacity);
    if (Number.isFinite(op)) b.login_bg_opacity = Math.min(100, Math.max(0, Math.round(op)));
    return b;
  }
  function applyBranding(b) {
    const root = document.documentElement.style;
    root.setProperty('--primary', b.accent_color);
    root.setProperty('--primary-dark', darken(b.accent_color));
    root.setProperty('--primary-rgb', hexToRgb(b.accent_color).join(','));
    root.setProperty('--purple', b.accent_color_2);
    if (b.login_bg_base64) { root.setProperty('--login-bg-img', `url("${b.login_bg_base64}")`); $('loginPage').classList.add('has-bg'); }
    else { root.removeProperty('--login-bg-img'); $('loginPage').classList.remove('has-bg'); }
    root.setProperty('--login-bg-opacity', String(b.login_bg_opacity / 100));
    document.querySelectorAll('.brand-name-label').forEach((el) => { el.textContent = b.app_name; });
    setText('loginBrandName', b.app_name); setText('loginTitle', b.app_name);
    setText('loginBrandCompany', b.company); setText('loginBrandTagline', b.tagline);
    document.title = `${b.app_name} - Helpdesk`;
    const logo = b.logo_base64 || DEFAULT_LOGO;
    document.querySelectorAll('.brand-logo-img').forEach((el) => { el.src = logo; });
    $('loginBrandPanel').classList.toggle('hidden', !b.login_branding);
    $('adminStatsGrid').classList.toggle('hidden', !b.show_stats);
    $('adminChartCard').classList.toggle('hidden', !b.show_chart);
    if (!lsGet(THEME_KEY)) applyTheme(b.theme);
  }
  async function loadPublicBranding() {
    try {
      const res = await api('/api/v2/customization', { auth: false });
      if (res.data && typeof res.data === 'object') { state.branding = sanitizeBranding(res.data); applyBranding(state.branding); lsSet('inn_brand_cache', JSON.stringify(res.data)); }
    } catch { /* defaults */ }
  }

  // ================= USER (EMPLOYEE) PANEL =================
  function assetIcon(type) { return { Monitor: '🖥️', Desktop: '🖥️', Keyboard: '⌨️', Mouse: '🖱️', Charger: '🔌' }[type] || '💻'; }

  /* Loads categories (incl. all Network sub-categories) from the backend; falls back to DEFAULT_CATEGORIES.
     Accepts a bare list or {categories|data|items: [...]}. */
  async function loadCategories() {
    try {
      const res = await api('/api/v2/ticket-categories');
      const rows = arr(res.categories).length ? res.categories : arr(res.data).length ? res.data : arr(res.items);
      const cats = rows.map(normalizeCategory).filter(Boolean);
      if (cats.length) { state.categories = cats; state.catsFromApi = true; }
    } catch (e) { console.warn('Ticket categories not loaded, using built-in list:', e.message); }
  }

  async function initUserPanel() {
    showStep('stepAsset');
    loadCategories();
    const grid = $('assetGrid');
    grid.innerHTML = '<div class="empty" style="grid-column:1/-1;">Loading your assets…</div>';
    const general = `<div class="asset-card" role="button" tabindex="0" data-action="selectAsset" data-code="" data-name="General / No specific asset"><div class="icon">🌐</div><div class="name">General issue</div><div class="uid">NO SPECIFIC ASSET</div></div>`;
    try {
      const res = await api('/api/v2/assets/mine');
      const assets = arr(res.assets).map(normalizeAsset).filter(Boolean);
      grid.innerHTML = assets.map((a) => {
        const name = `${a.brand} ${a.model}`.trim() || a.asset_type || 'Asset';
        return `<div class="asset-card" role="button" tabindex="0" data-action="selectAsset" data-code="${esc(a.asset_code)}" data-name="${esc(name)}">
            <div class="icon">${assetIcon(a.asset_type)}</div><div class="name">${esc(name)}</div>
            <div class="muted" style="font-size:11px;">${esc(a.asset_type)}${a.serial_number ? ` · SN ${esc(a.serial_number)}` : ''}</div>
            <div class="uid">${esc(a.asset_code)}</div></div>`;
      }).join('') + general;
    } catch (e) {
      grid.innerHTML = `<div class="empty" style="grid-column:1/-1;"><div class="icon">⚠️</div><h3>Could not load your assets</h3><p class="error-text">${esc(e.message)}</p></div>${general}`;
    }
  }

  function selectAsset(_a, el) {
    state.selectedAsset = { code: el.dataset.code || '', name: el.dataset.name || 'Asset' };
    setText('selectedAssetLabel', `Selected: ${state.selectedAsset.name}${state.selectedAsset.code ? ` (${state.selectedAsset.code})` : ''}`);
    showStep('stepType');
  }
  async function selectIssueType(type) {
    if (!state.catsFromApi) await loadCategories();   // retry once if the first load failed
    const cats = state.categories.filter((c) => c.issue_type === type);
    if (!cats.length) return toast('No categories available for this issue type', 'error');
    state.issueType = type;
    fillSelect($('ticketCategory'), cats.map((c) => c.name));
    onCategoryChange();
    showStep('stepLocation');
  }
  function onCategoryChange() {
    const c = state.categories.find((x) => x.name === $('ticketCategory').value && x.issue_type === state.issueType);
    setText('categoryRouteHint', c && c.team ? `This will be routed to the ${c.team} team.` : '');
  }
  function onOfficeLocationChange() {
    const isNoida = $('wlOfficeLocation').value === 'Noida Head Office';
    $('wlFloorGroup').classList.toggle('hidden', !isNoida);
    if (!isNoida) $('wlFloor').value = '';
  }
  function proceedToForm() {
    const loc = $('wlOfficeLocation').value; const floor = $('wlFloor').value;
    if (!loc) return toast('Please select an office location', 'error');
    if (loc === 'Noida Head Office' && !floor) return toast('Please select a floor', 'error');
    state.workLocation = { location: loc, floor };
    setText('formWorkLocationSummary', `${loc}${floor ? ` - ${floor}` : ''}`);
    setText('formContext', `Asset: ${state.selectedAsset.name} | Issue: ${state.issueType}`);
    showStep('stepForm');
  }
  const STEPS = ['stepAsset', 'stepType', 'stepLocation', 'stepForm', 'stepMyTickets', 'stepAssetRequest'];
  function showStep(stepId) {
    if (!STEPS.includes(stepId)) return;
    if (['stepType', 'stepLocation', 'stepForm'].includes(stepId) && !state.selectedAsset) stepId = 'stepAsset';
    if (['stepLocation', 'stepForm'].includes(stepId) && !state.issueType) stepId = 'stepType';
    STEPS.forEach((id) => $(id).classList.add('hidden'));
    $(stepId).classList.remove('hidden');
    window.scrollTo({ top: 0, behavior: 'smooth' });
    if (stepId === 'stepMyTickets') loadMyTickets();
  }
  function updateDescCount() { setText('ticketDescCount', `${$('ticketDesc').value.length} / 2000`); }

  async function submitTicket() {
    const subject = $('ticketSubject').value.trim();
    const description = $('ticketDesc').value.trim();
    const category = $('ticketCategory').value;
    if (subject.length < 3) return toast('Subject must be at least 3 characters', 'error');
    if (!category) return toast('Please choose a category', 'error');
    if (description.length < 10) return toast('Please describe the issue (at least 10 characters)', 'error');
    if (!state.selectedAsset || !state.issueType || !state.workLocation.location) return showStep('stepAsset');
    // Only user-supplied fields. Ticket id, requester, team routing, priority, status, SLA are set by the SERVER.
    const body = { issue_type: state.issueType, category, subject, description, asset_code: state.selectedAsset.code || null, work_location: { ...state.workLocation } };
    await withBusy('submitTicket', $('submitTicketBtn'), 'Submitting…', async () => {
      try {
        const res = await api('/api/v2/tickets', { method: 'POST', body });
        const t = normalizeTicket(res.ticket || res);
        setText('greetTicketId', t ? t.id : '—');
        setText('greetTeam', t && t.assigned_team ? `Routed to the ${t.assigned_team} team.` : '');
        $('greetOverlay').classList.remove('hidden');
        $('ticketSubject').value = ''; $('ticketDesc').value = ''; updateDescCount();
        state.selectedAsset = null; state.issueType = null;
        showStep('stepAsset');
      } catch (e) { toast(`Failed to submit ticket: ${e.message}`, 'error'); }
    });
  }
  function closeGreet() { $('greetOverlay').classList.add('hidden'); }

  async function loadMyTickets() {
    const tbody = $('myTicketsBody');
    tbody.innerHTML = '<tr><td colspan="8" class="empty-cell">Loading…</td></tr>';
    try {
      const data = await api('/api/v2/tickets');
      state.tickets = arr(data.tickets).map(normalizeTicket).filter((t) => t && t.raised_by === state.user.employee_code).sort(byNewest);
      if (!state.tickets.length) { tbody.innerHTML = '<tr><td colspan="8" class="empty-cell">No tickets found.</td></tr>'; return; }
      tbody.innerHTML = state.tickets.map((t) => `
        <tr class="clickable-row" role="button" tabindex="0" data-action="openTicket" data-arg="${esc(t.id)}">
          <td><b>${esc(t.id)}</b></td><td>${esc(t.subject)}</td><td>${esc(t.category || t.issue_type)}</td>
          <td>${esc(t.asset_name || '—')}</td>
          <td>${teamBadge(t.assigned_team)}<div class="muted" style="font-size:12px;margin-top:3px;">${t.assigned_to ? esc(t.assigned_to_name) : 'Awaiting engineer'}</div></td>
          <td>${slaBadge(t)}</td><td>${statusBadge(t.status)}</td><td>${esc(fmtDate(t.created_at))}</td>
        </tr>`).join('');
    } catch (e) {
      tbody.innerHTML = `<tr><td colspan="8" class="empty-cell error-text">Error loading tickets: ${esc(e.message)}</td></tr>`;
    }
  }

  // ================= CHARTS (dependency-free SVG) =================
  function cssVar(name, fallback) { return getComputedStyle(document.documentElement).getPropertyValue(name).trim() || fallback; }
  function startOfDay(d) { const x = new Date(d); x.setHours(0, 0, 0, 0); return x; }
  function addDays(d, n) { const x = new Date(d); x.setDate(x.getDate() + n); return x; }
  function buildBuckets(period) {
    const now = new Date(); const b = [];
    const dayLbl = (d) => d.toLocaleDateString(undefined, { day: 'numeric', month: 'short' });
    if (period === 'daily') {
      const h0 = new Date(now); h0.setMinutes(0, 0, 0); h0.setHours(h0.getHours() - 23);
      for (let i = 0; i < 24; i++) { const s = new Date(h0.getTime() + i * 3600000); b.push({ start: s, end: new Date(s.getTime() + 3600000), label: `${String(s.getHours()).padStart(2, '0')}:00` }); }
    } else if (period === 'weekly' || period === 'monthly') {
      const n = period === 'weekly' ? 7 : 30; const first = addDays(startOfDay(now), -(n - 1));
      for (let i = 0; i < n; i++) { const s = addDays(first, i); b.push({ start: s, end: addDays(s, 1), label: dayLbl(s) }); }
    } else if (period === 'quarterly') {
      const first = addDays(startOfDay(now), -(13 * 7 - 1));
      for (let i = 0; i < 13; i++) { const s = addDays(first, i * 7); b.push({ start: s, end: addDays(s, 7), label: dayLbl(s) }); }
    } else {
      for (let i = 11; i >= 0; i--) { const s = new Date(now.getFullYear(), now.getMonth() - i, 1); b.push({ start: s, end: new Date(s.getFullYear(), s.getMonth() + 1, 1), label: s.toLocaleDateString(undefined, { month: 'short', year: '2-digit' }) }); }
    }
    return b;
  }
  function countBuckets(items, buckets, dateFn) {
    const values = buckets.map(() => 0);
    items.forEach((t) => {
      const d = ts(dateFn(t)); if (d === null) return;
      const i = buckets.findIndex((b) => d >= b.start.getTime() && d < b.end.getTime());
      if (i >= 0) values[i] += 1;
    });
    return values;
  }
  let gradSeq = 0;
  function renderChart(el, { type, labels, series }) {
    const W = 800; const H = 320; const P = { l: 40, r: 16, t: 16, b: 40 };
    const legend = `<div class="chart-legend">${series.map((s) => `<span style="--c:${esc(s.color)}">${esc(s.name)}: ${s.values.reduce((a, b) => a + b, 0)}</span>`).join('')}</div>`;
    const total = series.reduce((sum, s) => sum + s.values.reduce((a, b) => a + b, 0), 0);
    if (!total) { el.innerHTML = '<div class="empty"><div class="icon">📭</div><p>No data for this period.</p></div>'; return; }
    if (type === 'pie') {
      const cx = W / 2; const cy = H / 2; const r = 130; let angle = -Math.PI / 2; let paths = '';
      series.forEach((s) => {
        const v = s.values.reduce((a, b) => a + b, 0); if (!v) return;
        if (v === total) { paths += `<circle cx="${cx}" cy="${cy}" r="${r}" fill="${esc(s.color)}"/>`; return; }
        const a2 = angle + (v / total) * Math.PI * 2; const large = a2 - angle > Math.PI ? 1 : 0;
        const p1 = [cx + r * Math.cos(angle), cy + r * Math.sin(angle)]; const p2 = [cx + r * Math.cos(a2), cy + r * Math.sin(a2)];
        paths += `<path d="M${cx},${cy} L${p1[0].toFixed(2)},${p1[1].toFixed(2)} A${r},${r} 0 ${large} 1 ${p2[0].toFixed(2)},${p2[1].toFixed(2)} Z" fill="${esc(s.color)}"/>`;
        angle = a2;
      });
      el.innerHTML = `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Pie chart">${paths}</svg>${legend}`;
      return;
    }
    const n = labels.length; const max = Math.max(1, ...series.flatMap((s) => s.values));
    const top = Math.max(4, Math.ceil(max / 4) * 4); const iw = W - P.l - P.r; const ih = H - P.t - P.b;
    const y = (v) => P.t + ih - (v / top) * ih;
    let grid = '';
    for (let k = 0; k <= 4; k++) { const val = (top * k) / 4; const yy = y(val).toFixed(1); grid += `<line class="chart-grid" x1="${P.l}" x2="${W - P.r}" y1="${yy}" y2="${yy}"/><text class="chart-axis" x="${P.l - 8}" y="${yy}" text-anchor="end" dominant-baseline="middle">${val}</text>`; }
    const every = Math.ceil(n / 12); const band = iw / n; let xlabels = '';
    labels.forEach((l, i) => { if (i % every) return; xlabels += `<text class="chart-axis" x="${(P.l + band * i + band / 2).toFixed(1)}" y="${H - P.b + 18}" text-anchor="middle">${esc(l)}</text>`; });
    let marks = '';
    if (type === 'bar') {
      const gw = band * 0.7; const bw = gw / series.length;
      series.forEach((s, si) => s.values.forEach((v, i) => {
        if (!v) return;
        const x = P.l + band * i + (band - gw) / 2 + si * bw;
        marks += `<rect x="${x.toFixed(1)}" y="${y(v).toFixed(1)}" width="${Math.max(1, bw - 2).toFixed(1)}" height="${(P.t + ih - y(v)).toFixed(1)}" rx="3" fill="${esc(s.color)}"><title>${esc(s.name)} · ${esc(labels[i])}: ${v}</title></rect>`;
      }));
    } else {
      series.forEach((s) => {
        const pts = s.values.map((v, i) => [P.l + band * i + band / 2, y(v)]);
        const base = P.t + ih; const c = esc(s.color); const gid = `cg${gradSeq++}`;
        const cl = (v) => Math.min(base, Math.max(P.t, v));
        let d = `M${pts[0][0].toFixed(1)},${pts[0][1].toFixed(1)}`;
        for (let i = 0; i < pts.length - 1; i++) {
          const p0 = pts[i - 1] || pts[i]; const p1 = pts[i]; const p2 = pts[i + 1]; const p3 = pts[i + 2] || p2;
          d += ` C${(p1[0] + (p2[0] - p0[0]) / 6).toFixed(1)},${cl(p1[1] + (p2[1] - p0[1]) / 6).toFixed(1)} ${(p2[0] - (p3[0] - p1[0]) / 6).toFixed(1)},${cl(p2[1] - (p3[1] - p1[1]) / 6).toFixed(1)} ${p2[0].toFixed(1)},${p2[1].toFixed(1)}`;
        }
        marks += `<defs><linearGradient id="${gid}" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="${c}" stop-opacity=".30"/><stop offset="1" stop-color="${c}" stop-opacity="0"/></linearGradient></defs>`
          + `<path d="${d} L${pts[pts.length - 1][0].toFixed(1)},${base} L${pts[0][0].toFixed(1)},${base} Z" fill="url(#${gid})"/>`
          + `<path class="ln" d="${d}" fill="none" stroke="${c}" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"/>`;
        pts.forEach((p, i) => { marks += `<circle cx="${p[0].toFixed(1)}" cy="${p[1].toFixed(1)}" r="3.5" fill="${esc(s.color)}"><title>${esc(s.name)} · ${esc(labels[i])}: ${s.values[i]}</title></circle>`; });
      });
    }
    el.innerHTML = `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Chart">${grid}${marks}${xlabels}</svg>${legend}`;
  }
  function renderBarList(el, entries, { limit = 12, empty = 'No data' } = {}) {
    const rows = entries.filter((e) => e[1] > 0).sort((a, b) => b[1] - a[1]).slice(0, limit);
    if (!rows.length) { el.innerHTML = `<p class="muted">${esc(empty)}</p>`; return; }
    const max = Math.max(1, rows[0][1]);
    el.innerHTML = rows.map(([label, v]) => `<div class="bl-row"><div class="bl-label" title="${esc(label)}">${esc(label)}</div><div class="bl-bar"><div class="bl-fill" style="width:${((v / max) * 100).toFixed(1)}%"></div></div><div class="bl-val">${v}</div></div>`).join('');
  }
  function countBy(items, keyFn) {
    const m = new Map();
    items.forEach((x) => { const k = keyFn(x); m.set(k, (m.get(k) || 0) + 1); });
    return [...m.entries()];
  }

  // ================= SHARED: TICKETS LOADING =================
  async function loadTickets() {
    const data = await api('/api/v2/tickets');
    state.tickets = arr(data.tickets).map(normalizeTicket).filter(Boolean).sort(byNewest);
  }
  async function refreshTickets(_a, btn) {
    await withBusy('refreshTickets', btn || null, btn ? 'Refreshing…' : null, async () => {
      try { await loadTickets(); renderAfterTicketsChange(); if (state.user.role === 'admin') loadAdminStats(); } catch (e) { toast(e.message, 'error'); }
    });
  }
  function renderAfterTicketsChange() {
    if (!state.user) return;
    if (state.user.role === 'engineer') renderEngineerAll();
    else if (state.user.role === 'admin') renderAdminAll();
  }
  async function autoRefresh() {
    if (!state.user || !Policy.isStaff() || document.visibilityState !== 'visible') return;
    if (document.querySelector('.modal-overlay:not(.hidden)')) return;
    try { await loadTickets(); renderAfterTicketsChange(); } catch { /* silent */ }
    if (state.user.role === 'admin') loadAdminStats();
  }

  function quickActionCell(t) {
    if (Policy.canSelfAssign(t)) return `<button class="btn-success btn-sm" data-action="quickSelfAssign" data-arg="${esc(t.id)}">Assign to Me</button>`;
    return `<button class="btn-outline btn-sm" data-action="openTicket" data-arg="${esc(t.id)}">View</button>`;
  }

  // ================= ENGINEER PANEL =================
  const ENG_VIEWS = {
    all: () => true,
    queue: (t) => isActiveT(t) && !t.assigned_to && t.assigned_team === state.user.team,
    unassigned: (t) => isActiveT(t) && !t.assigned_to,
    mine: (t) => isMineT(t) && isActiveT(t),
    progress: (t) => isMineT(t) && t.status === 'In Progress',
    escalated: (t) => isEscalated(t),
    resolved: (t) => isResolvedOrClosed(t) && (t.resolved_by === state.user.employee_code || isMineT(t)),
  };

  async function initEngineerPanel() {
    fillSelect($('engTeamFilter'), TEAMS.map((x) => ({ value: x, label: `${x} team` })), { placeholder: 'All Teams' });
    $('engTicketsBody').innerHTML = '<tr><td colspan="10" class="empty-cell">Loading…</td></tr>';
    try { await loadTickets(); } catch (e) {
      $('engTicketsBody').innerHTML = `<tr><td colspan="10" class="empty-cell error-text">${esc(e.message)}</td></tr>`; return;
    }
    if (!state.tickets.some(ENG_VIEWS.mine) && state.tickets.some(ENG_VIEWS.queue)) state.engView = 'queue';
    renderEngineerAll();
  }
  function renderEngineerAll() {
    const T = state.tickets;
    setText('engStatQueue', T.filter(ENG_VIEWS.queue).length);
    setText('engStatMine', T.filter(ENG_VIEWS.mine).length);
    setText('engStatProgress', T.filter(ENG_VIEWS.progress).length);
    setText('engStatEscalated', T.filter(ENG_VIEWS.escalated).length);
    setText('engStatResolved', T.filter(ENG_VIEWS.resolved).length);
    document.querySelectorAll('#engViewPills [data-count]').forEach((el) => { el.textContent = T.filter(ENG_VIEWS[el.dataset.count]).length; });
    renderEngTickets(); renderEngOverdue(); updateNotifications();
    if (!$('tab-eng-performance').classList.contains('hidden')) renderEngPerformance();
  }
  function setEngView(v) {
    if (!ENG_VIEWS[v]) return;
    state.engView = v;
    renderEngTickets();
    if ($('tab-eng-tickets').classList.contains('hidden')) switchEngTab('eng-tickets');
  }
  function renderEngTickets() {
    document.querySelectorAll('#engViewPills button').forEach((b) => b.classList.toggle('active', b.dataset.arg === state.engView));
    const q = $('engSearch').value.trim().toLowerCase(); const team = $('engTeamFilter').value;
    const rows = state.tickets.filter(ENG_VIEWS[state.engView]).filter((t) => (!team || t.assigned_team === team)
      && (!q || [t.id, t.subject, t.category, t.raised_by_name, t.assigned_to_name, t.department].some((v) => str(v).toLowerCase().includes(q))));
    $('engTicketsBody').innerHTML = rows.length ? rows.slice(0, MAX_LIST_ROWS).map((t) => `
      <tr class="clickable-row" role="button" tabindex="0" data-action="openTicket" data-arg="${esc(t.id)}">
        <td><b>${esc(t.id)}</b></td><td>${esc(t.subject)} ${escBadge(t)}</td><td>${esc(t.category)}</td>
        <td>${teamBadge(t.assigned_team)}</td><td>${engineerCell(t)}</td><td>${priorityBadge(t.priority)}</td>
        <td>${slaBadge(t)}</td><td>${statusBadge(t.status)}</td><td>${esc(fmtDate(t.created_at))}</td>
        <td>${quickActionCell(t)}</td>
      </tr>`).join('') : '<tr><td colspan="10" class="empty-cell">No tickets in this view 🎉</td></tr>';
  }
  function overdueItemHtml(t) {
    const s = sla(t);
    return `<div class="od-item ${s.sev}">
        <div class="od-main"><div class="od-title">${esc(t.id)} — ${esc(t.subject)} ${escBadge(t)}</div>
        <div class="od-meta">${teamBadge(t.assigned_team)} · 👤 ${esc(t.raised_by_name)} · 🔧 ${t.assigned_to ? esc(t.assigned_to_name) : 'Unassigned'} · 🏷️ ${esc(t.category)} · Raised ${esc(fmtDate(t.created_at))}</div></div>
        ${priorityBadge(t.priority)} ${statusBadge(t.status)} ${slaBadge(t)}
        <button class="btn-outline btn-sm" data-action="openTicket" data-arg="${esc(t.id)}">View</button></div>`;
  }
  function renderEngOverdue() {
    const mine = state.tickets.filter(ENG_VIEWS.mine);
    const over = mine.filter((t) => sla(t).sev === 'over' || isOverdue(t));
    const warn = mine.filter((t) => sla(t).sev === 'warn' && !over.includes(t));
    setText('engOverdueCount', over.length); setText('engOdStatOverdue', over.length);
    setText('engOdStatWarn', warn.length); setText('engOdStatTotal', mine.length);
    const list = [...over, ...warn];
    $('engOverdueList').innerHTML = list.length ? list.map(overdueItemHtml).join('') : '<div class="empty"><div class="icon">✅</div><h3>Nothing overdue</h3><p>Great job keeping up!</p></div>';
  }
  function setEngPeriod(p) {
    if (!['weekly', 'monthly'].includes(p)) return;
    state.engPeriod = p;
    document.querySelectorAll('#engPeriodToggle button').forEach((b) => b.classList.toggle('active', b.dataset.arg === p));
    renderEngPerformance();
  }
  function renderEngPerformance() {
    const buckets = buildBuckets(state.engPeriod);
    const mine = state.tickets.filter((t) => t.resolved_by === state.user.employee_code || (isMineT(t) && isResolvedOrClosed(t)));
    renderChart($('engChart'), { type: 'bar', labels: buckets.map((b) => b.label), series: [{ name: 'Resolved', color: cssVar('--success', '#16a34a'), values: countBuckets(mine, buckets, (t) => t.resolved_at || t.closed_at || t.updated_at) }] });
    renderLeaderboard($('engPodiumGrid'), $('engLeaderboardList'), leaderboardRows());
  }
  function leaderboardRows() {
    const m = new Map();
    state.tickets.forEach((t) => {
      const code = t.resolved_by || t.assigned_to; if (!code) return;
      const name = t.resolved_by ? (t.resolved_by_name || code) : (t.assigned_to_name || code);
      const r = m.get(code) || { name, role: `${t.assigned_team || ''} Engineer`.trim(), closed: 0, open: 0 };
      if (isResolvedOrClosed(t)) r.closed += 1; else if (t.assigned_to === code) r.open += 1;
      m.set(code, r);
    });
    return [...m.values()];
  }
  function switchEngTab(tabId) {
    const valid = ['eng-tickets', 'eng-overdue', 'eng-performance'];
    if (!valid.includes(tabId)) return;
    document.querySelectorAll('#engineerPanel .admin-menu-bar .menu-item').forEach((el) => el.classList.toggle('active', el.dataset.arg === tabId));
    valid.forEach((id) => $(`tab-${id}`).classList.toggle('hidden', id !== tabId));
    if (tabId === 'eng-performance') renderEngPerformance();
  }

  // Notifications: my new assignments + new tickets in my team queue
  function seenKey() { return `inn_seen_${state.user.employee_code}`; }
  function getSeen() { try { const v = JSON.parse(lsGet(seenKey()) || '[]'); return new Set(Array.isArray(v) ? v.map(String) : []); } catch { return new Set(); } }
  function saveSeen(set) { lsSet(seenKey(), JSON.stringify([...set].slice(-800))); }
  function notifItems() { return state.tickets.filter((t) => ENG_VIEWS.mine(t) || ENG_VIEWS.queue(t)).slice(0, 50); }
  function updateNotifications() {
    const seen = getSeen(); const items = notifItems();
    const unread = items.filter((t) => !seen.has(`${t.id}:${t.assigned_to || 'q'}`));
    const c = $('bellCount'); c.textContent = unread.length > 99 ? '99+' : String(unread.length); c.classList.toggle('hidden', !unread.length);
    setText('notifUnreadLabel', unread.length ? `(${unread.length} new)` : '');
    $('notifList').innerHTML = items.length ? items.map((t) => `
      <button class="notif-item ${seen.has(`${t.id}:${t.assigned_to || 'q'}`) ? '' : 'unread'}" data-action="openNotif" data-arg="${esc(t.id)}">
        <div class="n-title">${isMineT(t) ? '👤 Assigned to you' : '📥 In your team queue'} · ${esc(t.id)}</div>
        <div class="n-meta">${esc(t.subject)} · ${esc(t.status)} · ${esc(fmtDate(t.created_at))}</div>
      </button>`).join('') : '<div class="empty" style="padding:24px;">No notifications</div>';
  }
  function toggleNotifPanel() { const p = $('notifPanel'); p.classList.toggle('hidden'); $('bellBtn').setAttribute('aria-expanded', String(!p.classList.contains('hidden'))); }
  function openNotif(id) {
    const t = state.tickets.find((x) => x.id === id);
    if (t) { const s = getSeen(); s.add(`${t.id}:${t.assigned_to || 'q'}`); saveSeen(s); }
    updateNotifications(); $('notifPanel').classList.add('hidden'); openTicket(id);
  }
  function markAllRead() { const s = getSeen(); notifItems().forEach((t) => s.add(`${t.id}:${t.assigned_to || 'q'}`)); saveSeen(s); updateNotifications(); }

  function renderLeaderboard(podiumEl, listEl, rows) {
    rows = rows.slice().sort((a, b) => b.closed - a.closed);
    if (!rows.length) { podiumEl.innerHTML = ''; listEl.innerHTML = '<div class="empty"><div class="icon">🏆</div><p>No resolved tickets yet.</p></div>'; return; }
    const medals = ['🥇', '🥈', '🥉'];
    podiumEl.innerHTML = rows.slice(0, 3).map((r, i) => `<div class="podium-card rank-${i + 1}"><div class="medal">${medals[i]}</div><div class="avatar-lg">${esc(initial(r.name))}</div><div class="name">${esc(r.name)}</div><div class="role">${esc(r.role)}</div><div class="count-badge">${r.closed} resolved</div></div>`).join('');
    const max = Math.max(1, rows[0].closed);
    listEl.innerHTML = rows.map((r, i) => `<div class="closer-row ${i < 3 ? `top-${i + 1}` : ''}"><div class="closer-rank">#${i + 1}</div><div class="closer-avatar">${esc(initial(r.name))}</div><div class="closer-info"><div class="closer-name">${esc(r.name)}</div><div class="closer-meta">${esc(r.role)} · ${r.open} active</div></div><div class="closer-bar"><div class="closer-bar-fill" style="width:${((r.closed / max) * 100).toFixed(1)}%"></div></div><div class="closer-count">${r.closed}</div></div>`).join('');
  }

  // ================= TICKET DETAIL (shared) =================
  async function openTicket(id) {
    if (!id) return;
    state.detail = null; state.tdForm = null; state.tdTab = 'timeline';
    $('ticketModal').classList.remove('hidden');
    $('tdLoading').classList.remove('hidden'); $('tdContent').classList.add('hidden');
    setText('tdTitle', id); setText('tdSub', ''); $('tdBadges').innerHTML = '';
    await loadTicketDetail(id);
  }
  async function loadTicketDetail(id) {
    let d;
    try {
      const res = await api(`/api/v2/tickets/${encodeURIComponent(id)}`);
      d = {
        ticket: normalizeTicket(res.ticket || res),
        assignment_history: arr(res.assignment_history), escalation_history: arr(res.escalation_history), activity: arr(res.activity),
      };
      if (Array.isArray(res.allowed_actions) && d.ticket) d.ticket.allowed_actions = res.allowed_actions;
    } catch (e) {
      if ($('ticketModal').classList.contains('hidden')) return;
      const local = state.tickets.find((x) => x.id === id);
      if (!local || e.status === 403) { closeOverlay('ticketModal'); toast(e.status === 403 ? 'You are not allowed to view this ticket.' : e.message, 'error'); return; }
      d = { ticket: local, assignment_history: [], escalation_history: [], activity: [], partial: true };
    }
    if ($('ticketModal').classList.contains('hidden')) return;   // user closed the modal while loading
    if (!d.ticket) { closeOverlay('ticketModal'); toast('Ticket not found', 'error'); return; }
    const i = state.tickets.findIndex((x) => x.id === d.ticket.id);
    if (i >= 0) state.tickets[i] = { ...d.ticket, allowed_actions: null };   // keep list copy in sync
    state.detail = d;
    renderTicketDetail();
  }

  function kv(k, v) { return `<div><div class="k">${esc(k)}</div><div class="v">${v}</div></div>`; }
  function renderTicketDetail() {
    const { ticket: t } = state.detail;
    const staff = Policy.isStaff();
    $('tdLoading').classList.add('hidden'); $('tdContent').classList.remove('hidden');
    setText('tdTitle', `${t.id} — ${t.subject}`);
    setText('tdSub', `Raised by ${t.raised_by_name || t.raised_by}${t.department ? ` · ${t.department}` : ''} · ${fmtDateTime(t.created_at)}`);
    $('tdBadges').innerHTML = `${statusBadge(t.status)} ${priorityBadge(t.priority)} ${teamBadge(t.assigned_team)} ${slaBadge(t)} ${escBadge(t)}`;
    $('tdGrid').innerHTML = [
      kv('Ticket ID', esc(t.id)),
      kv('Category', esc(t.category || '—')),
      kv('Issue Type', esc(t.issue_type || '—')),
      kv('Current Assigned Team', teamBadge(t.assigned_team)),
      kv('Assigned Engineer', t.assigned_to ? `${esc(t.assigned_to_name || t.assigned_to)} <span class="muted">(${esc(t.assigned_to)})</span>` : '<span class="muted">Unassigned</span>'),
      kv('Priority', priorityBadge(t.priority)),
      kv('SLA Status', `${slaBadge(t)} <span class="muted" style="font-size:12px;">due ${esc(fmtDateTime(slaDue(t)))}</span>`),
      t.sla_category ? kv('SLA Category', `${esc(t.sla_category)} <span class="muted">(${slaHours(t)}h)</span>`) : '',
      kv('Status', statusBadge(t.status)),
      kv('Asset', t.asset_code ? `${esc(t.asset_name)} · ${esc(t.asset_code)}` : esc(t.asset_name || '—')),
      kv('Work Location', esc(locText(t.work_location))),
      kv('Last Updated', esc(fmtDateTime(t.updated_at))),
      staff && t.assignment_type ? kv('Assignment Type', esc(t.assignment_type.replace(/_/g, ' '))) : '',
    ].join('');
    $('tdDesc').textContent = t.description || '(no description)';
    const resParts = [];
    if (t.resolution_remarks) resParts.push(`<div class="resolution-box"><div class="k">✅ Resolution${t.resolved_by_name ? ` by ${esc(t.resolved_by_name)}` : ''}${t.resolved_at ? ` · ${esc(fmtDateTime(t.resolved_at))}` : ''}</div><div style="white-space:pre-wrap;">${esc(t.resolution_remarks)}</div>${t.closed_at ? `<div class="muted" style="font-size:12px;margin-top:6px;">Closed${t.closed_by ? ` by ${esc(t.closed_by)}` : ''} · ${esc(fmtDateTime(t.closed_at))}</div>` : ''}</div>`);
    if (t.classification) resParts.push(classificationBoxHtml(t.classification));
    if (staff && isEscalated(t)) resParts.push(`<div class="info-note red">🚩 <b>${t.escalation_type === 'reassignment_request' ? 'Admin reassignment requested' : 'Escalated to Admin'}</b>${t.escalated_by ? ` by ${esc(t.escalated_by)}` : ''}${t.escalated_at ? ` · ${esc(fmtDateTime(t.escalated_at))}` : ''}<br>${esc(t.escalation_reason)}</div>`);
    if (isOverdue(t)) resParts.push(`<div class="info-note red overdue-banner">⚠️ <b>OVERDUE – ACTION REQUIRED</b> · Pending ${esc(pendingHours(t) === null ? '?' : pendingHours(t))} hours</div>`);
    if (state.detail.partial) resParts.push('<div class="info-note blue">History is unavailable — backend endpoint <code>GET /api/v2/tickets/{id}</code> missing.</div>');
    $('tdResolution').innerHTML = resParts.join('');
    renderTdActions();
    document.querySelectorAll('#tdSubTabs [data-staff-only]').forEach((b) => b.classList.toggle('hidden', !staff));
    renderTdTab();
  }

  const ACTION_BUTTONS = {
    self_assign: ['btn-success', '🙋 Assign to Me'],
    assign: ['btn-primary', '👷 Assign Engineer'],
    transfer: ['btn-outline', '🔀 Transfer to Another Team'],
    request_reassign: ['btn-warn', '🔁 Request Admin Reassignment'],
    escalate: ['btn-danger', '🚩 Escalate to Admin'],
    review_escalation: ['btn-warn', '🧾 Review Escalation'],
    status: ['btn-ghost', '🔄 Update Status'],
    priority: ['btn-ghost', '⚡ Change Priority'],
    remark: ['btn-ghost', '💬 Add Remark'],
    resolve: ['btn-success', '✅ Resolve Ticket'],
    close: ['btn-primary', '🔒 Close Ticket'],
  };
  function renderTdActions() {
    const t = state.detail.ticket;
    const acts = Policy.actions(t).filter((a) => ACTION_BUTTONS[a]);
    const box = $('tdActions');
    if (!Policy.isStaff()) { box.classList.add('hidden'); $('tdActionForm').innerHTML = ''; return; }
    box.classList.remove('hidden');
    if (!acts.length) {
      let why = 'No actions available for you on this ticket.';
      if (state.user.role === 'engineer' && !t.assigned_to && t.assigned_team && t.assigned_team !== state.user.team) why = `This ticket belongs to the ${t.assigned_team} team. Only ${t.assigned_team} engineers can self-assign it.`;
      else if (state.user.role === 'engineer' && t.assigned_to && !isMineT(t)) why = `This ticket is assigned to ${t.assigned_to_name || t.assigned_to}. Only they (or an Admin) can work on it.`;
      else if (state.user.role === 'admin' && t.assigned_team && !Policy.inAssignScope(t.assigned_team)) why = `The ${t.assigned_team} team is outside your administrative scope.`;
      else if (state.user.role === 'engineer' && isMineT(t) && !isActiveT(t)) why = `Ticket status is "${t.status}", so no actions are available.`;
      else if (state.user.role === 'engineer' && isMineT(t)) why = 'Your account has no matching permissions for this ticket. Contact Admin.';
      box.innerHTML = `<span class="muted">ℹ️ ${esc(why)}</span>`;
    } else {
      box.innerHTML = acts.map((a) => `<button class="${ACTION_BUTTONS[a][0]}" data-action="tdAction" data-arg="${a}">${ACTION_BUTTONS[a][1]}</button>`).join('');
    }
    renderTdForm();
  }

  function tdAction(a) {
    if (!Policy.actions(state.detail.ticket).includes(a)) return toast('Action not permitted', 'error');
    if (a === 'self_assign') { doTicketAction('self_assign', {}); return; }
    state.tdForm = a; renderTdForm();
    $('tdActionForm').scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  }

  function renderTdForm() {
    const el = $('tdActionForm'); const a = state.tdForm; const t = state.detail.ticket;
    if (!a) { el.innerHTML = ''; return; }
    const reason = (label, req, ph = '') => `<div class="form-group"><label for="tdfReason">${esc(label)} ${req ? '<span class="req">*</span>' : ''}</label><textarea id="tdfReason" rows="3" maxlength="1000" placeholder="${esc(ph)}"></textarea></div>`;
    const buttons = (label, cls = 'btn-primary') => `<div class="af-buttons"><button class="btn-outline" data-action="tdCancel">Cancel</button><button class="${cls}" id="tdfSubmit" data-action="tdSubmit">${esc(label)}</button></div>`;
    let html = '';
    switch (a) {
      case 'assign': {
        const teams = state.scope.assign_teams;
        html = `<h4>👷 Assign Engineer</h4>
          <div class="form-grid-2">
            <div class="form-group"><label for="tdfTeam">Team <span class="req">*</span></label><select id="tdfTeam" data-change="onTdTeamChange"></select></div>
            <div class="form-group"><label for="tdfEngineer">Engineer <span class="req">*</span></label><select id="tdfEngineer"></select></div>
          </div>
          <div class="hint-route" id="tdfAssignHint"></div>
          ${reason('Reason / note (required when changing team or reassigning)', false)}
          ${buttons('Assign')}`;
        el.innerHTML = `<div class="action-form">${html}</div>`;
        fillSelect($('tdfTeam'), teams, { value: teams.includes(t.assigned_team) ? t.assigned_team : teams[0] });
        onTdTeamChange();
        if (!state.engineers.length) loadEngineers().then(onTdTeamChange);
        return;
      }
      case 'transfer': {
        const targets = Policy.transferTargets(t);
        html = `<h4>🔀 Transfer to Another Team</h4>
          <p class="muted" style="font-size:12px;margin-bottom:10px;">The ticket keeps its category (<b>${esc(t.category)}</b>). Only the assigned team changes; the current engineer is unassigned so the receiving team can pick it up.</p>
          <div class="form-group"><label for="tdfTeam">Destination Team <span class="req">*</span></label><select id="tdfTeam"></select></div>
          ${reason('Transfer reason', true, 'Why does this need another team?')}${buttons('Transfer')}`;
        el.innerHTML = `<div class="action-form">${html}</div>`;
        fillSelect($('tdfTeam'), targets, { placeholder: '-- Select team --' });
        return;
      }
      case 'request_reassign': {
        html = `<h4>🔁 Request Admin Reassignment</h4>
          <p class="muted" style="font-size:12px;margin-bottom:10px;">Your team cannot transfer tickets directly. An authorised Admin will review and move it.</p>
          <div class="form-group"><label for="tdfTeam">Suggested Team</label><select id="tdfTeam"></select></div>
          ${reason('Reason', true, 'e.g. Needs laptop replacement — Inventory action required')}${buttons('Send Request', 'btn-warn')}`;
        el.innerHTML = `<div class="action-form">${html}</div>`;
        fillSelect($('tdfTeam'), TEAMS.filter((x) => x !== t.assigned_team), { placeholder: '-- No suggestion --' });
        return;
      }
      case 'escalate': html = `<h4>🚩 Escalate to Admin</h4>${reason('Escalation reason', true)}${buttons('Escalate', 'btn-danger')}`; break;
      case 'review_escalation':
        html = `<h4>🧾 Review Escalation</h4><div class="info-note red">${esc(t.escalation_reason || '—')}</div>
          <div class="form-group"><label for="tdfDecision">Decision <span class="req">*</span></label><select id="tdfDecision"><option value="Reviewed">Reviewed — handled (assign / transfer separately)</option><option value="Rejected">Rejected — no change needed</option></select></div>
          ${reason('Remarks', true)}${buttons('Save Review')}`;
        break;
      case 'status':
        html = `<h4>🔄 Update Status</h4><div class="form-group"><label for="tdfStatus">New Status <span class="req">*</span></label><select id="tdfStatus"></select></div>${reason('Work update / remarks', false)}${buttons('Update')}`;
        el.innerHTML = `<div class="action-form">${html}</div>`;
        fillSelect($('tdfStatus'), Policy.statusOptions(t));
        return;
      case 'priority':
        html = `<h4>⚡ Change Priority</h4><div class="form-group"><label for="tdfPriority">Priority <span class="req">*</span></label><select id="tdfPriority"></select></div>${reason('Reason', false)}${buttons('Save')}`;
        el.innerHTML = `<div class="action-form">${html}</div>`;
        fillSelect($('tdfPriority'), PRIORITIES.filter((p) => p !== t.priority));
        return;
      case 'remark': html = `<h4>💬 Add Remark / Work Update</h4>${reason('Remark (visible to the employee)', true)}${buttons('Add Remark')}`; break;
      case 'resolve':
        el.innerHTML = `<div class="action-form"><h4>✅ Resolve Ticket</h4>${clsFieldsHtml()}${reason('Resolution remarks', true, 'What was the root cause and what fixed it?')}${buttons('Resolve', 'btn-success')}</div>`;
        initClsForm(t.classification, 'resolve');
        return;
      case 'close':
        el.innerHTML = `<div class="action-form"><h4>🔒 Close Ticket</h4>${clsFieldsHtml()}${reason('Resolution remarks', true, 'Final resolution summary')}${buttons('Close Ticket')}</div>`;
        initClsForm(t.classification, 'close');
        if (t.resolution_remarks && $('tdfReason')) $('tdfReason').value = t.resolution_remarks;
        return;
      default: html = '';
    }
    el.innerHTML = html ? `<div class="action-form">${html}</div>` : '';
  }

  async function loadEngineers() {
    state.engineersError = '';
    try {
      const r = await api('/api/v2/engineers');
      const raw = arr(r.engineers || r.items || r.users);
      state.engineers = raw.map(normalizeUser).filter(Boolean);
      if (raw.length && !state.engineers.length) console.warn('Engineers response shape not recognised:', raw[0]);
    } catch (e) { state.engineers = []; state.engineersError = e.message; }
  }
  function onTdTeamChange() {
    const sel = $('tdfEngineer'); if (!sel || !state.detail) return;
    const team = $('tdfTeam').value; const t = state.detail.ticket;
    const list = state.engineers.filter((e) => e.role === 'engineer' && e.is_active && e.team === team);
    fillSelect(sel, list.map((e) => ({ value: e.employee_code, label: `${e.full_name} (${e.employee_code}) · ${openLoad(e.employee_code)} active` })), { placeholder: state.engineersError ? `Could not load engineers: ${state.engineersError}` : list.length ? '-- Select engineer --' : `No active ${team} engineers found`, value: t.assigned_to || undefined });
    setText('tdfAssignHint', team !== t.assigned_team ? `Team changes from ${t.assigned_team || 'Unrouted'} to ${team} — the category stays "${t.category}".` : '');
  }
  function openLoad(code) { return state.tickets.filter((x) => x.assigned_to === code && isActiveT(x)).length; }

  function tdSubmit() {
    const a = state.tdForm; const t = state.detail.ticket;
    const reasonEl = $('tdfReason'); const reason = reasonEl ? reasonEl.value.trim() : '';
    const need = (cond, msg) => { if (!cond) toast(msg, 'error'); return cond; };
    switch (a) {
      case 'assign': {
        const team = $('tdfTeam').value; const eng = $('tdfEngineer').value;
        if (!need(Policy.inAssignScope(team), 'That team is outside your scope')) return;
        if (!need(!!eng, 'Please select an engineer')) return;
        if (eng === t.assigned_to) return toast('Ticket is already assigned to that engineer', 'error');
        if ((team !== t.assigned_team || t.assigned_to) && !need(reason.length >= 5, 'Please give a reason (min 5 characters) for reassigning / changing team')) return;
        doTicketAction('assign', { team, engineer_code: eng, reason }); return;
      }
      case 'transfer': {
        const team = $('tdfTeam').value;
        if (!need(Policy.transferTargets(t).includes(team), 'Select a destination team')) return;
        if (!need(reason.length >= 10, 'Transfer reason is mandatory (min 10 characters)')) return;
        doTicketAction('transfer', { team, reason }); return;
      }
      case 'request_reassign':
        if (!need(reason.length >= 10, 'Reason is mandatory (min 10 characters)')) return;
        doTicketAction('escalate', { type: 'reassignment_request', suggested_team: $('tdfTeam').value || null, reason }); return;
      case 'escalate':
        if (!need(reason.length >= 10, 'Escalation reason is mandatory (min 10 characters)')) return;
        doTicketAction('escalate', { type: 'escalation', reason }); return;
      case 'review_escalation':
        if (!need(reason.length >= 5, 'Remarks are required')) return;
        doTicketAction('review_escalation', { decision: $('tdfDecision').value, remarks: reason }); return;
      case 'status': {
        const status = $('tdfStatus').value;
        if (!need(Policy.statusOptions(t).includes(status), 'Select a status')) return;
        doTicketAction('status', { status, remarks: reason }); return;
      }
      case 'priority': {
        const priority = $('tdfPriority').value;
        if (!need(PRIORITIES.includes(priority), 'Select a priority')) return;
        doTicketAction('priority', { priority, reason }); return;
      }
      case 'remark':
        if (!need(reason.length >= 3, 'Remark cannot be empty')) return;
        doTicketAction('remark', { remark: reason }); return;
      case 'resolve':
        if (!need(reason.length >= 10, 'Resolution remarks are mandatory (min 10 characters)')) return;
        askCloseConfirm('resolve', { resolution_remarks: reason }, reason); return;
      case 'close':
        if (!need(reason.length >= 10, 'Resolution remarks are mandatory (min 10 characters)')) return;
        askCloseConfirm('close', { remarks: reason, resolution_remarks: reason }, reason); return;
      default:
    }
  }

  const ACTION_ENDPOINTS = {
    self_assign: 'self-assign', assign: 'assign', transfer: 'transfer', escalate: 'escalate',
    review_escalation: 'escalation/review', status: 'status', priority: 'priority', remark: 'remarks', resolve: 'resolve', close: 'close',
  };
  const ACTION_DONE = {
    self_assign: 'Ticket assigned to you', assign: 'Engineer assigned', transfer: 'Ticket transferred', escalate: 'Sent to Admin',
    review_escalation: 'Escalation reviewed', status: 'Status updated', priority: 'Priority updated', remark: 'Remark added', resolve: 'Ticket resolved', close: 'Ticket closed',
  };
  async function doTicketAction(kind, body, ticketId) {
    const id = ticketId || state.detail.ticket.id;
    const btn = $('tdfSubmit') || null;
    await withBusy(`ticket-${id}`, btn, btn ? 'Saving…' : null, async () => {
      try {
        try { await api(`/api/v2/tickets/${encodeURIComponent(id)}/${ACTION_ENDPOINTS[kind]}`, { method: 'POST', body }); }
        catch (er) { if (kind === 'self_assign' && er.status === 409) er.message = 'This ticket has already been claimed by another engineer.'; throw er; }
        toast(ACTION_DONE[kind], 'success');
        state.tdForm = null;
        try { await loadTickets(); } catch { /* keep old list */ }
        renderAfterTicketsChange();
        if (!$('ticketModal').classList.contains('hidden') && state.detail && state.detail.ticket.id === id) await loadTicketDetail(id);
      } catch (e) {
        toast(e.message, 'error');
        if ([403, 409].includes(e.status)) {
          try { await loadTickets(); renderAfterTicketsChange(); } catch { /* ignore */ }
          if (state.detail && !$('ticketModal').classList.contains('hidden')) loadTicketDetail(id);
        }
      }
    });
  }
  function quickSelfAssign(id) {
    const t = state.tickets.find((x) => x.id === id);
    if (!t || !Policy.canSelfAssign(t)) return toast('You cannot self-assign this ticket', 'error');
    const b = document.querySelector(`[data-action="quickSelfAssign"][data-arg="${CSS.escape(id)}"]`);
    if (b) { b.disabled = true; b.textContent = 'Claiming…'; }
    doTicketAction('self_assign', {}, id).finally(() => renderAfterTicketsChange());
  }

  function setTdTab(tab) {
    if (!['timeline', 'assignments', 'escalations'].includes(tab)) return;
    if (tab !== 'timeline' && !Policy.isStaff()) return;
    state.tdTab = tab; renderTdTab();
  }
  function renderTdTab() {
    document.querySelectorAll('#tdSubTabs button').forEach((b) => b.classList.toggle('active', b.dataset.arg === state.tdTab));
    const d = state.detail; const body = $('tdTabBody');
    if (state.tdTab === 'timeline') {
      const items = d.activity.slice().sort((a, b) => (ts(b.created_at) || 0) - (ts(a.created_at) || 0));
      body.innerHTML = items.length ? `<div class="timeline">${items.map((x) => {
        const act = str(x.action).toLowerCase();
        const cls = act.includes('escalat') || act.includes('reassign_request') ? 'escalation' : act.includes('assign') || act.includes('transfer') ? 'assignment' : act.includes('resolv') || act.includes('clos') ? 'resolution' : '';
        return `<div class="tl-item ${cls}"><div class="tl-title">${esc(x.title || str(x.action).replace(/_/g, ' '))}</div><div class="tl-meta">${esc(x.actor_name || x.actor || 'System')} · ${esc(fmtDateTime(x.created_at))}</div>${x.message ? `<div class="tl-body">${esc(x.message)}</div>` : ''}${clsTimelineHtml(x.classification)}</div>`;
      }).join('')}</div>` : '<p class="muted">No activity recorded yet.</p>';
    } else if (state.tdTab === 'assignments') {
      const h = d.assignment_history;
      body.innerHTML = h.length ? `<div class="table-card" style="box-shadow:none;border:1px solid var(--border-color);"><table class="hist-table"><thead><tr><th>When</th><th>Type</th><th>Team</th><th>Engineer</th><th>By</th><th>Reason</th></tr></thead><tbody>${h.map((x) => `
        <tr><td>${esc(fmtDateTime(x.created_at))}</td><td>${esc(str(x.assignment_type).replace(/_/g, ' '))}</td>
        <td>${esc(x.previous_team || '—')} → <b>${esc(x.new_team || '—')}</b></td>
        <td>${esc(x.previous_engineer_name || x.previous_engineer || '—')} → <b>${esc(x.new_engineer_name || x.new_engineer || '—')}</b></td>
        <td>${esc(x.assigned_by_name || x.assigned_by)}</td><td>${esc(x.reason || '—')}</td></tr>`).join('')}</tbody></table></div>` : '<p class="muted">No assignments yet.</p>';
    } else {
      const h = d.escalation_history;
      body.innerHTML = h.length ? `<div class="table-card" style="box-shadow:none;border:1px solid var(--border-color);"><table class="hist-table"><thead><tr><th>When</th><th>Type</th><th>By</th><th>To</th><th>Reason</th><th>Status</th></tr></thead><tbody>${h.map((x) => `
        <tr><td>${esc(fmtDateTime(x.created_at))}</td><td>${esc(str(x.type || 'escalation').replace(/_/g, ' '))}</td>
        <td>${esc(x.escalated_by_name || x.escalated_by)}</td><td>${esc(x.escalated_to || 'Admin')}${x.suggested_team ? ` (suggested: ${esc(x.suggested_team)})` : ''}</td>
        <td>${esc(x.escalation_reason)}</td><td>${esc(x.previous_status || '—')} → <b>${esc(x.new_status || '—')}</b></td></tr>`).join('')}</tbody></table></div>` : '<p class="muted">No escalations.</p>';
    }
  }

  // ================= ADMIN PANEL =================
  const ADMIN_TABS = {
    overview: 'tickets.view_all', tickets: 'tickets.view_all', escalations: 'tickets.manage_escalations', analytics: 'analytics.view',
    workload: 'workload.view', users: 'users.manage', assets: 'assets.manage', audit: 'audit.view', emails: 'emails.view', customization: 'settings.manage', sla: 'settings.manage',
  };

  async function initAdminPanel() {
    document.querySelectorAll('#adminMenu .menu-item').forEach((b) => b.classList.toggle('hidden', !Policy.has(b.dataset.perm)));
    const u = state.user;
    const scopeTxt = state.scope.assign_teams.length ? state.scope.assign_teams.join(', ') : 'none';
    $('adminScopeNote').innerHTML = `🛡️ Signed in as <b>${esc(ADMIN_TYPES[u.admin_type] || 'Admin')}</b>. Ticket assignment scope: <b>${esc(scopeTxt)}</b>. `
      + (Policy.has('users.manage') ? 'User &amp; asset management enabled.' : 'User and asset management are not part of your role.');
    [['adminTeamFilter', 'All Teams'], ['odFilterTeam', 'All Teams'], ['anaTeam', 'All Teams'], ['userTeamFilter', 'All Teams']].forEach(([id, ph]) => fillSelect($(id), TEAMS, { placeholder: ph }));
    $('recentTicketsBody').innerHTML = '<tr><td colspan="8" class="empty-cell">Loading…</td></tr>';
    const jobs = [loadTickets().catch((e) => { $('recentTicketsBody').innerHTML = `<tr><td colspan="8" class="empty-cell error-text">${esc(e.message)}</td></tr>`; })];
    if (Policy.has('tickets.assign') || Policy.has('workload.view')) jobs.push(loadEngineers());
    if (Policy.has('settings.manage')) jobs.push(loadCustomizationForm());
    jobs.push(loadAdminStats());
    await Promise.allSettled(jobs);
    renderAdminAll();
  }

  function renderAdminAll() {
    const T = state.tickets;
    setText('statTotal', T.length);
    setText('statOpen', T.filter((t) => t.status === 'Open' || t.status === 'Assigned').length);
    setText('statProgress', T.filter((t) => t.status === 'In Progress').length);
    setText('statEscalated', T.filter(isEscalated).length);
    setText('statResolved', T.filter(isResolvedOrClosed).length);
    setText('statOverdue', T.filter(isOverdue).length);
    const pending = T.filter(isEscalated).length;
    const eb = $('escBadge'); eb.textContent = String(pending); eb.classList.toggle('hidden', !pending);
    $('recentTicketsBody').innerHTML = T.length ? T.slice(0, 10).map((t) => `
      <tr class="clickable-row" role="button" tabindex="0" data-action="openTicket" data-arg="${esc(t.id)}">
        <td><b>${esc(t.id)}</b></td><td>${esc(t.subject)} ${escBadge(t)}</td><td>${esc(t.category)}</td><td>${teamBadge(t.assigned_team)}</td>
        <td>${engineerCell(t)}</td><td>${priorityBadge(t.priority)}</td><td>${slaBadge(t)}</td><td>${statusBadge(t.status)}</td></tr>`).join('')
      : '<tr><td colspan="8" class="empty-cell">No tickets yet.</td></tr>';
    renderTrendChart();
    renderOverviewExtras();
    const tab = state.activeAdminTab;
    if (tab === 'tickets') renderAdminTickets();
    if (tab === 'escalations') renderEscalations();
    if (tab === 'analytics') renderAnalytics();
    if (tab === 'workload') renderWorkload();
  }

  // ---- Overview extras: weekly trend + sparkline per stat card, category donut, menu badge ----
  const DONUT_COLORS = ['#2f6df6', '#16a34a', '#7c3aed', '#f59e0b', '#ec4899', '#94a3b8'];
  function weekSeries(items, dateFn) {
    const end = startOfDay(new Date()).getTime() + 86400000; const vals = [0, 0, 0, 0, 0, 0, 0]; let prev = 0;
    items.forEach((t) => {
      const d = ts(dateFn(t)); if (d === null) return;
      const ago = Math.floor((end - 1 - d) / 86400000);   // 0 = today
      if (ago >= 0 && ago < 7) vals[6 - ago] += 1; else if (ago >= 7 && ago < 14) prev += 1;
    });
    return { vals, cur: vals.reduce((x, y) => x + y, 0), prev };
  }
  function drawStat(key, items, dateFn) {
    const { vals, cur, prev } = weekSeries(items, dateFn);
    const tr = $(`tr${key}`); const sp = $(`sp${key}`);
    if (tr) {
      tr.textContent = prev > 0 ? `${cur >= prev ? '↑' : '↓'} ${Math.abs(Math.round(((cur - prev) / prev) * 100))}% vs last week` : `${cur} new this week`;
      tr.title = `${cur} this week, ${prev} the week before`;
    }
    if (!sp) return;
    const max = Math.max(1, ...vals);
    const pts = vals.map((v, i) => `${((i * 120) / 6).toFixed(1)},${(31 - (v / max) * 26).toFixed(1)}`).join(' ');
    sp.innerHTML = `<polygon points="0,36 ${pts} 120,36" fill="currentColor" fill-opacity=".14"/><polyline points="${pts}" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round" stroke-linecap="round"/>`;
  }
  function renderOverviewExtras() {
    const T = state.tickets;
    drawStat('Total', T, (t) => t.created_at);
    drawStat('Open', T.filter((t) => t.status === 'Open' || t.status === 'Assigned'), (t) => t.created_at);
    drawStat('Progress', T.filter((t) => t.status === 'In Progress'), (t) => t.created_at);
    drawStat('Escalated', T.filter(isEscalated), (t) => t.escalated_at);
    drawStat('Resolved', T.filter(isResolvedOrClosed), (t) => t.resolved_at || t.closed_at);
    drawStat('Overdue', T.filter(isOverdue), (t) => t.created_at);

    const nb = $('navTicketBadge'); const un = T.filter((t) => isActiveT(t) && !t.assigned_to).length;
    if (nb) { nb.textContent = un > 99 ? '99+' : String(un); nb.classList.toggle('hidden', !un); }

    const donut = $('catDonut'); const legend = $('catLegend'); if (!donut || !legend) return;
    if (!T.length) { donut.innerHTML = ''; legend.innerHTML = '<p class="muted">No tickets yet.</p>'; return; }
    const label = (t) => { const r = str(t.issue_type || t.category || 'Other').split('/')[0].trim() || 'Other'; return r === r.toUpperCase() ? r.charAt(0) + r.slice(1).toLowerCase() : r; };
    const rows = countBy(T, label).sort((x, y) => y[1] - x[1]);
    const top = rows.slice(0, 5); const rest = rows.slice(5).reduce((sum, r) => sum + r[1], 0);
    if (rest) top.push(['Other', rest]);
    const R = 70; const C = 2 * Math.PI * R; let off = 0; let segs = '';
    top.forEach(([, v], i) => {
      const len = (v / T.length) * C;
      segs += `<circle cx="100" cy="100" r="${R}" fill="none" stroke="${DONUT_COLORS[i % DONUT_COLORS.length]}" stroke-width="28" stroke-dasharray="${len.toFixed(2)} ${(C - len).toFixed(2)}" stroke-dashoffset="${(-off).toFixed(2)}" transform="rotate(-90 100 100)"/>`;
      off += len;
    });
    donut.innerHTML = `<svg viewBox="0 0 200 200" role="img" aria-label="Tickets by category">${segs}<text x="100" y="106" text-anchor="middle" class="donut-n">${T.length}</text><text x="100" y="126" text-anchor="middle" class="chart-axis">Total</text></svg>`;
    legend.innerHTML = top.map(([nm, v], i) => `<div class="cl-row"><span class="cl-dot" style="background:${DONUT_COLORS[i % DONUT_COLORS.length]}"></span><span class="cl-name">${esc(nm)}</span><b>${v} (${Math.round((v / T.length) * 100)}%)</b></div>`).join('');
  }

  function switchAdminTab(tab) {
    if (!ADMIN_TABS[tab]) return;
    document.querySelectorAll('#adminMenu .menu-item').forEach((el) => el.classList.toggle('active', el.dataset.arg === tab));
    Object.keys(ADMIN_TABS).forEach((id) => $(`tab-${id}`).classList.add('hidden'));
    if (!Policy.has(ADMIN_TABS[tab])) { $('tab-denied').classList.remove('hidden'); return; }
    $('tab-denied').classList.add('hidden');
    $(`tab-${tab}`).classList.remove('hidden');
    state.activeAdminTab = tab;
    ({
      overview: loadAdminStats, tickets: renderAdminTickets, escalations: renderEscalations, analytics: () => { renderAnalytics(); initAnalyticsV2(); }, workload: renderWorkload,
      users: loadUsers, assets: loadAssets, audit: loadAuditLog, emails: loadEmailLog, customization: loadCustomizationForm, sla: () => loadSlaPolicy(),
    }[tab] || (() => {}))();
  }

  function setChartType(type) {
    if (!['area', 'bar', 'pie'].includes(type)) return;
    state.chartType = type;
    document.querySelectorAll('#chartTypeSelector button').forEach((b) => b.classList.toggle('active', b.dataset.arg === type));
    renderTrendChart();
  }
  function setPeriod(p) {
    if (!['daily', 'weekly', 'monthly', 'quarterly', 'yearly'].includes(p)) return;
    state.period = p;
    document.querySelectorAll('#periodToggle button').forEach((b) => b.classList.toggle('active', b.dataset.arg === p));
    renderTrendChart();
  }
  function renderTrendChart() {
    const buckets = buildBuckets(state.period);
    renderChart($('typeChart'), {
      type: state.chartType, labels: buckets.map((b) => b.label),
      series: [
        { name: 'Created', color: cssVar('--primary', '#2563eb'), values: countBuckets(state.tickets, buckets, (t) => t.created_at) },
        { name: 'Resolved', color: '#14b8a6', values: countBuckets(state.tickets.filter((t) => t.resolved_at), buckets, (t) => t.resolved_at) },
      ],
    });
  }

  // ---- Admin tickets tab ----
  const ADMIN_VIEWS = {
    all: () => true,
    unassigned: (t) => isActiveT(t) && !t.assigned_to,
    open: (t) => t.status === 'Open' || t.status === 'Assigned',
    progress: (t) => t.status === 'In Progress',
    escalated: isEscalated,
    overdue: isOverdue,
    resolved: (t) => t.status === 'Resolved',
    closed: (t) => t.status === 'Closed',
  };
  function gotoTickets(view) {
    state.adminView = ADMIN_VIEWS[view] ? view : 'all';
    switchAdminTab('tickets');
  }
  function setAdminView(v) { if (ADMIN_VIEWS[v]) { state.adminView = v; renderAdminTickets(); } }
  function filteredAdminTickets() {
    const q = $('adminTicketSearch').value.trim().toLowerCase(); const team = $('adminTeamFilter').value; const pr = $('adminPriorityFilter').value;
    return state.tickets.filter(ADMIN_VIEWS[state.adminView]).filter((t) => (!team || t.assigned_team === team) && (!pr || t.priority === pr)
      && (!q || [t.id, t.subject, t.category, t.raised_by_name, t.raised_by, t.assigned_to_name, t.department].some((v) => str(v).toLowerCase().includes(q))));
  }
  function renderAdminTickets() {
    document.querySelectorAll('#adminViewPills button').forEach((b) => b.classList.toggle('active', b.dataset.arg === state.adminView));
    document.querySelectorAll('#adminViewPills [data-count]').forEach((el) => { el.textContent = state.tickets.filter(ADMIN_VIEWS[el.dataset.count]).length; });
    const rows = filteredAdminTickets();
    $('adminTicketsBody').innerHTML = rows.length ? rows.slice(0, MAX_LIST_ROWS).map((t) => `
      <tr class="clickable-row" role="button" tabindex="0" data-action="openTicket" data-arg="${esc(t.id)}">
        <td><input type="checkbox" data-action="toggleSelectTicket" data-arg="${esc(t.id)}" aria-label="Select ${esc(t.id)}" ${SEL.has(t.id) ? 'checked' : ''} style="width:18px;height:18px;padding:0;"></td><td><b>${esc(t.id)}</b></td><td>${esc(t.subject)} ${escBadge(t)}</td><td>${esc(t.category)}</td><td>${teamBadge(t.assigned_team)}</td>
        <td>${engineerCell(t)}</td><td>${esc(t.raised_by_name)}</td><td>${priorityBadge(t.priority)}</td><td>${slaBadge(t)}</td>
        <td>${statusBadge(t.status)}</td><td>${esc(fmtDate(t.created_at))}</td></tr>`).join('') : '<tr><td colspan="11" class="empty-cell">No matching tickets.</td></tr>';
    setText('adminTicketsFooter', rows.length > MAX_LIST_ROWS ? `Showing first ${MAX_LIST_ROWS} of ${rows.length}. Refine filters to see more.` : `${rows.length} ticket(s)`);
  }

  // ---- Escalations ----
  function renderEscalations() {
    const pending = state.tickets.filter(isEscalated).sort((a, b) => (ts(a.escalated_at) || 0) - (ts(b.escalated_at) || 0));
    setText('escPendingCount', pending.length);
    $('escalationQueue').innerHTML = pending.length ? pending.map((t) => {
      const scoped = !t.assigned_team || Policy.inAssignScope(t.assigned_team);
      return `<div class="od-item over">
        <div class="od-main"><div class="od-title">${esc(t.id)} — ${esc(t.subject)} ${escBadge(t)}</div>
        <div class="od-meta">${teamBadge(t.assigned_team)} · 🏷️ ${esc(t.category)} · 🙋 ${esc(t.escalated_by || '—')} · ${esc(fmtDateTime(t.escalated_at))}</div>
        <div class="tl-body">“${esc(t.escalation_reason)}”</div></div>
        ${priorityBadge(t.priority)} ${slaBadge(t)}
        ${scoped ? `<button class="btn-primary btn-sm" data-action="openTicket" data-arg="${esc(t.id)}">Review</button>` : `<span class="muted" style="font-size:12px;">Outside your scope</span> <button class="btn-outline btn-sm" data-action="openTicket" data-arg="${esc(t.id)}">View</button>`}
      </div>`;
    }).join('') : '<div class="empty"><div class="icon">✅</div><p>No pending escalations or reassignment requests.</p></div>';

    const team = $('odFilterTeam').value; const sev = $('odFilterSeverity').value; const asg = $('odFilterAssign').value;
    const list = state.tickets.filter((t) => isActiveT(t) && (['over', 'warn'].includes(sla(t).sev) || isOverdue(t)))
      .filter((t) => (!team || t.assigned_team === team) && (!sev || (sev === 'over' ? (sla(t).sev === 'over' || isOverdue(t)) : sla(t).sev === 'warn')) && (!asg || (asg === 'unassigned' ? !t.assigned_to : !!t.assigned_to)))
      .sort((a, b) => (slaDue(a) || 0) - (slaDue(b) || 0));
    setText('odShownCount', list.length);
    $('escalationsList').innerHTML = list.length ? list.map(overdueItemHtml).join('') : '<div class="empty"><div class="icon">✅</div><p>No tickets at risk.</p></div>';
  }

  // ---- Analytics ----
  function analyticsTickets() {
    const s = $('anaStartDate').value; const e = $('anaEndDate').value; const team = $('anaTeam').value;
    const start = s ? ts(`${s}T00:00:00`) : -Infinity; const end = e ? ts(`${e}T23:59:59.999`) : Infinity;
    return state.tickets.filter((t) => { const c = ts(t.created_at); return (c === null || (c >= start && c <= end)) && (!team || t.assigned_team === team); });
  }
  function renderAnalytics() {
    const s = $('anaStartDate').value; const e = $('anaEndDate').value;
    if (s && e && s > e) { toast('Start date must be before end date', 'error'); return; }
    const T = analyticsTickets();
    setText('anaTotal', T.length);
    setText('anaOpen', T.filter((t) => t.status === 'Open' || t.status === 'Assigned').length);
    setText('anaProgress', T.filter((t) => t.status === 'In Progress').length);
    setText('anaResolved', T.filter(isResolvedOrClosed).length);
    setText('anaEscalated', T.filter(isEscalated).length);
    setText('anaOverdue', T.filter(isOverdue).length);
    const resolved = T.filter((t) => ts(t.resolved_at) !== null && ts(t.created_at) !== null);
    const avg = resolved.length ? resolved.reduce((sum, t) => sum + (ts(t.resolved_at) - ts(t.created_at)), 0) / resolved.length : NaN;
    setText('anaAvgRes', fmtDuration(avg));
    const done = T.filter(isResolvedOrClosed);
    setText('anaSla', done.length ? `${Math.round((done.filter((t) => sla(t).met).length / done.length) * 100)}%` : '—');

    const months = buildBuckets('yearly');
    renderChart($('anaMonthlyChart'), {
      type: 'bar', labels: months.map((b) => b.label),
      series: [
        { name: 'Created', color: cssVar('--primary', '#2563eb'), values: countBuckets(T, months, (t) => t.created_at) },
        { name: 'Resolved', color: '#14b8a6', values: countBuckets(T.filter((t) => t.resolved_at), months, (t) => t.resolved_at) },
      ],
    });
    renderBarList($('anaByTeam'), countBy(T, (t) => t.assigned_team || 'Unrouted'));
    renderBarList($('anaByPriority'), countBy(T, (t) => t.priority));
    renderBarList($('anaByCategory'), countBy(T, (t) => t.category || 'Uncategorised'));
    renderBarList($('anaByEngineer'), countBy(T.filter((t) => t.assigned_to), (t) => t.assigned_to_name || t.assigned_to), { empty: 'No assigned tickets' });
    $('anaTeamWorkload').innerHTML = TEAMS.map((team) => {
      const A = T.filter((t) => t.assigned_team === team && isActiveT(t));
      return `<tr><td>${teamBadge(team)}</td><td>${A.filter((t) => !t.assigned_to).length}</td><td>${A.filter((t) => t.assigned_to && (t.status === 'Open' || t.status === 'Assigned')).length }</td>
        <td>${A.filter((t) => t.status === 'In Progress').length}</td><td>${A.filter((t) => t.status === 'On Hold').length}</td>
        <td>${A.filter(isEscalated).length}</td><td>${A.filter(isOverdue).length}</td></tr>`;
    }).join('');

    const assetSec = $('assetAnalyticsSection');
    if (Policy.has('analytics.assets') && Policy.has('assets.manage')) {
      assetSec.classList.remove('hidden');
      if (!state.assets.length) loadAssetsData().then(renderAssetAnalytics).catch(() => { /* asset endpoint unavailable */ }); else renderAssetAnalytics();
    } else { assetSec.classList.add('hidden'); }
  }
    async function renderAssetAnalytics() {
    if (!state.users.length && Policy.has('users.manage')) {
      try {
        const r = await api('/api/v2/users?include_inactive=true');
        state.users = arr(r.users || r.items).map(normalizeUser).filter(Boolean);
      } catch { /* users endpoint unavailable */ }
    }
    const A = state.assets;
    setText('aaTotal', A.length);
    ['Assigned', 'Available', 'Recovered', 'Faulty'].forEach((s) => setText(`aa${s}`, A.filter((a) => a.status === s).length));
    const assigned = A.filter((a) => a.status === 'Assigned');
    const uMap = new Map(state.users.map((u) => [u.employee_code, u]));
    const who = (a) => uMap.get(a.assigned_user) || {};
    renderBarList($('aaByTeam'), countBy(assigned, (a) => a.assigned_user_team || who(a).team || a.assigned_user_department || who(a).department || 'Unknown'), { empty: 'No assigned assets' });
    renderBarList($('aaByLocation'), countBy(assigned, (a) => a.assigned_user_location || who(a).office_location || 'Unknown'), { empty: 'No assigned assets' });
  }

  // ---- Workload ----
  function renderWorkload() {
    const T = state.tickets;
    $('teamCards').innerHTML = TEAMS.map((team) => {
      const A = T.filter((t) => t.assigned_team === team && isActiveT(t));
      const engs = state.engineers.filter((e) => e.team === team && e.is_active).length;
      return `<div class="team-card"><div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;">${teamBadge(team)}<span class="muted" style="font-size:12px;">${engs} engineer(s)</span></div>
        <div class="tc-row"><span>Active tickets</span><b>${A.length}</b></div>
        <div class="tc-row"><span>Unassigned (queue)</span><b>${A.filter((t) => !t.assigned_to).length}</b></div>
        <div class="tc-row"><span>Escalated</span><b>${A.filter(isEscalated).length}</b></div>
        <div class="tc-row"><span>Overdue</span><b style="color:var(--danger);">${A.filter(isOverdue).length}</b></div></div>`;
    }).join('');
    const since = Date.now() - 30 * 86400000;
    const engs = state.engineers.filter((e) => e.role === 'engineer');
    $('workloadBody').innerHTML = engs.length ? engs.sort((a, b) => str(a.team).localeCompare(str(b.team)) || a.full_name.localeCompare(b.full_name)).map((e) => {
      const mine = T.filter((t) => t.assigned_to === e.employee_code);
      const act = mine.filter(isActiveT);
      const res30 = T.filter((t) => (t.resolved_by === e.employee_code) && (ts(t.resolved_at) || 0) >= since).length;
      return `<tr><td><b>${esc(e.full_name)}</b><div class="muted" style="font-size:11px;">${esc(e.employee_code)}</div></td><td>${teamBadge(e.team)}</td>
        <td>${act.filter((t) => t.status === 'Open' || t.status === 'Assigned').length}</td><td>${act.filter((t) => t.status === 'In Progress').length}</td><td>${act.filter((t) => t.status === 'On Hold').length}</td>
        <td>${act.filter(isOverdue).length}</td><td>${res30}</td><td>${e.is_active ? statusBadge('Active') : '<span class="inactive-tag">INACTIVE</span>'}</td></tr>`;
    }).join('') : '<tr><td colspan="8" class="empty-cell">No engineers found (needs <code>GET /api/v2/engineers</code>).</td></tr>';
    renderLeaderboard($('podiumGrid'), $('closersList'), leaderboardRows());
  }

  // ================= USER MANAGEMENT =================
  async function loadUsers() {
    if (!Policy.has('users.manage')) return;
    $('usersBody').innerHTML = '<tr><td colspan="8" class="empty-cell">Loading…</td></tr>';
    try {
      const r = await api('/api/v2/users?include_inactive=true');
      state.users = arr(r.users || r.items).map(normalizeUser).filter(Boolean);
      renderUsersTable();
    } catch (e) { $('usersBody').innerHTML = `<tr><td colspan="8">${featureError(e, 'GET /api/v2/users')}</td></tr>`; }
  }
  function renderUsersTable() {
    const q = $('userSearch').value.trim().toLowerCase(); const role = $('userRoleFilter').value; const team = $('userTeamFilter').value; const st = $('userStatusFilter').value;
    const rows = state.users.filter((u) => (!role || u.role === role) && (!team || u.team === team)
      && (!st || (st === 'active' ? u.is_active : !u.is_active))
      && (!q || [u.full_name, u.employee_code, u.email, u.department, u.designation].some((v) => str(v).toLowerCase().includes(q))));
    setText('userShownCount', rows.length);
    $('usersBody').innerHTML = rows.length ? rows.slice(0, MAX_LIST_ROWS).map((u) => {
      const self = u.employee_code === state.user.employee_code;
      return `<tr>
        <td><b>${esc(u.full_name)}</b><div class="muted" style="font-size:11px;">${esc(u.employee_code)}${u.designation ? ` · ${esc(u.designation)}` : ''}</div></td>
        <td>${esc(u.email)}</td><td><span class="role-chip">${esc(u.role)}</span></td>
        <td>${u.role === 'admin' ? `${esc(ADMIN_TYPES[u.admin_type] || '—')}${u.team ? ` · ${teamBadge(u.team)}` : ''}` : u.team ? teamBadge(u.team) : '<span class="muted">—</span>'}</td>
        <td>${esc(u.department || '—')}</td><td>${esc(u.office_location || '—')}</td>
        <td>${u.is_active ? statusBadge('Active') : `<span class="inactive-tag">INACTIVE</span><div class="muted" style="font-size:11px;">${esc(fmtDate(u.deactivated_at))}</div>`}</td>
        <td style="white-space:nowrap;"><button class="btn-outline btn-sm" data-action="openUserForm" data-arg="${esc(u.employee_code)}">Edit</button>
        ${self ? '' : `<button class="btn-outline btn-sm" data-action="adminResetPassword" data-arg="${esc(u.employee_code)}" title="Generate a new temporary password">🔑 Reset</button>`}
        ${self ? '' : u.is_active ? `<button class="btn-danger btn-sm" data-action="deactivateUser" data-arg="${esc(u.employee_code)}">Deactivate</button>` : `<button class="btn-success btn-sm" data-action="reactivateUser" data-arg="${esc(u.employee_code)}">Reactivate</button>`}</td>
      </tr>`;
    }).join('') : '<tr><td colspan="8" class="empty-cell">No users match.</td></tr>';
  }

  function openUserForm(code) {
    if (!Policy.has('users.manage')) return toast('Not permitted', 'error');
    const u = code ? state.users.find((x) => x.employee_code === code) : null;
    state.editingUser = u || null;
    $('userForm').reset();
    setText('userFormTitle', u ? `Edit ${u.full_name}` : 'Add New User');
    const roleSel = $('ufRole');
    [...roleSel.options].forEach((o) => { o.disabled = o.value === 'admin' && !Policy.has('users.create_admin'); });
    fillSelect($('ufTeam'), TEAMS, { placeholder: '-- No team --' });
    $('ufCode').disabled = !!u;
    $('ufPasswordGroup').classList.toggle('hidden', !!u);
    if (u) {
      $('ufCode').value = u.employee_code; $('ufName').value = u.full_name; $('ufEmail').value = u.email;
      roleSel.value = u.role; $('ufTeam').value = u.team || ''; $('ufAdminType').value = u.admin_type || '';
      $('ufDesignation').value = u.designation; $('ufDepartment').value = u.department;
      $('ufManager').value = u.reporting_manager; $('ufLocation').value = u.office_location;
    } else { roleSel.value = 'user'; }
    onUserRoleChange();
    $('userFormModal').classList.remove('hidden');
    (u ? $('ufName') : $('ufCode')).focus();
  }
  function onUserRoleChange() {
    const role = $('ufRole').value;
    $('ufAdminTypeGroup').classList.toggle('hidden', role !== 'admin');
    $('ufTeamGroup').classList.toggle('hidden', role === 'user');
    $('ufTeamReq').classList.toggle('hidden', role !== 'engineer');
    const notes = {
      user: 'Employees can raise and track their own tickets only. They get no engineer or admin privileges.',
      engineer: 'Engineers must belong to a team. SOC/NOC engineers can only self-assign their team’s tickets; Operations/Inventory engineers can also transfer tickets to other teams.',
      admin: 'Admin type decides the permissions. SOC & NOC Admins manage tickets only (no user or asset management). Operations & Inventory Admins also manage users and assets.',
    };
    setText('ufRoleNote', notes[role]);
    if (role === 'user') { $('ufTeam').value = ''; $('ufAdminType').value = ''; }
    if (role === 'engineer') $('ufAdminType').value = '';
  }
  function readUserForm() {
    const role = $('ufRole').value;
    const u = {
      employee_code: $('ufCode').value.trim().toUpperCase(), full_name: $('ufName').value.trim(), email: $('ufEmail').value.trim(),
      role, team: role === 'user' ? null : ($('ufTeam').value || null), admin_type: role === 'admin' ? ($('ufAdminType').value || null) : null,
      designation: $('ufDesignation').value.trim(), department: $('ufDepartment').value.trim(),
      reporting_manager: $('ufManager').value.trim().toUpperCase(), office_location: $('ufLocation').value,
    };
    if (!state.editingUser) u.password = $('ufPassword').value;
    return u;
  }
  function validateUser(u, { creating, allowAdmin }) {
    if (!EMP_CODE_RE.test(u.employee_code)) return 'Employee Code must be 2–32 letters/numbers (A–Z, 0–9, _ or -)';
    if (!u.full_name || u.full_name.length > 80) return 'Full Name is required (max 80 chars)';
    if (!EMAIL_RE.test(u.email)) return 'Please enter a valid email';
    if (creating && (str(u.password).length < 8 || !/[A-Za-z]/.test(u.password) || !/[0-9]/.test(u.password))) return 'Password must be at least 8 characters with letters and numbers';
    if (!ROLES.includes(u.role)) return 'Invalid role';
    if (u.role === 'admin' && !allowAdmin) return 'You are not allowed to create Admin accounts';
    if (u.role === 'engineer' && !TEAMS.includes(u.team)) return 'Engineers must belong to a team (SOC, NOC, Operations or Inventory)';
    if (u.role === 'admin' && !ADMIN_TYPES[u.admin_type]) return 'Admin accounts need an Admin Type';
    if (u.team && !TEAMS.includes(u.team)) return 'Invalid team';
    if (u.reporting_manager && !EMP_CODE_RE.test(u.reporting_manager)) return 'Reporting manager must be a valid employee code';
    if (u.reporting_manager && u.reporting_manager === u.employee_code) return 'An employee cannot report to themselves';
    return null;
  }
  async function saveUser() {
    const editing = state.editingUser;
    const u = readUserForm();
    if (editing) u.employee_code = editing.employee_code;   // the code input is disabled while editing
    const err = validateUser(u, { creating: !editing, allowAdmin: Policy.has('users.create_admin') });
    if (err) return toast(err, 'error');
    const privChange = editing && (editing.role !== u.role || editing.admin_type !== u.admin_type || editing.team !== u.team);
    if (u.role === 'admin' && (!editing || privChange) && !window.confirm(`Give ${u.full_name} ADMIN access as "${ADMIN_TYPES[u.admin_type]}"?`)) return;
    if (editing && editing.employee_code === state.user.employee_code && privChange) return toast('You cannot change your own role, team or admin type', 'error');
    await withBusy('saveUser', $('ufSaveBtn'), 'Saving…', async () => {
      try {
        if (editing) {
          const patch = {};
          ['full_name', 'email', 'role', 'team', 'admin_type', 'designation', 'department', 'reporting_manager', 'office_location'].forEach((k) => { if (str(u[k]) !== str(editing[k])) patch[k] = u[k]; });
          if (!Object.keys(patch).length) { closeOverlay('userFormModal'); return; }
          await api(`/api/v2/users/${encodeURIComponent(editing.employee_code)}`, { method: 'PATCH', body: patch });
          toast('User updated', 'success');
        } else {
          await api('/api/v2/users', { method: 'POST', body: u });
          toast('User created', 'success');
        }
        $('ufPassword').value = '';
        closeOverlay('userFormModal');
        await loadUsers();
        if (u.role === 'engineer' || (editing && editing.role === 'engineer')) loadEngineers();
      } catch (e) { toast(e.message, 'error'); }
    });
  }
  function askReason(title, text, cb) {
    state.reasonCb = cb;
    setText('reasonTitle', title); setText('reasonText', text);
    $('reasonInput').value = '';
    $('reasonModal').classList.remove('hidden'); $('reasonInput').focus();
  }
  async function submitReason() {
    const r = $('reasonInput').value.trim();
    if (r.length < 5) return toast('Please enter a reason (min 5 characters)', 'error');
    const cb = state.reasonCb;
    await withBusy('reason', $('reasonSaveBtn'), 'Saving…', async () => { if (cb) await cb(r); });
  }
  function deactivateUser(code) {
    const u = state.users.find((x) => x.employee_code === code);
    if (!u || code === state.user.employee_code) return;
    askReason(`Deactivate ${u.full_name}?`, 'They will no longer be able to log in. Their tickets, asset history and audit logs are kept. Recover any assigned assets separately.', async (reason) => {
      try {
        await api(`/api/v2/users/${encodeURIComponent(code)}/deactivate`, { method: 'POST', body: { reason } });
        closeOverlay('reasonModal'); toast(`${u.full_name} deactivated`, 'success'); await loadUsers();
      } catch (e) { toast(e.message, 'error'); }
    });
  }
  function reactivateUser(code) {
    const u = state.users.find((x) => x.employee_code === code);
    if (!u) return;
    askReason(`Reactivate ${u.full_name}?`, 'They will be able to log in again with their existing role.', async (reason) => {
      try {
        await api(`/api/v2/users/${encodeURIComponent(code)}/reactivate`, { method: 'POST', body: { reason } });
        closeOverlay('reasonModal'); toast(`${u.full_name} reactivated`, 'success'); await loadUsers();
      } catch (e) { toast(e.message, 'error'); }
    });
  }

  // ================= ASSET MANAGEMENT =================
  async function loadAssetsData() {
    const r = await api('/api/v2/assets');
    state.assets = arr(r.assets || r.items).map(normalizeAsset).filter(Boolean);
  }
  async function loadAssets() {
    if (!Policy.has('assets.manage')) return;
    fillSelect($('assetFilterType'), ASSET_TYPES, { placeholder: 'All Types', value: $('assetFilterType').value });
    $('assetTableBody').innerHTML = '<tr><td colspan="9" class="empty-cell">Loading…</td></tr>';
    try { await loadAssetsData(); } catch (e) { $('assetTableBody').innerHTML = `<tr><td colspan="9">${featureError(e, 'GET /api/v2/assets')}</td></tr>`; return; }
    state.assetHistory.clear();
    fillSelect($('assetFilterBrand'), [...new Set(state.assets.map((a) => a.brand).filter(Boolean))].sort(), { placeholder: 'All Brands', value: $('assetFilterBrand').value });
    if (!state.users.length && Policy.has('users.manage')) loadUsers();
    renderAssetsTable();
  }
  function setAssetStatusFilter(s) { $('assetFilterStatus').value = s || ''; renderAssetsTable(); }
  function renderAssetsTable() {
    const A = state.assets;
    setText('assetStatTotal', A.length);
    ['Assigned', 'Available', 'Recovered', 'Faulty'].forEach((s) => setText(`assetStat${s}`, A.filter((a) => a.status === s).length));
    const q = $('assetSearch').value.trim().toLowerCase(); const ft = $('assetFilterType').value; const fs = $('assetFilterStatus').value; const fb = $('assetFilterBrand').value;
    const list = A.filter((a) => (!ft || a.asset_type === ft) && (!fs || a.status === fs) && (!fb || a.brand === fb)
      && (!q || [a.asset_code, a.serial_number, a.brand, a.model, a.assigned_user, a.assigned_user_name].some((v) => str(v).toLowerCase().includes(q))));
    setText('assetShownCount', list.length);
    $('assetTableBody').innerHTML = list.length ? list.slice(0, MAX_LIST_ROWS).map((a) => {
      const open = state.expandedAssets.has(a.asset_code);
      let acts = `<button class="btn-outline btn-sm" data-action="openAssetForm" data-arg="${esc(a.asset_code)}">Edit</button> `;
      if (a.status === 'Assigned') acts += `<button class="btn-outline btn-sm" data-action="openAssetAction" data-arg="transfer" data-code="${esc(a.asset_code)}">Transfer</button> <button class="btn-danger btn-sm" data-action="openAssetAction" data-arg="recover" data-code="${esc(a.asset_code)}">Recover</button>`;
      else if (a.status === 'Available' || a.status === 'Recovered') acts += `<button class="btn-primary btn-sm" data-action="openAssetAction" data-arg="assign" data-code="${esc(a.asset_code)}">Assign</button>`;
      const hist = open ? `<tr class="asset-row-expanded"><td></td><td colspan="8" class="asset-history-cell"><div class="asset-history-list" id="hist-${esc(a.asset_code)}">${assetHistoryHtml(a.asset_code)}</div></td></tr>` : '';
      return `<tr>
        <td><button class="expand-btn" data-action="toggleAssetHistory" data-arg="${esc(a.asset_code)}" aria-label="Toggle history" aria-expanded="${open}">${open ? '▾' : '▸'}</button></td>
        <td><b>${esc(a.asset_code)}</b><div class="muted" style="font-size:11px;">SN ${esc(a.serial_number || '—')}</div></td>
        <td>${esc(a.asset_type)}</td><td>${esc(a.brand)} ${esc(a.model)}</td><td style="font-size:12px;">${esc(a.specifications || '—')}</td>
        <td>${a.assigned_user ? `${esc(a.assigned_user_name)}${a.assigned_user_active ? '' : '<span class="inactive-tag">INACTIVE</span>'}<div class="muted" style="font-size:11px;">${esc(a.assigned_user)}</div>` : '<span class="muted">—</span>'}</td>
        <td style="font-size:12px;">${a.assigned_at ? `${esc(fmtDate(a.assigned_at))}<div class="muted">by ${esc(a.assigned_by || '—')}</div>` : '—'}</td>
        <td>${statusBadge(a.status)}</td><td style="white-space:nowrap;">${acts}</td></tr>${hist}`;
    }).join('') : '<tr><td colspan="9" class="empty-cell">No assets match.</td></tr>';
  }
  function assetHistoryHtml(code) {
    const h = state.assetHistory.get(code);
    if (h === undefined) return '<div class="asset-history-item">Loading history…</div>';
    if (h === null) return '<div class="asset-history-item error-text">Could not load history.</div>';
    if (!h.length) return '<div class="asset-history-item">No history recorded.</div>';
    return h.map((x) => `<div class="asset-history-item ${str(x.action).toLowerCase() === 'recovered' ? 'recover' : ''}"><b>${esc(str(x.action).toUpperCase())}</b> — ${esc(x.employee_name || x.employee_code || '')}${x.employee_active === false ? '<span class="inactive-tag">INACTIVE</span>' : ''} ${x.remarks ? `· “${esc(x.remarks)}”` : ''}<div class="asset-history-meta">${esc(fmtDateTime(x.action_date))} · by ${esc(x.performed_by_name || x.performed_by || '—')}</div></div>`).join('');
  }
  async function toggleAssetHistory(code) {
    if (state.expandedAssets.has(code)) { state.expandedAssets.delete(code); renderAssetsTable(); return; }
    state.expandedAssets.add(code); renderAssetsTable();
    if (!state.assetHistory.has(code)) {
      try { const r = await api(`/api/v2/assets/${encodeURIComponent(code)}/history`); state.assetHistory.set(code, arr(r.history || r.items)); } catch { state.assetHistory.set(code, null); }
      const el = $(`hist-${code}`); if (el) el.innerHTML = assetHistoryHtml(code);
    }
  }

  function openAssetForm(code) {
    if (!Policy.has('assets.manage')) return toast('Not permitted', 'error');
    const a = code ? state.assets.find((x) => x.asset_code === code) : null;
    state.editingAsset = a || null;
    $('assetForm').reset();
    fillSelect($('afType'), ASSET_TYPES);
    setText('assetFormTitle', a ? `Edit ${a.asset_code}` : 'Add New Asset');
    $('afCode').disabled = !!a;
    $('afStatusGroup').classList.toggle('hidden', !a || a.status === 'Assigned');
    if (a) {
      $('afCode').value = a.asset_code; $('afSerial').value = a.serial_number; $('afType').value = ASSET_TYPES.includes(a.asset_type) ? a.asset_type : 'Other';
      $('afBrand').value = a.brand; $('afModel').value = a.model; $('afSpecs').value = a.specifications;
      if (a.status !== 'Assigned') $('afStatus').value = a.status;
    }
    $('assetFormModal').classList.remove('hidden');
    (a ? $('afSerial') : $('afCode')).focus();
  }
  async function saveAsset() {
    const editing = state.editingAsset;
    const a = {
      asset_code: editing ? editing.asset_code : $('afCode').value.trim().toUpperCase(), serial_number: $('afSerial').value.trim(), asset_type: $('afType').value,
      brand: $('afBrand').value.trim(), model: $('afModel').value.trim(), specifications: $('afSpecs').value.trim(),
    };
    if (!ASSET_CODE_RE.test(a.asset_code)) return toast('Asset code must be 2–40 letters/numbers (A–Z, 0–9, - _ /)', 'error');
    if (!a.serial_number) return toast('Serial number is required', 'error');
    if (!ASSET_TYPES.includes(a.asset_type)) return toast('Choose an asset type', 'error');
    if (!a.brand || !a.model) return toast('Brand and model are required', 'error');
    const dupSerial = state.assets.find((x) => x.serial_number.toLowerCase() === a.serial_number.toLowerCase() && x.asset_code !== a.asset_code);
    if (dupSerial) return toast(`Serial number already used by ${dupSerial.asset_code}`, 'error');
    if (!editing && state.assets.some((x) => x.asset_code === a.asset_code)) return toast('Asset code already exists', 'error');
    await withBusy('saveAsset', $('afSaveBtn'), 'Saving…', async () => {
      try {
        if (editing) {
          const patch = {};
          ['serial_number', 'asset_type', 'brand', 'model', 'specifications'].forEach((k) => { if (a[k] !== editing[k]) patch[k] = a[k]; });
          if (editing.status !== 'Assigned' && $('afStatus').value !== editing.status) patch.status = $('afStatus').value;
          if (Object.keys(patch).length) await api(`/api/v2/assets/${encodeURIComponent(editing.asset_code)}`, { method: 'PATCH', body: patch });
          toast('Asset updated', 'success');
        } else {
          await api('/api/v2/assets', { method: 'POST', body: a });
          toast('Asset added', 'success');
        }
        closeOverlay('assetFormModal'); await loadAssets();
      } catch (e) { toast(e.message, 'error'); }
    });
  }

  function openAssetAction(kind, el) {
    const code = el.dataset.code;
    const a = state.assets.find((x) => x.asset_code === code);
    if (!a || !Policy.has('assets.manage')) return;
    if (kind === 'assign' && !['Available', 'Recovered'].includes(a.status)) return toast('Only available or recovered assets can be assigned', 'error');
    if ((kind === 'recover' || kind === 'transfer') && a.status !== 'Assigned') return toast('Asset is not assigned', 'error');
    state.assetAction = { kind, asset: a }; state.pickedEmployee = null;
    $('assetActionForm').reset();
    setText('aaTitle', { assign: 'Assign Asset', transfer: 'Transfer Asset', recover: 'Recover Asset' }[kind]);
    $('aaAssetInfo').innerHTML = `<b>${esc(a.asset_code)}</b> · ${esc(a.asset_type)} · ${esc(a.brand)} ${esc(a.model)} · SN ${esc(a.serial_number)}${a.assigned_user ? `<br>Currently with <b>${esc(a.assigned_user_name)}</b> (${esc(a.assigned_user)})` : ''}`;
    $('aaPickerGroup').classList.toggle('hidden', kind === 'recover');
    $('aaConditionGroup').classList.toggle('hidden', kind !== 'recover');
    $('aaRemarksReq').classList.toggle('hidden', kind === 'assign');
    setText('aaSelected', 'No employee selected');
    $('aaEmpResults').innerHTML = '';
    $('assetActionModal').classList.remove('hidden');
    if (kind !== 'recover') { $('aaEmpSearch').focus(); renderEmployeePicker(); } else $('aaRemarks').focus();
  }
  function renderEmployeePicker() {
    if (!state.assetAction) return;
    const q = $('aaEmpSearch').value.trim().toLowerCase();
    const cur = state.assetAction.asset.assigned_user;
    const list = state.users.filter((u) => u.is_active && u.employee_code !== cur
      && (!q || [u.full_name, u.employee_code, u.email].some((v) => str(v).toLowerCase().includes(q)))).slice(0, 30);
    $('aaEmpResults').innerHTML = list.length ? list.map((u) => `<button type="button" class="picker-item ${state.pickedEmployee === u.employee_code ? 'selected' : ''}" data-action="pickEmployee" data-arg="${esc(u.employee_code)}"><b>${esc(u.full_name)}</b> <span class="muted">${esc(u.employee_code)} · ${esc(u.department || u.team || '')} · ${esc(u.office_location || '')}</span></button>`).join('')
      : `<div class="picker-item muted">${state.users.length ? 'No active employee matches' : 'Employee list not loaded'}</div>`;
  }
  function pickEmployee(code) {
    const u = state.users.find((x) => x.employee_code === code && x.is_active);
    if (!u) return;
    state.pickedEmployee = code;
    const assetsHeld = state.assets.filter((a) => a.assigned_user === code && a.asset_type === state.assetAction.asset.asset_type).length;
    setText('aaSelected', `Selected: ${u.full_name} (${u.employee_code})${assetsHeld ? ` — already holds ${assetsHeld} ${state.assetAction.asset.asset_type}(s)` : ''}`);
    renderEmployeePicker();
  }
  async function submitAssetAction() {
    const { kind, asset } = state.assetAction || {};
    if (!kind) return;
    const remarks = $('aaRemarks').value.trim();
    const body = { remarks };
    if (kind !== 'recover') {
      if (!state.pickedEmployee) return toast('Select an employee', 'error');
      body.employee_code = state.pickedEmployee;
    } else {
      body.condition = $('aaCondition').value;
    }
    if (kind !== 'assign' && remarks.length < 5) return toast('Remarks are required (min 5 characters)', 'error');
    await withBusy('assetAction', $('aaSaveBtn'), 'Saving…', async () => {
      try {
        await api(`/api/v2/assets/${encodeURIComponent(asset.asset_code)}/${kind}`, { method: 'POST', body });
        toast({ assign: 'Asset assigned', transfer: 'Asset transferred', recover: 'Asset recovered' }[kind], 'success');
        closeOverlay('assetActionModal'); state.assetHistory.delete(asset.asset_code); await loadAssets();
      } catch (e) { toast(e.message, 'error'); if (e.status === 409) loadAssets(); }
    });
  }

  // ================= CSV =================
  function parseCsv(text) {
    text = text.replace(/^﻿/, '');
    const rows = []; let row = []; let field = ''; let q = false;
    for (let i = 0; i < text.length; i++) {
      const c = text[i];
      if (q) { if (c === '"') { if (text[i + 1] === '"') { field += '"'; i++; } else q = false; } else field += c; }
      else if (c === '"') q = true;
      else if (c === ',') { row.push(field); field = ''; }
      else if (c === '\n' || c === '\r') {
        if (c === '\r' && text[i + 1] === '\n') i++;
        row.push(field); field = '';
        if (row.some((x) => x.trim() !== '')) rows.push(row);
        row = [];
      } else field += c;
    }
    row.push(field); if (row.some((x) => x.trim() !== '')) rows.push(row);
    if (!rows.length) return { headers: [], records: [] };
    const headers = rows[0].map((h) => h.trim().toLowerCase());
    return { headers, records: rows.slice(1).map((r) => Object.fromEntries(headers.map((h, i) => [h, (r[i] || '').trim()]))) };
  }
  function csvCell(v) { let s = str(v); if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`; return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s; }
  function downloadCsv(filename, headers, rows) {
    const csv = [headers, ...rows].map((r) => r.map(csvCell).join(',')).join('\r\n');
    const url = URL.createObjectURL(new Blob(['﻿' + csv], { type: 'text/csv;charset=utf-8' }));
    const a = document.createElement('a'); a.href = url; a.download = filename; document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  async function readCsvFile(input, required) {
    const file = input.files && input.files[0]; input.value = '';
    if (!file) return null;
    if (!/\.csv$/i.test(file.name)) { toast('Please upload a .csv file', 'error'); return null; }
    if (file.size > MAX_CSV_BYTES) { toast('CSV is too large (max 1 MB)', 'error'); return null; }
    const { headers, records } = parseCsv(await file.text());
    const missing = required.filter((h) => !headers.includes(h));
    if (missing.length) { toast(`Missing column(s): ${missing.join(', ')}`, 'error'); return null; }
    if (!records.length) { toast('CSV has no data rows', 'error'); return null; }
    if (records.length > MAX_CSV_ROWS) { toast(`Too many rows (max ${MAX_CSV_ROWS})`, 'error'); return null; }
    return records;
  }
  function showBulkResult(elId, ok, errors) {
    $(elId).innerHTML = `<div class="info-note ${errors.length ? 'red' : 'green'}">✅ ${ok} created${errors.length ? ` · ❌ ${errors.length} failed:<br>${errors.slice(0, 50).map(esc).join('<br>')}${errors.length > 50 ? '<br>…' : ''}` : ''}</div>`;
  }
  const USER_CSV = ['employee_code', 'full_name', 'email', 'password', 'role', 'team', 'designation', 'department', 'reporting_manager', 'office_location'];
  async function bulkUploadUsers(e) {
    const records = await readCsvFile(e.target, ['employee_code', 'full_name', 'email', 'password', 'role']);
    if (!records) return;
    if (!window.confirm(`Create ${records.length} account(s) from this file? Admin accounts cannot be bulk-created.`)) return;
    let ok = 0; const errors = [];
    for (let i = 0; i < records.length; i++) {
      const r = records[i];
      const u = {
        employee_code: str(r.employee_code).toUpperCase(), full_name: str(r.full_name), email: str(r.email), password: str(r.password),
        role: str(r.role).toLowerCase() || 'user', team: TEAMS.find((x) => x.toLowerCase() === str(r.team).toLowerCase()) || null, admin_type: null,
        designation: str(r.designation).slice(0, 60), department: str(r.department).slice(0, 60),
        reporting_manager: str(r.reporting_manager).toUpperCase(), office_location: str(r.office_location).slice(0, 60),
      };
      if (u.role === 'user') u.team = null;
      const err = validateUser(u, { creating: true, allowAdmin: false });
      if (err) { errors.push(`Row ${i + 2} (${u.employee_code || '?'}): ${err}`); continue; }
      try { await api('/api/v2/users', { method: 'POST', body: u }); ok++; } catch (er) { errors.push(`Row ${i + 2} (${u.employee_code}): ${er.message}`); }
    }
    showBulkResult('bulkUsersResult', ok, errors);
    toast(`Bulk upload finished: ${ok} created, ${errors.length} failed`, errors.length ? 'error' : 'success');
    loadUsers(); loadEngineers();
  }
  const ASSET_CSV = ['asset_code', 'serial_number', 'asset_type', 'brand', 'model', 'specifications'];
  async function handleBulkAssetUpload(e) {
    const records = await readCsvFile(e.target, ['asset_code', 'serial_number', 'asset_type', 'brand', 'model']);
    if (!records) return;
    const errors = []; const valid = []; const seenCodes = new Set(); const seenSerials = new Set();
    records.forEach((r, i) => {
      const a = Object.fromEntries(ASSET_CSV.map((h) => [h, str(r[h]).slice(0, 300)]));
      a.asset_code = a.asset_code.toUpperCase();
      a.asset_type = ASSET_TYPES.find((x) => x.toLowerCase() === a.asset_type.toLowerCase()) || a.asset_type;
      const sKey = a.serial_number.toLowerCase();
      if (!ASSET_CODE_RE.test(a.asset_code)) errors.push(`Row ${i + 2}: invalid asset_code`);
      else if (!a.serial_number) errors.push(`Row ${i + 2}: serial_number required`);
      else if (!ASSET_TYPES.includes(a.asset_type)) errors.push(`Row ${i + 2}: asset_type must be one of ${ASSET_TYPES.join(', ')}`);
      else if (!a.brand || !a.model) errors.push(`Row ${i + 2}: brand and model required`);
      else if (seenCodes.has(a.asset_code) || state.assets.some((x) => x.asset_code === a.asset_code)) errors.push(`Row ${i + 2}: duplicate asset_code ${a.asset_code}`);
      else if (seenSerials.has(sKey) || state.assets.some((x) => x.serial_number.toLowerCase() === sKey)) errors.push(`Row ${i + 2}: duplicate serial_number`);
      else { seenCodes.add(a.asset_code); seenSerials.add(sKey); valid.push(a); }
    });
    if (!valid.length) { showBulkResult('bulkAssetResult', 0, errors); return; }
    if (!window.confirm(`Upload ${valid.length} asset(s)?${errors.length ? ` (${errors.length} invalid row(s) will be skipped)` : ''}`)) return;
    try {
      const res = await api('/api/v2/assets/bulk', { method: 'POST', body: { assets: valid } });
      arr(res.errors).forEach((er) => errors.push(str(er)));
      showBulkResult('bulkAssetResult', Number(res.created ?? valid.length) || 0, errors);
      await loadAssets();
    } catch (er) { $('bulkAssetResult').innerHTML = featureError(er, 'POST /api/v2/assets/bulk'); }
  }
  function exportTicketsCsv(source) {
    const rows = source === 'analytics' ? analyticsTickets() : filteredAdminTickets();
    if (!rows.length) return toast('No tickets to export', 'error');
    downloadCsv(`tickets_${new Date().toISOString().slice(0, 10)}.csv`,
      ['Ticket ID', 'Subject', 'Category', 'Issue Type', 'Assigned Team', 'Engineer Code', 'Engineer', 'Requester', 'Department', 'Priority', 'Status', 'Escalation', 'SLA', 'Created', 'Resolved', 'Closed', 'Resolution'],
      rows.map((t) => [t.id, t.subject, t.category, t.issue_type, t.assigned_team, t.assigned_to, t.assigned_to_name, t.raised_by_name, t.department, t.priority, t.status, t.escalation_status, sla(t).label, t.created_at, t.resolved_at, t.closed_at, t.resolution_remarks]));
    toast(`Exported ${rows.length} ticket(s)`, 'success');
  }

  // ================= AUDIT / EMAIL =================
  async function loadAuditLog() {
    if (!Policy.has('audit.view')) return;
    $('auditBody').innerHTML = '<tr><td colspan="5" class="empty-cell">Loading…</td></tr>';
    try { const r = await api('/api/v2/audit-logs?limit=1000'); state.auditLog = arr(r.logs || r.items); } catch (e) { $('auditBody').innerHTML = `<tr><td colspan="5">${featureError(e, 'GET /api/v2/audit-logs')}</td></tr>`; return; }
    state.auditLog.sort((a, b) => (ts(b.created_at) || 0) - (ts(a.created_at) || 0));
    fillSelect($('auditActionFilter'), [...new Set(state.auditLog.map((l) => str(l.action)).filter(Boolean))].sort(), { placeholder: 'All Actions', value: $('auditActionFilter').value });
    renderAuditLog();
  }
  function diffHtml(prev, next) {
    const p = prev && typeof prev === 'object' ? prev : {}; const n = next && typeof next === 'object' ? next : {};
    const keys = [...new Set([...Object.keys(p), ...Object.keys(n)])].filter((k) => !/password|hash|token/i.test(k));
    if (!keys.length) return '<span class="muted">—</span>';
    return `<div class="diff">${keys.slice(0, 12).map((k) => {
      const o = p[k] === undefined ? '' : JSON.stringify(p[k]); const v = n[k] === undefined ? '' : JSON.stringify(n[k]);
      if (o === v) return '';
      return `<div><b>${esc(k)}</b>: ${o ? `<span class="old">${esc(o.slice(0, 80))}</span> ` : ''}${v ? `→ <span class="new">${esc(v.slice(0, 80))}</span>` : ''}</div>`;
    }).join('')}</div>`;
  }
  function renderAuditLog() {
    const q = $('auditSearch').value.trim().toLowerCase(); const act = $('auditActionFilter').value;
    const rows = state.auditLog.filter((l) => (!act || l.action === act) && (!q || [l.performed_by, l.performed_by_name, l.action, l.target_type, l.target_id].some((v) => str(v).toLowerCase().includes(q))));
    setText('auditShownCount', rows.length);
    $('auditBody').innerHTML = rows.length ? rows.slice(0, MAX_LIST_ROWS).map((l) => `
      <tr><td style="white-space:nowrap;font-size:12px;">${esc(fmtDateTime(l.created_at))}</td>
      <td>${esc(l.performed_by_name || l.performed_by)}<div class="muted" style="font-size:11px;">${esc(l.performed_by)}</div></td>
      <td><span class="role-chip">${esc(str(l.action).replace(/_/g, ' '))}</span></td>
      <td>${esc(l.target_type)} <b>${esc(l.target_id)}</b></td><td>${diffHtml(l.previous_values, l.new_values)}</td></tr>`).join('') : '<tr><td colspan="5" class="empty-cell">No audit entries.</td></tr>';
  }
  async function loadEmailLog() {
    if (!Policy.has('emails.view')) return;
    $('emailLogList').innerHTML = '<div class="empty">Loading…</div>';
    try {
  const r = await api('/api/v2/email-log');
  state.emailLog = arr(r.emails || r.items).map((m) => ({
    ...m,
    to: str(m.to || m.recipient),
    type: str(m.type || m.email_type),
    body: str(m.body || (m.error_message ? `Error: ${m.error_message}` : '')),
  }));
} catch (e) {
    setText('emailStatTotal', state.emailLog.length);
    setText('emailStatDelivered', state.emailLog.filter((m) => str(m.status).toLowerCase() === 'delivered').length);
    setText('emailStatAssignment', state.emailLog.filter((m) => /assign/i.test(str(m.type))).length);
    renderEmailLog();
  }
}
  function renderEmailLog() {
    const q = $('emailSearch').value.trim().toLowerCase();
    const list = state.emailLog.map((m, idx) => ({ m, idx })).filter(({ m }) => !q || [m.to, m.subject, m.type, m.ticket_id].some((v) => str(v).toLowerCase().includes(q)));
    $('emailLogList').innerHTML = list.length ? list.slice(0, MAX_LIST_ROWS).map(({ m, idx }) => `
      <div class="log-item clickable" role="button" tabindex="0" data-action="showEmailDetails" data-arg="${idx}">
        <div class="log-main"><div class="log-title">${esc(m.subject || '(no subject)')}</div><div class="log-meta">📧 ${esc(m.to)} · ${esc(m.type || 'General')} · ${esc(fmtDateTime(m.sent_at))}</div></div>
        ${statusBadge(m.status || 'Sent')}</div>`).join('') : '<div class="empty"><div class="icon">📭</div><p>No emails found.</p></div>';
  }
  function detailRow(k, v) { return `<div class="detail-row"><div class="key">${esc(k)}</div><div class="val">${v}</div></div>`; }
  function showEmailDetails(idx) {
    const m = state.emailLog[Number(idx)]; if (!m) return;
    setText('infoModalTitle', 'Email Details');
    $('infoModalBody').innerHTML = [detailRow('To', esc(m.to)), detailRow('Subject', esc(m.subject)), detailRow('Type', esc(m.type || '—')), detailRow('Ticket', esc(m.ticket_id || '—')), detailRow('Status', statusBadge(m.status || 'Sent')), detailRow('Sent', esc(fmtDateTime(m.sent_at))),detailRow('Error', esc(m.error_message || '—')), detailRow('Body', `<div style="white-space:pre-wrap;">${esc(m.body || '—')}</div>`)].join('');
    $('infoModal').classList.remove('hidden');
  }

  // ================= CUSTOMIZATION =================
  async function loadCustomizationForm() {
    if (!Policy.has('settings.manage')) return;
    try { const res = await api('/api/v2/customization'); if (res.data && typeof res.data === 'object') state.branding = sanitizeBranding(res.data); } catch { /* current */ }
    fillCustomizationForm(state.branding); applyBranding(state.branding);
  }
  function fillCustomizationForm(b) {
    $('custAppName').value = b.app_name; $('custCompany').value = b.company; $('custTagline').value = b.tagline;
    $('custAccent').value = b.accent_color; $('custAccentHex').value = b.accent_color;
    $('custAccent2').value = b.accent_color_2; $('custAccent2Hex').value = b.accent_color_2;
    $('custTheme').value = b.theme; $('custShowStats').checked = b.show_stats; $('custShowChart').checked = b.show_chart; $('custLoginBranding').checked = b.login_branding;
    state.pendingLogo = b.logo_base64 || ''; $('custLogoPreview').src = state.pendingLogo || DEFAULT_LOGO;
    state.pendingBg = b.login_bg_base64 || '';
    $('custBgPreview').src = state.pendingBg; $('custBgPreview').classList.toggle('hidden', !state.pendingBg);
    $('custBgOpacity').value = b.login_bg_opacity; setText('custBgOpacityVal', `${b.login_bg_opacity}%`);
  }
  function readCustomizationForm() {
    const a1 = $('custAccentHex').value.trim(); const a2 = $('custAccent2Hex').value.trim();
    if (!HEX_RE.test(a1) || !HEX_RE.test(a2)) { toast('Accent colors must be hex like #2563eb', 'error'); return null; }
    const name = $('custAppName').value.trim();
    if (!name) { toast('Application Name is required', 'error'); return null; }
        return sanitizeBranding({ app_name: name, company: $('custCompany').value, tagline: $('custTagline').value, accent_color: a1, accent_color_2: a2, theme: $('custTheme').value, show_stats: $('custShowStats').checked, show_chart: $('custShowChart').checked, login_branding: $('custLoginBranding').checked, logo_base64: state.pendingLogo || '', login_bg_base64: state.pendingBg || '', login_bg_opacity: Number($('custBgOpacity').value) });
  }
  function syncColor(e) {
    const pair = { custAccent: 'custAccentHex', custAccentHex: 'custAccent', custAccent2: 'custAccent2Hex', custAccent2Hex: 'custAccent2' }[e.target.id];
    const v = e.target.value.trim(); if (pair && HEX_RE.test(v)) $(pair).value = v.toLowerCase();
  }
  function onLogoSelected(e) {
    const file = e.target.files && e.target.files[0]; if (!file) return;
    if (!LOGO_MIME.includes(file.type)) { e.target.value = ''; return toast('Logo must be PNG, JPG, WEBP or GIF', 'error'); }
    if (file.size > MAX_LOGO_BYTES) { e.target.value = ''; return toast('Logo must be less than 200KB', 'error'); }
    const reader = new FileReader();
    reader.onload = () => {
      const url = String(reader.result || '');
      if (!isSafeLogo(url)) { toast('Unsupported image file', 'error'); return; }
      const img = new Image();
      img.onload = () => { state.pendingLogo = url; $('custLogoPreview').src = url; };
      img.onerror = () => toast('That file is not a valid image', 'error');
      img.src = url;
    };
    reader.readAsDataURL(file);
  }
  function resetLogoPreview() { state.pendingLogo = ''; $('custLogoFile').value = ''; $('custLogoPreview').src = DEFAULT_LOGO; }
    const MAX_BG_BYTES = 250 * 1024;
  function onBgSelected(e) {
    const file = e.target.files && e.target.files[0]; if (!file) return;
    if (!LOGO_MIME.includes(file.type)) { e.target.value = ''; return toast('Image must be PNG, JPG, WEBP or GIF', 'error'); }
    if (file.size > MAX_BG_BYTES) { e.target.value = ''; return toast('Background image must be less than 250KB', 'error'); }
    const reader = new FileReader();
    reader.onload = () => {
      const url = String(reader.result || '');
      if (!isSafeLogo(url)) { toast('Unsupported image file', 'error'); return; }
      const img = new Image();
      img.onload = () => { state.pendingBg = url; $('custBgPreview').src = url; $('custBgPreview').classList.remove('hidden'); toast('Background selected. Click Save to apply.'); };
      img.onerror = () => toast('That file is not a valid image', 'error');
      img.src = url;
    };
    reader.readAsDataURL(file);
  }
  function onBgOpacityInput() { setText('custBgOpacityVal', `${$('custBgOpacity').value}%`); }
  function resetBgPreview() {
    state.pendingBg = ''; $('custBgFile').value = '';
    $('custBgPreview').src = ''; $('custBgPreview').classList.add('hidden');
    toast('Background reset to default. Click Save to apply.');
  }
  function resetCustomization() {
    if (!window.confirm('Reset all customization fields to the defaults?\nNothing is saved until you click Save.')) return;
    fillCustomizationForm({ ...DEFAULT_BRANDING }); $('custLogoFile').value = ''; toast('Form reset to defaults. Click Save to apply.');
  }
  function previewCustomization() { const b = readCustomizationForm(); if (!b) return; applyBranding(b); applyTheme(b.theme); toast('Previewing changes (not saved yet).'); }
  async function saveCustomization(_a, btn) {
    const b = readCustomizationForm(); if (!b) return;
    await withBusy('saveCust', btn, 'Saving…', async () => {
      try { await api('/api/v2/customization', { method: 'POST', body: b }); state.branding = b; applyBranding(b); toast('Customization saved successfully!', 'success'); } catch (e) { toast(`Error saving customization: ${e.message}`, 'error'); }
    });
  }

  // ================= PHASE 3: CLOSURE CLASSIFICATION =================
  const CLS_OTHER = '__other__';
  const CLS = { tree: [], loaded: false, fallback: false };

  /* Taxonomy comes from the backend (GET /api/v2/closure-taxonomy).
     If that endpoint does not exist yet, fall back to the existing ticket categories
     (main = issue type, sub = category name); specific issues are then "Other" only. */
  async function loadClosureTaxonomy() {
    if (CLS.loaded) return;
    let retry = false;
    try {
      const r = await api('/api/v2/closure-taxonomy');
      const tree = arr(r.categories || r.items).map((c) => ({
        name: str(c && c.name),
        subs: arr(c && c.subcategories).map((s) => ({
          name: str(s && s.name),
          issues: arr(s && s.issues).map((i) => str(i && typeof i === 'object' ? i.name : i)).filter(Boolean),
        })).filter((s) => s.name),
      })).filter((c) => c.name);
      if (tree.length) { CLS.tree = tree; CLS.fallback = false; CLS.loaded = true; return; }
    } catch (e) { retry = e.status === 0; }
    const m = new Map();
    state.categories.forEach((c) => { if (!m.has(c.issue_type)) m.set(c.issue_type, []); m.get(c.issue_type).push({ name: c.name, issues: [] }); });
    CLS.tree = [...m.entries()].map(([name, subs]) => ({ name, subs }));
    CLS.fallback = true; CLS.loaded = !retry;
  }

  function clsFieldsHtml() {
    return `<div class="info-note blue" id="clsNote">Closure classification is mandatory.</div>
      <div class="form-grid-2">
        <div class="form-group"><label for="clsMain">Main Category <span class="req">*</span></label><select id="clsMain" data-change="onClsMainChange"></select></div>
        <div class="form-group"><label for="clsSub">Subcategory <span class="req">*</span></label><select id="clsSub" data-change="onClsSubChange"></select></div>
        <div class="form-group"><label for="clsIssue">Specific Issue Type <span class="req">*</span></label><select id="clsIssue" data-change="onClsIssueChange"></select></div>
        <div class="form-group hidden" id="clsOtherGroup"><label for="clsOther">Describe the issue (Other) <span class="req">*</span></label><input type="text" id="clsOther" maxlength="120" placeholder="Short custom issue name"></div>
      </div>
      <div class="form-group"><label for="clsDesc">Issue Description <span class="req">*</span></label><textarea id="clsDesc" rows="2" maxlength="1000" placeholder="What was the problem? (min 10 characters)"></textarea></div>`;
  }

  async function initClsForm(prefill, kind) {
    fillSelect($('clsMain'), [], { placeholder: 'Loading…' });
    fillSelect($('clsSub'), [], { placeholder: '-- Select main category first --' });
    fillSelect($('clsIssue'), [], { placeholder: '-- Select subcategory first --' });
    await loadClosureTaxonomy();
    if (state.tdForm !== kind || !$('clsMain')) return;   // form was closed meanwhile
    if (CLS.fallback) setText('clsNote', 'Closure classification is mandatory. Detailed issue types are not configured on the server yet (needs GET /api/v2/closure-taxonomy), so choose Other and describe the issue.');
    fillSelect($('clsMain'), CLS.tree.map((c) => c.name), { placeholder: '-- Select main category --', value: prefill ? prefill.main_category : undefined });
    const customSub = prefill && prefill.custom_issue && prefill.subcategory === 'Other';
    clsFillSub(prefill ? (customSub ? CLS_OTHER : prefill.subcategory) : undefined, prefill ? (prefill.custom_issue ? CLS_OTHER : prefill.specific_issue) : undefined);
    if (prefill) { $('clsOther').value = prefill.custom_issue; $('clsDesc').value = prefill.issue_description; }
  }
  function clsMain() { return CLS.tree.find((c) => c.name === $('clsMain').value) || null; }
  function clsFillSub(preSub, preIssue) {
    const main = clsMain();
    const opts = main ? main.subs.map((s) => ({ value: s.name, label: s.name })).concat([{ value: CLS_OTHER, label: 'Other (describe)' }]) : [];
    fillSelect($('clsSub'), opts, { placeholder: main ? '-- Select subcategory --' : '-- Select main category first --', value: preSub });
    clsFillIssue(preIssue);
  }
  function clsFillIssue(preIssue) {
    const main = clsMain(); const sv = $('clsSub').value;
    const sub = main && main.subs.find((s) => s.name === sv);
    let opts = [];
    if (sv === CLS_OTHER) opts = [{ value: CLS_OTHER, label: 'Other (describe below)' }];
    else if (sub) opts = sub.issues.map((n) => ({ value: n, label: n })).concat([{ value: CLS_OTHER, label: 'Other (describe)' }]);
    fillSelect($('clsIssue'), opts, { placeholder: sv ? '-- Select specific issue --' : '-- Select subcategory first --', value: sv === CLS_OTHER ? CLS_OTHER : preIssue });
    clsToggleOther();
  }
  function clsToggleOther() {
    const custom = $('clsSub').value === CLS_OTHER || $('clsIssue').value === CLS_OTHER;
    $('clsOtherGroup').classList.toggle('hidden', !custom);
    if (!custom) $('clsOther').value = '';
  }
  function onClsMainChange() { clsFillSub(); }
  function onClsSubChange() { clsFillIssue(); }
  function onClsIssueChange() { clsToggleOther(); }

  function readCls() {
    if (!$('clsMain')) return { error: 'Classification form is not available' };
    const main = $('clsMain').value; const sub = $('clsSub').value; const issue = $('clsIssue').value;
    const other = $('clsOther').value.trim(); const desc = $('clsDesc').value.trim();
    const custom = sub === CLS_OTHER || issue === CLS_OTHER;
    if (!main) return { error: 'Select the main category' };
    if (!sub) return { error: 'Select the subcategory' };
    if (!issue) return { error: 'Select the specific issue type' };
    if (custom && other.length < 3) return { error: 'Describe the issue for "Other" (min 3 characters)' };
    if (desc.length < 10) return { error: 'Issue description is mandatory (min 10 characters)' };
    return { value: { main_category: main, subcategory: sub === CLS_OTHER ? 'Other' : sub, specific_issue: custom ? 'Other' : issue, custom_issue: custom ? other : null, issue_description: desc } };
  }

  function clsPath(c) {
    return [c.main_category, c.subcategory, c.custom_issue ? `Other — ${c.custom_issue}` : c.specific_issue].filter(Boolean).join(' › ');
  }
  function classificationBoxHtml(c) {
    return `<div class="resolution-box" style="border-left-color:var(--primary);background:rgba(var(--primary-rgb),.06);"><div class="k" style="color:var(--primary);">🏷️ Closure Classification</div><b>${esc(clsPath(c))}</b>${c.issue_description ? `<div style="white-space:pre-wrap;margin-top:6px;">${esc(c.issue_description)}</div>` : ''}</div>`;
  }
  function clsTimelineHtml(raw) {
    const c = normClassification(raw);
    return c ? `<div class="tl-body">🏷️ ${esc(clsPath(c))}</div>` : '';
  }

  /* Inline confirmation (no browser popup): hides the form, shows a summary, Confirm sends. */
  function askCloseConfirm(kind, base, reason) {
    const c = readCls();
    if (c.error) { toast(c.error, 'error'); return; }
    const v = c.value; const t = state.detail.ticket;
    state.tdPending = { kind, ticketId: t.id, body: { ...base, classification: v } };
    const form = $('tdActionForm').querySelector('.action-form');
    if (!form) return;
    form.classList.add('hidden');
    const fb = $('tdfSubmit'); if (fb) fb.id = 'tdfSubmitForm';
    const old = $('tdConfirmBox'); if (old) old.remove();
    const box = document.createElement('div');
    box.id = 'tdConfirmBox'; box.className = 'action-form';
    box.innerHTML = `<h4>⚠️ Confirm ${kind === 'close' ? 'closure' : 'resolution'} of ${esc(t.id)}</h4>
      <div class="td-grid">${kv('Main Category', esc(v.main_category))}${kv('Subcategory', esc(v.subcategory))}${kv('Specific Issue', esc(v.custom_issue ? `Other — ${v.custom_issue}` : v.specific_issue))}</div>
      <div class="td-desc">${esc(v.issue_description)}</div>
      <div class="resolution-box"><div class="k">Resolution remarks</div><div style="white-space:pre-wrap;">${esc(reason)}</div></div>
      <div class="af-buttons"><button class="btn-outline" data-action="tdBackToForm">← Edit</button><button class="btn-success" id="tdfSubmit" data-action="tdConfirm">Confirm &amp; ${kind === 'close' ? 'Close' : 'Resolve'}</button></div>`;
    form.after(box);
  }
  function tdBackToForm() {
    const box = $('tdConfirmBox'); if (box) box.remove();
    const form = $('tdActionForm').querySelector('.action-form'); if (form) form.classList.remove('hidden');
    const fb = $('tdfSubmitForm'); if (fb) fb.id = 'tdfSubmit';
    state.tdPending = null;
  }
  function tdConfirm() {
    const p = state.tdPending;
    if (!p || !state.detail || state.detail.ticket.id !== p.ticketId || state.tdForm !== p.kind) return toast('Please re-open the form and try again', 'error');
    let body = p.body;
    if (p.kind === 'close') {
      const c = p.body.classification;
      const MAIN_MAP = { Security: 'Security / SOC', INVENTORY: 'Inventory' };
      body = {
        remarks: p.body.remarks,
        resolution_remarks: p.body.resolution_remarks,
        main_category: MAIN_MAP[c.main_category] || c.main_category,
        subcategory: c.subcategory,
        specific_issue_type: c.custom_issue || c.specific_issue,
        issue_description: c.issue_description,
      };
    }
    doTicketAction(p.kind, body);
  }

  // ================= PHASE 3: ADMIN USER / ASSET STATISTICS =================
  const USER_STAT_KEYS = [['total', 'statUsrTotal'], ['active', 'statUsrActive'], ['inactive', 'statUsrInactive'], ['with_assets', 'statUsrWith'], ['without_assets', 'statUsrWithout']];
  const ASSET_STAT_KEYS = [['total', 'statAstTotal'], ['assigned', 'statAstAssigned'], ['available', 'statAstAvailable'], ['unassigned', 'statAstUnassigned'], ['under_repair', 'statAstRepair'], ['retired', 'statAstRetired']];

  async function loadOneStats(endpoint, keys, noteId, checks) {
    const note = $(noteId);
    try {
      const raw = await api(endpoint);
      const r = raw.stats && typeof raw.stats === 'object' ? raw.stats : raw;
      const vals = {};
      keys.forEach(([k, id]) => { const n = Number(r[k]); vals[k] = Number.isFinite(n) && n >= 0 ? n : null; setText(id, vals[k] === null ? '—' : vals[k]); });
      const bad = checks.filter(([a, b, total]) => vals[a] !== null && vals[b] !== null && vals[total] !== null && vals[a] + vals[b] !== vals[total]);
      note.innerHTML = bad.length ? '<div class="info-note red">⚠️ Backend counts are inconsistent (parts do not add up to the total). Please check the stats API.</div>' : '';
    } catch (e) {
      keys.forEach(([, id]) => setText(id, '—'));
      note.innerHTML = featureError(e, `GET ${endpoint}`);
    }
  }
  async function loadAdminStats() {
    if (!state.user || state.user.role !== 'admin') return;
    const wantU = Policy.has('users.manage'); const wantA = Policy.has('assets.manage');
    $('userStatsSection').classList.toggle('hidden', !wantU);
    $('assetStatsSection').classList.toggle('hidden', !wantA);
    await Promise.all([
      wantU ? loadOneStats('/api/v2/users/stats', USER_STAT_KEYS, 'userStatsNote', [['active', 'inactive', 'total'], ['with_assets', 'without_assets', 'total']]) : null,
      wantA ? loadOneStats('/api/v2/assets/stats', ASSET_STAT_KEYS, 'assetStatsNote', []) : null,
    ]);
  }

  const STAT_LISTS = {
    users: { endpoint: '/api/v2/users', perm: 'users.manage', title: { all: 'All Employees', active: 'Active Users', inactive: 'Inactive Users', with_assets: 'Users With Assigned Assets', without_assets: 'Users Without Assigned Assets' } },
    assets: { endpoint: '/api/v2/assets', perm: 'assets.manage', title: { all: 'All Registered Assets', assigned: 'Assigned Assets', available: 'Available Assets', unassigned: 'Unassigned Assets', under_repair: 'Assets Under Repair', retired: 'Retired Assets' } },
  };
  const STAT_PAGE_SIZE = 25;
  const statList = { kind: '', filter: '', page: 1, total: 0, q: '', token: 0 };

  function openStatList(arg) {
    const [kind, filter] = str(arg).split(':');
    const def = STAT_LISTS[kind];
    if (!def || !def.title[filter]) return;
    if (!Policy.has(def.perm)) return toast('Not permitted', 'error');
    Object.assign(statList, { kind, filter, page: 1, total: 0, q: '' });
    $('statListSearch').value = '';
    setText('statListTitle', def.title[filter]);
    $('statListHead').innerHTML = kind === 'users'
      ? '<tr><th>Employee</th><th>Email</th><th>Role</th><th>Team</th><th>Department</th><th>Status</th><th>Assets</th></tr>'
      : '<tr><th>Asset Code / Serial</th><th>Type</th><th>Brand / Model</th><th>Assigned To</th><th>Status</th></tr>';
    $('statListModal').classList.remove('hidden');
    loadStatList();
  }
  async function loadStatList() {
    const def = STAT_LISTS[statList.kind]; if (!def) return;
    const my = ++statList.token; const cols = statList.kind === 'users' ? 7 : 5;
    const msg = (html) => { $('statListBody').innerHTML = `<tr><td colspan="${cols}" class="empty-cell">${html}</td></tr>`; };
    msg('Loading…');
    try {
      const qs = new URLSearchParams({ filter: statList.filter, page: String(statList.page), page_size: String(STAT_PAGE_SIZE) });
      if (statList.q) qs.set('search', statList.q);
      const r = await api(`${def.endpoint}?${qs.toString()}`);
      if (my !== statList.token) return;   // a newer request superseded this one
      const total = Number(r.total);
      if (str(r.filter) !== statList.filter || !Number.isFinite(total)) {
        setText('statListTotal', '—'); setText('statListPageInfo', '');
        msg(`<span class="error-text">The backend does not support filtered, paginated lists yet (<code>${esc(`GET ${def.endpoint}?filter=&page=&page_size=`)}</code> must return <code>total</code> and echo <code>filter</code>). Nothing is shown rather than showing wrong data.</span>`);
        return;
      }
      statList.total = total;
      const rows = arr(r[statList.kind] ?? r.items);
      setText('statListTotal', total);
      const pages = Math.max(1, Math.ceil(total / STAT_PAGE_SIZE));
      setText('statListPageInfo', `Page ${statList.page} of ${pages}`);
      $('statListModal').querySelectorAll('[data-action="statListPage"]').forEach((b) => { b.disabled = b.dataset.arg === 'prev' ? statList.page <= 1 : statList.page >= pages; });
      if (!rows.length) { msg('Nothing found.'); return; }
      $('statListBody').innerHTML = statList.kind === 'users'
        ? rows.map((x) => [normalizeUser(x), x]).filter(([u]) => u).map(([u, x]) => `<tr>
            <td><b>${esc(u.full_name)}</b><div class="muted" style="font-size:11px;">${esc(u.employee_code)}</div></td><td>${esc(u.email)}</td>
            <td><span class="role-chip">${esc(u.role)}</span></td><td>${u.team ? teamBadge(u.team) : '<span class="muted">—</span>'}</td>
            <td>${esc(u.department || '—')}</td><td>${u.is_active ? statusBadge('Active') : '<span class="inactive-tag">INACTIVE</span>'}</td>
            <td>${Number.isFinite(Number(x.asset_count)) && x.asset_count !== null && x.asset_count !== '' ? Number(x.asset_count) : '—'}</td></tr>`).join('')
        : rows.map((a) => `<tr>
            <td><b>${esc(a.asset_code)}</b><div class="muted" style="font-size:11px;">SN ${esc(a.serial_number || '—')}</div></td><td>${esc(a.asset_type)}</td>
            <td>${esc(a.brand)} ${esc(a.model)}</td>
            <td>${a.assigned_user_code || a.assigned_user ? `${esc(a.assigned_user_name || '')}<div class="muted" style="font-size:11px;">${esc(a.assigned_user_code || a.assigned_user)}</div>` : '<span class="muted">—</span>'}</td>
            <td>${statusBadge(a.status)}</td></tr>`).join('');
    } catch (e) {
      if (my !== statList.token) return;
      setText('statListTotal', '—');
      msg(`<span class="error-text">${esc(e.message)}</span>`);
    }
  }
  function statListPage(dir) {
    const pages = Math.max(1, Math.ceil(statList.total / STAT_PAGE_SIZE));
    const next = dir === 'next' ? statList.page + 1 : statList.page - 1;
    if (next < 1 || next > pages) return;
    statList.page = next; loadStatList();
  }
  function statListSearch() { statList.q = $('statListSearch').value.trim(); statList.page = 1; loadStatList(); }

  // ================= PHASE 4: BACKEND ANALYTICS + SECURE EXPORT =================
  const AN2 = { gran: 'daily', token: 0, timer: null, data: null, ready: false };
  const AN2_COLORS = ['#2563eb', '#14b8a6', '#f59e0b', '#dc2626', '#7c3aed', '#16a34a', '#0ea5e9', '#f97316', '#db2777'];
  const SEL = new Set();
  const MAX_EXPORT_IDS = 500;

  function an2Note(html) { $('an2Note').innerHTML = html || ''; }
  function an2Filters() {
    const f = {};
    [['an2From', 'date_from'], ['an2To', 'date_to'], ['an2Main', 'main_category'], ['an2Sub', 'subcategory'], ['an2Issue', 'specific_issue'],
      ['an2Status', 'status'], ['an2Priority', 'priority'], ['an2Team', 'team'], ['an2Engineer', 'engineer']].forEach(([id, key]) => {
      const v = str($(id).value).trim(); if (v) f[key] = v;
    });
    return f;
  }

  // ---- filter dropdowns (category tree comes from the Phase 3 taxonomy loader) ----
  function an2FillMain() {
    fillSelect($('an2Main'), CLS.tree.map((c) => c.name), { placeholder: 'All categories', value: $('an2Main').value });
    an2FillSub();
  }
  function an2FillSub() {
    const main = CLS.tree.find((c) => c.name === $('an2Main').value);
    fillSelect($('an2Sub'), main ? main.subs.map((s) => s.name) : [], { placeholder: 'All subcategories', value: $('an2Sub').value });
    an2FillIssue();
  }
  function an2FillIssue() {
    const main = CLS.tree.find((c) => c.name === $('an2Main').value);
    const sub = main && main.subs.find((s) => s.name === $('an2Sub').value);
    fillSelect($('an2Issue'), sub ? sub.issues : [], { placeholder: 'All issues', value: $('an2Issue').value });
  }
  function an2FillEngineers() {
    const team = $('an2Team').value;
    const list = state.engineers.filter((e) => e.role === 'engineer' && (!team || e.team === team));
    fillSelect($('an2Engineer'), list.map((e) => ({ value: e.employee_code, label: `${e.full_name} (${e.employee_code})${e.is_active ? '' : ' · inactive'}` })), { placeholder: 'All engineers', value: $('an2Engineer').value });
  }
  function an2Schedule() { clearTimeout(AN2.timer); AN2.timer = setTimeout(an2Load, 250); }
  function onAn2Main() { an2FillSub(); an2Schedule(); }
  function onAn2Sub() { an2FillIssue(); an2Schedule(); }
  function onAn2Team() { an2FillEngineers(); an2Schedule(); }
  function an2Reset() {
    ['an2From', 'an2To', 'an2Main', 'an2Sub', 'an2Issue', 'an2Status', 'an2Priority', 'an2Team', 'an2Engineer'].forEach((id) => { $(id).value = ''; });
    an2FillSub(); an2FillEngineers(); an2Schedule();
  }

  async function initAnalyticsV2() {
    if (!Policy.has('analytics.view')) return;
    if (!AN2.ready) {
      AN2.ready = true;
      fillSelect($('an2Status'), ALL_STATUSES, { placeholder: 'All statuses' });
      fillSelect($('an2Priority'), PRIORITIES, { placeholder: 'All priorities' });
      fillSelect($('an2Team'), state.scope.assign_teams.length ? state.scope.assign_teams : TEAMS, { placeholder: 'All teams' });
      fillSelect($('an2Main'), [], { placeholder: 'Loading…' });
      fillSelect($('an2Sub'), [], { placeholder: 'All subcategories' });
      fillSelect($('an2Issue'), [], { placeholder: 'All issues' });
      fillSelect($('an2Engineer'), [], { placeholder: 'Loading…' });
      await loadClosureTaxonomy();
      an2FillMain();
      if (!state.engineers.length) await loadEngineers();
      an2FillEngineers();
    }
    an2Load();
  }

  // ---- loading + rendering ----
  function an2Clear() {
    ['an2Total', 'an2Open', 'an2Closed', 'an2Overdue'].forEach((id) => setText(id, '—'));
    ['an2Pie', 'an2Trend', 'an2Issues', 'an2ByStatus', 'an2ByPriority', 'an2ByTeam', 'an2ByEngineer'].forEach((id) => { $(id).innerHTML = ''; });
    AN2.data = null;
  }
  async function an2Load() {
    if (!state.user || !Policy.has('analytics.view')) return;
    const f = an2Filters();
    if (f.date_from && f.date_to && f.date_from > f.date_to) { an2Note('<div class="info-note red">Start date must be before end date.</div>'); return; }
    const my = ++AN2.token;
    an2Note('<div class="muted" style="font-size:12px;margin-bottom:10px;">Loading…</div>');
    try {
      const r = await api(`/api/v2/analytics/tickets?${new URLSearchParams(f).toString()}`);
      if (my !== AN2.token) return;   // a newer request superseded this one
      const echo = r.filters && typeof r.filters === 'object' && !Array.isArray(r.filters) ? r.filters : null;
      if (!echo || Object.keys(f).some((k) => str(echo[k]) !== f[k])) {
        an2Clear();
        an2Note('<div class="info-note red">⚠️ The analytics API did not confirm the applied filters (response must contain <code>filters</code>). Nothing is shown rather than showing wrong numbers.</div>');
        return;
      }
      AN2.data = r; an2Render(r);
    } catch (e) {
      if (my !== AN2.token) return;
      an2Clear(); an2Note(featureError(e, 'GET /api/v2/analytics/tickets'));
    }
  }
  const an2List = (v) => arr(v).map((x) => ({ name: str(x && (x.name ?? x.label)), count: Number(x && x.count) })).filter((x) => x.name && Number.isFinite(x.count) && x.count >= 0);
  function an2Render(r) {
    const t = r.totals && typeof r.totals === 'object' ? r.totals : {};
    const vals = {};
    [['an2Total', 'total'], ['an2Open', 'open'], ['an2Closed', 'closed'], ['an2Overdue', 'overdue']].forEach(([id, k]) => {
      const n = Number(t[k]); vals[k] = Number.isFinite(n) && n >= 0 ? n : null; setText(id, vals[k] === null ? '—' : vals[k]);
    });
    const status = an2List(r.by_status);
    const statusSum = status.reduce((s, x) => s + x.count, 0);
    an2Note(vals.total !== null && status.length && statusSum !== vals.total
      ? '<div class="info-note red">⚠️ Backend counts are inconsistent (status breakdown does not add up to the total). Please check the analytics API.</div>' : '');

    const cats = an2List(r.by_main_category).sort((a, b) => b.count - a.count);
    const series = cats.slice(0, 9).map((c, i) => ({ name: c.name, color: AN2_COLORS[i % AN2_COLORS.length], values: [c.count] }));
    const rest = cats.slice(9).reduce((s, c) => s + c.count, 0);
    if (rest > 0) series.push({ name: 'Others', color: '#94a3b8', values: [rest] });
    renderChart($('an2Pie'), { type: 'pie', labels: [], series });

    renderBarList($('an2Issues'), an2List(r.by_issue).map((x) => [x.name, x.count]), { limit: 15, empty: 'No data for these filters' });
    renderBarList($('an2ByStatus'), status.map((x) => [x.name, x.count]), { empty: 'No data' });
    renderBarList($('an2ByPriority'), an2List(r.by_priority).map((x) => [x.name, x.count]), { empty: 'No data' });
    renderBarList($('an2ByTeam'), an2List(r.by_team).map((x) => [x.name, x.count]), { empty: 'No data' });
    renderBarList($('an2ByEngineer'), an2List(r.by_engineer).map((x) => [x.name, x.count]), { empty: 'No assigned tickets' });
    an2RenderTrend();
  }
  function an2RenderTrend() {
    const tr = AN2.data && AN2.data.trend && typeof AN2.data.trend === 'object' ? AN2.data.trend : {};
    const daily = AN2.gran === 'daily';
    const rows = arr(daily ? tr.daily : tr.monthly).slice(-366);
    const label = (x) => {
      const raw = str(daily ? x && x.date : x && x.month);
      const d = new Date(daily ? `${raw}T00:00:00` : `${raw}-01T00:00:00`);
      return Number.isNaN(d.getTime()) ? raw : d.toLocaleDateString(undefined, daily ? { day: 'numeric', month: 'short' } : { month: 'short', year: '2-digit' });
    };
    const num = (v) => { const n = Number(v); return Number.isFinite(n) && n >= 0 ? n : 0; };
    renderChart($('an2Trend'), {
      type: daily ? 'area' : 'bar', labels: rows.map(label),
      series: [
        { name: 'Created', color: cssVar('--primary', '#2563eb'), values: rows.map((x) => num(x && x.created)) },
        { name: 'Closed', color: '#14b8a6', values: rows.map((x) => num(x && x.closed)) },
      ],
    });
  }
  function setAn2Gran(g) {
    if (!['daily', 'monthly'].includes(g)) return;
    AN2.gran = g;
    document.querySelectorAll('#an2GranToggle button').forEach((b) => b.classList.toggle('active', b.dataset.arg === g));
    if (AN2.data) an2RenderTrend();
  }

  // ---- row selection (Tickets tab) ----
  function toggleSelectTicket(id, el) {
    if (!id) return;
    if (SEL.has(id)) SEL.delete(id);
    else if (SEL.size >= MAX_EXPORT_IDS) { toast(`You can select at most ${MAX_EXPORT_IDS} tickets`, 'error'); }
    else SEL.add(id);
    const want = SEL.has(id);
    setTimeout(() => { el.checked = want; }, 0);   // the central click handler calls preventDefault, so set the box after it
    setText('selCount', SEL.size);
  }
  function selectShown() {
    filteredAdminTickets().slice(0, MAX_EXPORT_IDS).forEach((t) => { if (SEL.size < MAX_EXPORT_IDS) SEL.add(t.id); });
    setText('selCount', SEL.size); renderAdminTickets();
  }
  function clearSelected() { SEL.clear(); setText('selCount', 0); renderAdminTickets(); }

  // ---- secure export (server generates the CSV) ----
  function tkFilters() {
    const f = {};
    const team = $('adminTeamFilter').value; const pr = $('adminPriorityFilter').value; const q = $('adminTicketSearch').value.trim();
    if (team) f.team = team; if (pr) f.priority = pr; if (q) f.search = q;
    if (state.adminView !== 'all') f.view = state.adminView;
    return f;
  }
  function exportServer(arg, btn) {
    const [ctx, scope] = str(arg).split(':');
    if (!['an', 'tk'].includes(ctx) || !['filtered', 'all', 'category', 'subcategory', 'selected'].includes(scope)) return;
    const f = ctx === 'an' ? an2Filters() : tkFilters();
    const payload = { scope, filters: {} };
    if (scope === 'filtered') payload.filters = f;
    else if (scope === 'category') {
      if (!f.main_category) return toast('Select a main category filter first', 'error');
      payload.filters = { main_category: f.main_category };
    } else if (scope === 'subcategory') {
      if (!f.subcategory && !f.specific_issue) return toast('Select a subcategory or specific issue filter first', 'error');
      ['main_category', 'subcategory', 'specific_issue'].forEach((k) => { if (f[k]) payload.filters[k] = f[k]; });
    } else if (scope === 'selected') {
      payload.ticket_ids = [...SEL];
      if (!payload.ticket_ids.length) return toast('Tick at least one ticket first', 'error');
    }
    return runExport(payload, btn);
  }
  async function runExport(payload, btn) {
    const token = session.get();
    if (!token) return;
    await withBusy('export', btn || null, null, async () => {
      toast('Preparing export…');
      const ctrl = new AbortController(); const timer = setTimeout(() => ctrl.abort(), 60000);
      let res;
      try {
        res = await fetch(`${API_BASE_URL}/api/v2/tickets/export`, {
          method: 'POST', headers: { Accept: 'text/csv, application/json', 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
          body: JSON.stringify(payload), signal: ctrl.signal, cache: 'no-store', credentials: 'same-origin',
        });
      } catch (e) { toast(e.name === 'AbortError' ? 'The export took too long. Narrow the filters and try again.' : 'Cannot reach the server. Please try again.', 'error'); return; } finally { clearTimeout(timer); }
      if (res.status === 401) { sessionExpired(); return; }
      if (!res.ok) {
        let msg = { 403: 'You do not have permission to export these tickets.', 404: 'Export is not available yet (backend needs POST /api/v2/tickets/export).', 405: 'Export is not available yet (backend needs POST /api/v2/tickets/export).', 429: 'Too many requests. Please wait and try again.' }[res.status] || `Export failed (${res.status})`;
        try { const j = await res.json(); if (j && typeof j.detail === 'string') msg = j.detail; } catch { /* keep default */ }
        toast(msg.slice(0, 220), 'error'); return;
      }
      if (!/text\/csv|application\/csv|application\/octet-stream/i.test(res.headers.get('content-type') || '')) { toast('Unexpected response from the export service.', 'error'); return; }
      const blob = await res.blob();
      if (!blob.size) { toast('Nothing to export for these filters.', 'error'); return; }
      let name = '';
      const m = /filename\*?=(?:UTF-8'')?"?([^";]+)"?/i.exec(res.headers.get('content-disposition') || '');
      if (m) { try { name = decodeURIComponent(m[1]); } catch { name = m[1]; } }
      name = name.replace(/[^\w.\-]+/g, '_').slice(0, 80);
      if (!name) name = `tickets_export_${new Date().toISOString().slice(0, 10)}`;
      if (!/\.csv$/i.test(name)) name += '.csv';
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a'); a.href = url; a.download = name; document.body.appendChild(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      toast('Export downloaded', 'success');
    });
  }

  // ================= OVERLAYS =================
  function closeOverlay(id) {
    const el = $(id); if (!el) return;
    if (id === 'profileModal' && state.mustChange) return;   // must set a new password first
    el.classList.add('hidden');
    if (id === 'profileModal') ['pwCurrent', 'pwNew', 'pwConfirm'].forEach((f) => { $(f).value = ''; });
    if (id === 'resetPwModal') $('resetPwValue').textContent = '';
    if (id === 'userFormModal') $('ufPassword').value = '';
    if (id === 'ticketModal') { state.detail = null; state.tdForm = null; }
    if (id === 'reasonModal') state.reasonCb = null;
    if (id === 'assetActionModal') { state.assetAction = null; state.pickedEmployee = null; }
  }

  // ================= NEW ASSET REQUEST (creates a normal ticket) =================
  function openAssetRequest() {
    ['arAsset', 'arOther', 'arReason', 'arDesc'].forEach((id) => { $(id).value = ''; });
    $('arOtherGroup').classList.add('hidden'); $('arResult').innerHTML = '';
    showStep('stepAssetRequest');
  }
  function onAssetReqChange() { $('arOtherGroup').classList.toggle('hidden', $('arAsset').value !== 'Other'); }
  async function submitAssetRequest() {
    const asset = $('arAsset').value; const other = $('arOther').value.trim();
    const reason = $('arReason').value.trim(); const extra = $('arDesc').value.trim();
    if (!asset) return toast('Please select the asset required', 'error');
    if (asset === 'Other' && other.length < 2) return toast('Please specify the asset you need', 'error');
    if (reason.length < 5) return toast('Reason for request is mandatory (min 5 characters)', 'error');
    const requested = asset === 'Other' ? other : asset;
    /* API contract (documented): POST /api/v2/tickets with request_type = "new_asset_request".
       The server must route it to the Inventory team; the UI shows whatever team the server returns. */
    const body = {
      request_type: 'new_asset_request', issue_type: 'Other', category: 'New Asset Request',
      subject: `New Asset Request: ${requested}`,
      description: `Requested asset: ${requested}\nReason: ${reason}${extra ? `\nDetails: ${extra}` : ''}`,
      requested_asset: requested, request_reason: reason, asset_code: null,
      work_location: state.workLocation.location ? { ...state.workLocation } : null,
    };
    await withBusy('assetReq', $('arSubmit'), 'Submitting…', async () => {
      try {
        const res = await api('/api/v2/tickets', { method: 'POST', body });
        const t = normalizeTicket(res.ticket || res);
        const mail = res.email_sent === false ? '<br>⚠️ Ticket created, but the email notification could not be sent.' : res.email_sent === true ? '<br>📧 Email notification sent.' : '';
        $('arResult').innerHTML = `<div class="info-note green" style="margin-top:16px;"><b>✅ Request submitted</b><br>Ticket ID: <b>${esc(t ? t.id : '—')}</b><br>Request Type: New Asset Request<br>Requested Asset: ${esc(requested)}<br>Status: ${esc(t ? t.status : 'Open')}<br>Assigned Team: ${esc(t && t.assigned_team ? t.assigned_team : 'Awaiting routing')}${mail}</div>`;
        ['arAsset', 'arOther', 'arReason', 'arDesc'].forEach((id) => { $(id).value = ''; }); onAssetReqChange();
      } catch (e) { toast(`Failed to submit request: ${e.message}`, 'error'); }
    });
  }

  // ================= AI SUPPORT ASSISTANT (Akshaydeep) =================
  /* Backend contract (UNCHANGED): POST /api/v2/chatbot/message
       { session_id, message, issue_type, category } -> { reply|response, session_id, options?:[], suggested_ticket?:{...}, can_create_ticket?, draft_ticket? }
     A ticket is created ONLY after the employee clicks "Confirm and Create Ticket". */
  const GUIDED = {
    Hardware: ['Laptop/Desktop', 'Keyboard', 'Mouse', 'Monitor/Display', 'Battery', 'Charger/Adapter', 'Printer', 'USB/Peripheral', 'Other'],
    Software: ['Application Installation', 'Application Not Working', 'Operating System', 'Antivirus/Security Software', 'Microsoft Office', 'Login/Access Issue', 'Other'],
    Network: ['LAN/Ethernet', 'Wi-Fi', 'Internet Connectivity', 'VPN', 'IP Configuration', 'DNS/DHCP', 'Network Port Issue', 'Network Slow/Downtime', 'VoIP/IP Phone', 'CCTV/Camera', 'Other'],
  };
  const BOT = { sid: null, draft: {}, bound: false, busy: false };
  const SVG_NS = 'http://www.w3.org/2000/svg';
  const isObj = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
  const QUICK = [
    { icon: '🎫', label: 'Raise a Ticket', k: 'raise' },
    { icon: '📋', label: 'Check Ticket Status', k: 'mytickets' },
    { icon: '💻', label: 'IT Assets & Laptop', k: 'assets' },
    { icon: '🔑', label: 'Software / Access', k: 'cat', v: 'Software' },
    { icon: '🌐', label: 'Network Support', k: 'cat', v: 'Network' },
    { icon: '💬', label: 'General IT Help', k: 'general' },
  ];

  function bEl(tag, cls, text) { const e = document.createElement(tag); if (cls) e.className = cls; if (text !== undefined) e.textContent = text; return e; }
  function botAvatar(cls) {
    const s = document.createElementNS(SVG_NS, 'svg');
    s.setAttribute('viewBox', '0 0 120 120'); s.setAttribute('aria-hidden', 'true'); s.setAttribute('class', cls || 'ab-av');
    const u = document.createElementNS(SVG_NS, 'use'); u.setAttribute('href', '#boyAvatar'); s.appendChild(u);
    return s;
  }
  function botScroll() { const l = $('chatLog'); l.scrollTop = l.scrollHeight; }
  function botFocus() { try { if (!window.matchMedia('(pointer: coarse)').matches) $('chatInput').focus({ preventScroll: true }); } catch { /* ignore */ } }
  function setBotStatus(ok) { setText('chatStatus', ok ? 'Online' : 'Unavailable'); $('chatWindow').classList.toggle('offline', !ok); }

  /* Safe rich text: **bold** and `code` become real elements, bullets are tidied, newlines are kept.
     Built with DOM nodes only (no innerHTML), so server text can never inject markup. */
  function botRich(el, text) {
    str(text).replace(/\r/g, '').split('\n').forEach((raw, i) => {
      if (i) el.appendChild(document.createTextNode('\n'));
      const line = raw.replace(/^\s*#{1,6}\s+/, '').replace(/^\s*[-*]\s+/, '• ');
      line.split(/(\*\*[^*]+\*\*|`[^`]+`)/).forEach((part) => {
        if (!part) return;
        if (part.length > 4 && part.startsWith('**') && part.endsWith('**')) el.appendChild(bEl('strong', '', part.slice(2, -2)));
        else if (part.length > 2 && part.startsWith('`') && part.endsWith('`')) el.appendChild(bEl('code', '', part.slice(1, -1)));
        else el.appendChild(document.createTextNode(part));
      });
    });
  }

  function botOptions(opts) {
    const row = bEl('div', 'ab-quick');
    opts.forEach((o) => {
      const b = bEl('button', 'ab-chip', o.label); b.type = 'button';
      b.addEventListener('click', () => { row.remove(); botChoose(o); });
      row.appendChild(b);
    });
    $('chatLog').appendChild(row);
  }
  function botSay(who, text, opts) {
    const isUser = who === 'user';
    const row = bEl('div', `ab-row ${isUser ? 'user' : 'bot'}`);
    if (!isUser) row.appendChild(botAvatar('ab-av ab-msg-av'));
    const bubble = bEl('div', `ab-msg ${isUser ? 'user' : 'bot'}${who.includes('error') ? ' error' : ''}`);
    botRich(bubble, text);
    row.appendChild(bubble);
    $('chatLog').appendChild(row);
    if (opts && opts.length) botOptions(opts);
    botScroll();
  }
  function botTyping(on) {
    let t = $('chatTyping');
    if (on && !t) {
      t = bEl('div', 'ab-row bot'); t.id = 'chatTyping';
      t.appendChild(botAvatar('ab-av ab-msg-av'));
      const b = bEl('div', 'ab-msg bot'); const d = bEl('div', 'ab-typing');
      for (let i = 0; i < 3; i++) d.appendChild(document.createElement('span'));
      b.appendChild(d); t.appendChild(b);
      $('chatLog').appendChild(t); botScroll();
    } else if (!on && t) t.remove();
  }

  const mainMenu = () => [{ label: '🔧 Hardware', k: 'cat', v: 'Hardware' }, { label: '💿 Software', k: 'cat', v: 'Software' }, { label: '🌐 Network / NOC', k: 'cat', v: 'Network' }];
  const ticketOpt = () => ({ label: '🎫 Create a ticket', k: 'ticket' });
  function botSubs(type) {
    const fromApi = state.catsFromApi ? state.categories.filter((c) => c.issue_type === type).map((c) => c.name) : [];
    return (fromApi.length ? fromApi : GUIDED[type] || []).map((n) => ({ label: n, k: 'sub', v: n }));
  }
  function botQuickGrid() {
    const grid = bEl('div', 'ab-grid');
    QUICK.forEach((q) => {
      const b = bEl('button', 'ab-qa'); b.type = 'button';
      b.appendChild(bEl('span', 'ab-qa-i', q.icon)); b.appendChild(bEl('span', '', q.label));
      b.addEventListener('click', () => { grid.remove(); botChoose(q); });
      grid.appendChild(b);
    });
    $('chatLog').appendChild(grid); botScroll();
  }
  function botWelcome() {
    const box = bEl('div', 'ab-welcome');
    const av = bEl('div', 'ab-welcome-av'); av.appendChild(botAvatar('ab-av')); box.appendChild(av);
    box.appendChild(bEl('div', 'ab-welcome-title', 'Hi! I’m Akshaydeep, your AI Support Assistant at Innovatiview. How can I help you today?'));
    $('chatLog').appendChild(box);
    botQuickGrid();
  }

  function botChoose(o) {
    if (o.k === 'text') return botText(o.v);
    botSay('user', o.label);
    const d = BOT.draft;
    switch (o.k) {
      case 'cat': d.type = o.v; d.cat = ''; d.sub = ''; d.ticketType = ''; botSay('bot', 'Which area is the problem in?', botSubs(o.v)); break;
      case 'sub': d.sub = o.v; botSay('bot', o.v === 'Other' ? 'Please describe the problem in detail (required for "Other").' : 'Please describe the problem in a sentence or two.'); botFocus(); break;
      case 'ticket': botSummary(false); break;
      case 'raise': botSay('bot', 'Sure! What kind of issue are you facing?', mainMenu()); break;
      case 'assets': botSay('bot', 'What do you need help with?', [{ label: '🔧 Fix a laptop / hardware issue', k: 'cat', v: 'Hardware' }, { label: '➕ Request a new asset', k: 'newasset' }]); break;
      case 'newasset': closeChat(); openAssetRequest(); break;
      case 'general': botSay('bot', 'Sure, tell me what is happening in a sentence or two and I will help.'); botFocus(); break;
      case 'menu': botSay('bot', 'What do you need help with?'); botQuickGrid(); break;
      case 'mytickets': closeChat(); showStep('stepMyTickets'); break;
      default:
    }
    return undefined;
  }

  async function botText(text) {
    if (BOT.busy) return;
    const d = BOT.draft; d.texts = d.texts || []; d.texts.push(text);
    BOT.busy = true; $('chatSend').disabled = true;
    botSay('user', text); botTyping(true);
    try {
      const r = await api('/api/v2/chatbot/message', { method: 'POST', body: { session_id: BOT.sid, message: text, issue_type: d.type || null, category: d.sub || null } });
      if (r.session_id || r.conversation_id) BOT.sid = String(r.session_id || r.conversation_id);
      setBotStatus(true); botTyping(false);
      const st = isObj(r.suggested_ticket) ? r.suggested_ticket : null;
      const dr = isObj(r.draft_ticket) ? r.draft_ticket : null;
      if (st) {
        d.title = str(st.title) || d.title; d.type = str(st.issue_type) || d.type; d.sub = str(st.subcategory || st.category) || d.sub; d.desc = str(st.description) || d.desc; d.priority = str(st.priority) || d.priority;
      } else if (dr) {
        // backend v2.1 returns the detected draft here (same data, different key)
        d.title = str(dr.subject) || d.title; d.type = str(dr.issue_type) || d.type; d.cat = str(dr.category); d.sub = str(dr.subcategory) || d.sub;
        d.desc = str(dr.description) || d.desc; d.priority = str(dr.priority) || d.priority;
        d.ticketType = str(dr.ticket_type); d.reqAsset = str(dr.requested_asset);
      }
      const opts = arr(r.options).map((o) => ({ label: str(o && o.label ? o.label : o), k: 'text', v: str(o && o.value ? o.value : (o && o.label ? o.label : o)) }));
      // Ticket option only when the conversation actually reached that point (not after every reply)
      const showTicket = r.can_create_ticket === true || !!st;
      botSay('bot', str(r.reply || r.response || r.message) || 'I could not generate a response.', showTicket ? opts.concat([ticketOpt()]) : opts);
    } catch (e) {
      botTyping(false); setBotStatus(false);
      botSay('bot error', e.status === 404 || e.status === 405 ? 'The AI assistant service is not available yet (backend needs POST /api/v2/chatbot/message). You can still create a ticket.' : `Sorry, something went wrong: ${e.message}`, [ticketOpt()]);
    } finally {
      botTyping(false); BOT.busy = false; $('chatSend').disabled = false; botFocus();
    }
  }

  function botSummary(edit, prevCard) {
    if (prevCard) prevCard.remove();
    const d = BOT.draft;
    if (!d.type) return botSay('bot', 'Please pick a category first.', mainMenu());
    if (!d.sub) return botSay('bot', 'Please pick a subcategory first.', botSubs(d.type));
    const title = d.title || ((d.texts || [])[0] || '').slice(0, 80);
    const desc = d.desc || (d.texts || []).join('\n');
    const card = bEl('div', 'ab-summary');
    card.appendChild(bEl('b', '', 'Please confirm your ticket'));
    const row = (k, v) => { const r = bEl('div', 'ab-cs-row'); r.appendChild(bEl('span', 'ab-cs-k', k)); r.appendChild(bEl('span', 'ab-cs-v', v || '—')); card.appendChild(r); };
    let tIn = null; let dIn = null;
    if (edit) {
      tIn = bEl('input'); tIn.value = title; tIn.maxLength = 120; tIn.setAttribute('aria-label', 'Issue title');
      dIn = bEl('textarea'); dIn.rows = 3; dIn.value = desc; dIn.maxLength = 2000; dIn.setAttribute('aria-label', 'Description');
      card.appendChild(tIn); card.appendChild(dIn);
    } else { row('Issue title', title); row('Description', desc); }
    row('Category', d.type); row('Subcategory', d.sub); row('Priority', d.priority || 'Assigned by IT');
    const btns = bEl('div', 'ab-cs-btns');
    const ok = bEl('button', 'btn-success btn-sm', '✅ Confirm and Create Ticket'); ok.type = 'button';
    ok.addEventListener('click', () => botCreate(tIn ? tIn.value.trim() : title, dIn ? dIn.value.trim() : desc, ok, card));
    const back = bEl('button', 'btn-outline btn-sm', '✏️ Go Back and Edit'); back.type = 'button';
    back.addEventListener('click', () => botSummary(true, card));
    btns.appendChild(ok); btns.appendChild(back); card.appendChild(btns);
    $('chatLog').appendChild(card); botScroll();
    return undefined;
  }

  async function botCreate(title, desc, btn, card) {
    const d = BOT.draft;
    if (title.length < 3) return toast('Issue title must be at least 3 characters', 'error');
    if (desc.length < 10) return toast('Description must be at least 10 characters', 'error');
    return withBusy('botTicket', btn, 'Creating…', async () => {
      try {
        const body = { issue_type: d.type, category: d.cat || d.sub, subject: title, description: desc, asset_code: null, work_location: state.workLocation.location ? { ...state.workLocation } : null, source: 'chatbot', chat_session_id: BOT.sid };
        if (d.cat) body.subcategory = d.sub;   // detected by backend: send the full category / subcategory pair
        if (!d.cat && d.sub === 'Other') { body.category = 'Other'; body.custom_issue = title; }   // backend must accept this (see API contract)
        if (d.ticketType === 'NEW_ASSET_REQUEST') {
          const asset = d.reqAsset || d.sub;
          Object.assign(body, { ticket_type: 'NEW_ASSET_REQUEST', issue_type: 'INVENTORY', category: 'INVENTORY', subcategory: asset, requested_asset: asset, reason: desc });
        }
        const res = await api('/api/v2/tickets', { method: 'POST', body });
        const t = normalizeTicket(res.ticket || res);
        card.remove(); BOT.draft = {};
        const mail = res.email_sent === false ? '\n⚠️ Email notification could not be sent.' : '';
        botSay('bot', `✅ Ticket created.\nTicket ID: ${t ? t.id : '—'}\nStatus: ${t ? t.status : 'Open'}\nAssigned engineer: ${t && t.assigned_to ? (t.assigned_to_name || t.assigned_to) : 'Not assigned yet'}${t && t.assigned_team ? `\nTeam: ${t.assigned_team}` : ''}${mail}`, [{ label: '📋 View my tickets', k: 'mytickets' }, { label: 'Start over', k: 'menu' }]);
      } catch (e) { botSay('bot error', `Could not create the ticket: ${e.message}`); }
    });
  }

  function openChat() {
    if (!state.user || state.user.role !== 'user') return;
    const w = $('chatWindow');
    if (!w.classList.contains('hidden') && w.classList.contains('open')) {   // launcher acts as a toggle
      if (w.classList.contains('min')) { w.classList.remove('min'); botFocus(); } else closeChat();
      return;
    }
    w.classList.remove('hidden', 'min');
    void w.offsetWidth;                       // let the browser paint the start state so the transition runs
    w.classList.add('open');
    $('innoContainer').setAttribute('aria-expanded', 'true');
    if (!BOT.bound) {
      BOT.bound = true;
      $('chatForm').addEventListener('submit', (e) => { e.preventDefault(); const i = $('chatInput'); const v = i.value.trim(); if (!v || BOT.busy) return; i.value = ''; botText(v); });
      botWelcome();
    }
    botScroll(); botFocus();
  }
  function closeChat() {
    const w = $('chatWindow');
    w.classList.remove('open');
    $('innoContainer').setAttribute('aria-expanded', 'false');
    clearTimeout(closeChat._t);
    closeChat._t = setTimeout(() => { if (!w.classList.contains('open')) w.classList.add('hidden'); }, 230);
  }
  function minimizeChat() { $('chatWindow').classList.toggle('min'); }
  
    // ================= SLA POLICY (admin-configurable) =================
  const SLA = { cats: [], rules: new Map(), defaultId: '', dirty: false, loaded: false, q: '' };
  const SLA_SEED = [
    { id: 'sla_critical', name: 'Critical', resolution_hours: 4, warn_hours: 1, is_active: true },
    { id: 'sla_high', name: 'High', resolution_hours: 24, warn_hours: 6, is_active: true },
    { id: 'sla_normal', name: 'Normal', resolution_hours: 72, warn_hours: 12, is_active: true },
    { id: 'sla_standard', name: 'Standard', resolution_hours: 336, warn_hours: 96, is_active: true },   // = old 14-day / 4-day rule
  ];
  function slaKey(type, name) { return `${str(type)}|${str(name)}`; }
  function fmtHrs(h) {
    h = Number(h) || 0;
    if (h < 48) return `${h} hour${h === 1 ? '' : 's'}`;
    const d = h / 24; return `${Number.isInteger(d) ? d : d.toFixed(1)} days`;
  }
  function normSlaCat(c) {
    if (!c || typeof c !== 'object' || !str(c.id) || !str(c.name)) return null;
    return { id: str(c.id), name: str(c.name), resolution_hours: numOrNull(c.resolution_hours) ?? 24, warn_hours: numOrNull(c.warn_hours) ?? 4, is_active: c.is_active !== false };
  }
  function updateSlaMeta() { const el = $('slaDirty'); if (el) el.textContent = SLA.dirty ? '● Unsaved changes' : ''; }

  async function loadSlaPolicy(force) {
    if (!Policy.has('settings.manage')) return;
    if (SLA.loaded && SLA.dirty && !force) { renderSla(); return; }   // keep unsaved edits when switching tabs
    $('slaBody').innerHTML = '<div class="empty">Loading…</div>';
    $('slaNote').innerHTML = '';
    try {
      if (!state.catsFromApi) await loadCategories();
      const r = await api('/api/v2/sla-policy');
      const p = r.policy && typeof r.policy === 'object' ? r.policy : r;
      SLA.cats = arr(p.categories).map(normSlaCat).filter(Boolean);
      SLA.rules = new Map();
      arr(p.rules).forEach((x) => { if (x && x.category && x.sla_id) SLA.rules.set(slaKey(x.issue_type, x.category), str(x.sla_id)); });
      SLA.defaultId = str(p.default_sla_id);
      SLA.dirty = false; SLA.loaded = true;
      if (!SLA.cats.length) {
        SLA.cats = SLA_SEED.map((c) => ({ ...c })); SLA.defaultId = 'sla_standard'; SLA.dirty = true;
        $('slaNote').innerHTML = '<div class="info-note blue">No SLA policy is saved yet. Below is a starter template. Edit it as needed and click <b>Save</b>.</div>';
      }
      if (!SLA.cats.some((c) => c.id === SLA.defaultId)) SLA.defaultId = SLA.cats[0].id;
      renderSla();
    } catch (e) { SLA.loaded = false; $('slaBody').innerHTML = featureError(e, 'GET /api/v2/sla-policy'); }
  }

  function renderSla() {
    $('slaBody').innerHTML = `
      <div class="ana-card" style="margin-bottom:20px;">
        <h4>1️⃣ SLA Categories</h4>
        <p class="muted" style="font-size:12px;margin-bottom:12px;">Time is in hours. <b>At-risk window</b> = how many hours before the deadline a ticket starts showing as "At risk".</p>
        <div class="table-card" style="box-shadow:none;border:1px solid var(--border-color);"><table class="hist-table sla-table">
          <thead><tr><th>Name</th><th>Resolution time (h)</th><th>At-risk window (h)</th><th>Active</th><th>Default</th><th></th></tr></thead>
          <tbody id="slaCatBody"></tbody></table></div>
        <div style="margin-top:12px;"><button class="btn-outline btn-sm" data-action="slaAddCat">+ Add SLA category</button></div>
      </div>
      <div class="ana-card">
        <h4>2️⃣ Ticket type → SLA category</h4>
        <p class="muted" style="font-size:12px;margin-bottom:12px;">Ticket types with no selection use the <b>Default</b> SLA category.</p>
        <div class="toolbar-row"><input type="text" id="slaSearch" placeholder="🔍 Search ticket category..." aria-label="Search ticket category" maxlength="60" data-input="slaSearch" value="${esc(SLA.q)}"></div>
        <div id="slaMapBody"></div>
      </div>
      <div class="sla-footer">
        <label><input type="checkbox" id="slaApplyOpen"> Apply the new SLA to tickets that are already open</label>
        <button class="btn-primary" data-action="saveSlaPolicy">💾 Save SLA Policy</button>
      </div>`;
    renderSlaCats(); renderSlaMap(); updateSlaMeta();
  }

  function renderSlaCats() {
    $('slaCatBody').innerHTML = SLA.cats.map((c, i) => `<tr>
      <td><input type="text" value="${esc(c.name)}" maxlength="30" aria-label="SLA name" data-change="slaCatChange" data-idx="${i}" data-field="name"></td>
      <td><input type="number" min="1" max="8760" step="1" value="${c.resolution_hours}" aria-label="Resolution hours" data-change="slaCatChange" data-idx="${i}" data-field="resolution_hours"><div class="muted" style="font-size:11px;margin-top:3px;" id="slaHint-${i}">${esc(fmtHrs(c.resolution_hours))}</div></td>
      <td><input type="number" min="0" max="8760" step="1" value="${c.warn_hours}" aria-label="At-risk window hours" data-change="slaCatChange" data-idx="${i}" data-field="warn_hours"></td>
      <td><input type="checkbox" ${c.is_active ? 'checked' : ''} aria-label="Active" data-change="slaCatChange" data-idx="${i}" data-field="is_active"></td>
      <td><input type="radio" name="slaDefault" ${c.id === SLA.defaultId ? 'checked' : ''} aria-label="Default" data-change="slaCatChange" data-idx="${i}" data-field="default"></td>
      <td><button class="btn-danger btn-sm" data-action="slaDelCat" data-arg="${i}">Delete</button></td></tr>`).join('');
  }

  function slaOptions(cur, placeholder) {
    const def = SLA.cats.find((c) => c.id === SLA.defaultId);
    const o = [];
    if (placeholder) o.push(`<option value="__none__">${esc(placeholder)}</option>`);
    o.push(`<option value=""${cur === '' ? ' selected' : ''}>Default${def ? ` — ${esc(def.name)}` : ''}</option>`);
    SLA.cats.filter((c) => c.is_active || c.id === cur).forEach((c) => {
      o.push(`<option value="${esc(c.id)}"${c.id === cur ? ' selected' : ''}>${esc(c.name || '(unnamed)')} · ${c.resolution_hours}h</option>`);
    });
    return o.join('');
  }

  function renderSlaMap() {
    const q = SLA.q.toLowerCase(); const groups = new Map();
    state.categories.forEach((c) => {
      if (q && !`${c.issue_type} ${c.name}`.toLowerCase().includes(q)) return;
      if (!groups.has(c.issue_type)) groups.set(c.issue_type, []);
      groups.get(c.issue_type).push(c);
    });
    if (!groups.size) { $('slaMapBody').innerHTML = '<p class="muted">No ticket categories found.</p>'; return; }
    let gi = 0;
    $('slaMapBody').innerHTML = [...groups.entries()].map(([type, list]) => {
      const sid = `slaBulk${gi++}`;
      return `<div style="margin-bottom:20px;">
        <div class="flex between center" style="gap:10px;flex-wrap:wrap;margin-bottom:8px;">
          <b>${esc(type)} <span class="muted" style="font-weight:600;">(${list.length})</span></b>
          <div style="display:flex;gap:6px;align-items:center;">
            <select id="${sid}" style="width:auto;min-width:170px;padding:7px 10px;" aria-label="Bulk SLA for ${esc(type)}">${slaOptions('__none__', 'Set whole group to…')}</select>
            <button class="btn-outline btn-sm" data-action="slaApplyGroup" data-arg="${esc(type)}" data-sel="${sid}">Apply</button>
          </div>
        </div>
        <div class="table-card" style="box-shadow:none;border:1px solid var(--border-color);"><table class="hist-table sla-table">
          <thead><tr><th>Ticket category</th><th>Routed team</th><th>SLA category</th></tr></thead>
          <tbody>${list.map((c) => `<tr><td>${esc(c.name)}</td><td>${c.team ? teamBadge(c.team) : '<span class="muted">—</span>'}</td>
            <td><select data-change="slaRuleChange" data-key="${esc(slaKey(c.issue_type, c.name))}" aria-label="SLA for ${esc(c.name)}">${slaOptions(SLA.rules.get(slaKey(c.issue_type, c.name)) || '')}</select></td></tr>`).join('')}</tbody>
        </table></div></div>`;
    }).join('');
  }

  function slaSearch(e) { SLA.q = e.target.value.trim(); renderSlaMap(); }

  function slaCatChange(e) {
    const el = e.target; const c = SLA.cats[Number(el.dataset.idx)]; const f = el.dataset.field;
    if (!c) return;
    if (f === 'default') {
      if (!c.is_active) { toast('An inactive category cannot be the default', 'error'); }
      SLA.defaultId = c.id;
    } else if (f === 'is_active') {
      if (!el.checked && c.id === SLA.defaultId) { el.checked = true; toast('The default category cannot be deactivated. Choose another default first.', 'error');}
      if (!el.checked && [...SLA.rules.values()].includes(c.id)) { el.checked = true;  toast('This category is used by some ticket types. Change their mapping first.', 'error');}
      c.is_active = el.checked;
    } else if (f === 'name') {
      c.name = el.value.trim();
    } else {
      const n = Math.round(Number(el.value));
      if (Number.isFinite(n) && n >= 0) c[f] = n; else el.value = c[f];
    }
    const h = $(`slaHint-${el.dataset.idx}`); if (h) h.textContent = fmtHrs(c.resolution_hours);
    SLA.dirty = true; updateSlaMeta(); renderSlaMap();
  }
  function slaRuleChange(e) {
    const k = e.target.dataset.key; const v = e.target.value;
    if (!k) return;
    if (v) SLA.rules.set(k, v); else SLA.rules.delete(k);
    SLA.dirty = true; updateSlaMeta();
  }
  function slaApplyGroup(type, el) {
    const sel = $(el.dataset.sel); if (!sel) return;
    const v = sel.value;
    if (v === '__none__') return toast('Select an SLA category first', 'error');
    state.categories.filter((c) => c.issue_type === type).forEach((c) => {
      const k = slaKey(c.issue_type, c.name);
      if (v) SLA.rules.set(k, v); else SLA.rules.delete(k);
    });
    SLA.dirty = true; updateSlaMeta(); renderSlaMap();
    toast(`${type}: all ticket types updated. Don't forget to save.`, 'success');
  }
  function slaAddCat() {
    if (SLA.cats.length >= 12) return toast('Maximum 12 SLA categories', 'error');
    SLA.cats.push({ id: `sla_${Date.now().toString(36)}${Math.random().toString(36).slice(2, 6)}`, name: `New SLA ${SLA.cats.length + 1}`, resolution_hours: 48, warn_hours: 8, is_active: true });
    SLA.dirty = true; renderSlaCats(); renderSlaMap(); updateSlaMeta();
    const inputs = document.querySelectorAll('#slaCatBody input[data-field="name"]');
    const last = inputs[inputs.length - 1]; if (last) { last.focus(); last.select(); }
  }
  function slaDelCat(i) {
    const c = SLA.cats[Number(i)]; if (!c) return;
    if (c.id === SLA.defaultId) return toast('The default category cannot be deleted. Choose another default first.', 'error');
    const used = [...SLA.rules.values()].filter((v) => v === c.id).length;
    if (used) return toast(`"${c.name}" is used by ${used} ticket type(s). Change their mapping first.`, 'error');
    SLA.cats.splice(Number(i), 1); SLA.dirty = true; renderSlaCats(); renderSlaMap(); updateSlaMeta();
  }
  function slaReload() {
    if (SLA.dirty && !window.confirm('Unsaved changes will be lost. Reload?')) return;
    loadSlaPolicy(true);
  }

  function slaValidate() {
    if (!SLA.cats.length) return 'Kam se kam ek SLA category chahiye';
    const names = new Set();
    for (const c of SLA.cats) {
      const n = c.name.trim();
      if (n.length < 2 || n.length > 30) return 'SLA name 2–30 characters ka hona chahiye';
      if (names.has(n.toLowerCase())) return `Duplicate SLA name: ${n}`;
      names.add(n.toLowerCase());
      if (!(c.resolution_hours >= 1 && c.resolution_hours <= 8760)) return `${n}: resolution time 1–8760 hours ke beech hona chahiye`;
      if (!(c.warn_hours >= 0 && c.warn_hours < c.resolution_hours)) return `${n}: At-risk window resolution time se chhoti honi chahiye`;
    }
    const def = SLA.cats.find((c) => c.id === SLA.defaultId);
    if (!def || !def.is_active) return 'Ek active default SLA category chuno';
    for (const id of SLA.rules.values()) {
      const c = SLA.cats.find((x) => x.id === id);
      if (!c || !c.is_active) return 'Kisi ticket type par inactive ya missing SLA category lagi hai';
    }
    return null;
  }
  async function saveSlaPolicy(_a, btn) {
    if (!SLA.loaded)  return toast('The policy has not loaded yet', 'error');
    const err = slaValidate(); if (err) return toast(err, 'error');
    const applyOpen = !!($('slaApplyOpen') && $('slaApplyOpen').checked);
    if (applyOpen && !window.confirm('The SLA of all open tickets will be recalculated using the new policy. Continue?')) return;
    const payload = {
      categories: SLA.cats.map((c) => ({ id: c.id, name: c.name.trim(), resolution_hours: c.resolution_hours, warn_hours: c.warn_hours, is_active: c.is_active })),
      rules: [...SLA.rules.entries()].map(([k, id]) => { const [issue_type, ...rest] = k.split('|'); return { issue_type, category: rest.join('|'), sla_id: id }; }),
      default_sla_id: SLA.defaultId,
      apply_to_open_tickets: applyOpen,
    };
    await withBusy('saveSla', btn, 'Saving…', async () => {
      try {
        await api('/api/v2/sla-policy', { method: 'PUT', body: payload });
        toast('SLA policy saved', 'success');
        await loadSlaPolicy(true);
        if (applyOpen) { try { await loadTickets(); renderAfterTicketsChange(); } catch { /* ignore */ } }
      } catch (e) { toast(e.message, 'error'); }
    });
  }

  // ================= ACTION REGISTRY =================
  // ================= MY PROFILE, PHOTO & PASSWORD =================
  const ENFORCE_PW_CHANGE = true;          // true: a user with a temporary password must choose their own after logging in
  const AVATAR_PX = 256;                   // photos are cropped to a square and shrunk to this size in the browser
  const AVATAR_TARGET_CHARS = 110000;

  function avatarTargets() {
    return [$('adminAvatar'), $('engAvatar'), $('userAvatar'), $('engHeroAvatar'), $('profileAvatar'), ...document.querySelectorAll('.sb-av')].filter(Boolean);
  }
  function paintAvatars() {
    const u = state.user; if (!u) return;
    const pic = isSafeLogo(u.avatar_base64) ? u.avatar_base64 : '';
    avatarTargets().forEach((el) => {
      if (el.dataset.st === undefined) el.dataset.st = el.getAttribute('style') || '';
      if (pic) {
        el.setAttribute('style', `${el.dataset.st};background-image:url("${pic}");background-size:cover;background-position:center;color:transparent;`);
        el.textContent = ''; el.dataset.photo = '1';
      } else {
        el.setAttribute('style', el.dataset.st); el.textContent = initial(u.full_name); delete el.dataset.photo;
      }
    });
  }
  function refreshIdentity() {
    const u = state.user; if (!u) return;
    if (u.role === 'admin') setText('adminNameLabel', u.full_name);
    else if (u.role === 'engineer') {
      setText('engNameLabel', u.full_name); setText('engHeroName', u.full_name);
      setText('engHeroRole', u.designation || (u.team ? `${u.team} Engineer` : 'IT Engineer'));
    } else setText('userNameLabel', u.full_name);
    setText('pfHeadName', u.full_name);
    paintAvatars();
  }
  function roleLabel(u) {
    if (u.role === 'admin') return ADMIN_TYPES[u.admin_type] || 'Admin';
    if (u.role === 'engineer') return u.team ? `${u.team} Engineer` : 'Engineer';
    return 'Employee';
  }
  function openProfile(_arg, _el, _e, forced) {
    const u = state.user; if (!u) return;
    $('pfCode').value = u.employee_code; $('pfEmail').value = u.email || ''; $('pfRole').value = roleLabel(u);
    $('pfName').value = u.full_name; $('pfPhone').value = u.phone || ''; $('pfDesignation').value = u.designation || '';
    $('pfDepartment').value = u.department || ''; $('pfLocation').value = u.office_location || '';
    ['pwCurrent', 'pwNew', 'pwConfirm'].forEach((f) => { $(f).value = ''; });
    setText('pfHeadName', u.full_name); setText('pfHeadSub', `${roleLabel(u)} · ${u.employee_code}`);
    const f = !!forced;
    $('pfForcedNote').classList.toggle('hidden', !f); $('pfLogoutBtn').classList.toggle('hidden', !f);
    $('profileModal').classList.toggle('forced', f);
    paintAvatars();
    $('profileModal').classList.remove('hidden');
    if (f) $('pwCurrent').focus();
  }
  async function saveProfile() {
    const body = {
      full_name: $('pfName').value.trim(), phone: $('pfPhone').value.trim(), designation: $('pfDesignation').value.trim(),
      department: $('pfDepartment').value.trim(), office_location: $('pfLocation').value,
    };
    if (!body.full_name) { toast('Full name is required', 'error'); return; }
    if (!/^[0-9+()\-\s.]{0,30}$/.test(body.phone)) { toast('Phone may contain only digits, spaces and + ( ) - .', 'error'); return; }
    await withBusy('saveProfile', $('pfSaveBtn'), 'Saving…', async () => {
      try {
        const res = await api('/api/v2/auth/profile', { method: 'PATCH', body });
        Object.keys(body).forEach((k) => { state.user[k] = str((res.user && res.user[k] != null) ? res.user[k] : body[k]); });
        refreshIdentity();
        setText('pfHeadSub', `${roleLabel(state.user)} · ${state.user.employee_code}`);
        toast('Profile updated', 'success');
      } catch (e) { toast(e.message, 'error'); }
    });
  }
  async function changeMyPassword() {
    const cur = $('pwCurrent').value; const nw = $('pwNew').value; const cf = $('pwConfirm').value;
    if (!cur || !nw || !cf) { toast('Fill in all three password fields', 'error'); return; }
    if (nw.length < 8 || nw.length > 128 || !/[A-Za-z]/.test(nw) || !/[0-9]/.test(nw)) { toast('New password must be 8–128 characters with letters and numbers', 'error'); return; }
    if (nw !== cf) { toast('New password and confirmation do not match', 'error'); return; }
    if (nw === cur) { toast('New password must be different from the current one', 'error'); return; }
    await withBusy('changePw', $('pwSaveBtn'), 'Updating…', async () => {
      try {
        await api('/api/v2/auth/change-password', { method: 'POST', body: { current_password: cur, new_password: nw } });
        ['pwCurrent', 'pwNew', 'pwConfirm'].forEach((f) => { $(f).value = ''; });
        toast('Password updated. Your other sessions were signed out.', 'success');
        if (state.mustChange) { state.mustChange = false; state.user.force_change = false; closeOverlay('profileModal'); }
      } catch (e) { toast(e.message, 'error'); }
    });
  }
  function onAvatarSelected(e) {
    const input = e.target; const file = input.files && input.files[0]; input.value = '';
    if (!file) return;
    if (!LOGO_MIME.includes(file.type)) { toast('Photo must be PNG, JPG, WEBP or GIF', 'error'); return; }
    if (file.size > 5 * 1024 * 1024) { toast('Photo must be smaller than 5 MB', 'error'); return; }
    const reader = new FileReader();
    reader.onload = () => {
      const img = new Image();
      img.onload = () => {
        const c = document.createElement('canvas'); c.width = AVATAR_PX; c.height = AVATAR_PX;
        const ctx = c.getContext('2d'); const side = Math.min(img.width, img.height);
        ctx.fillStyle = '#fff'; ctx.fillRect(0, 0, AVATAR_PX, AVATAR_PX);
        ctx.drawImage(img, (img.width - side) / 2, (img.height - side) / 2, side, side, 0, 0, AVATAR_PX, AVATAR_PX);
        let q = 0.88; let url = c.toDataURL('image/jpeg', q);
        while (url.length > AVATAR_TARGET_CHARS && q > 0.4) { q -= 0.12; url = c.toDataURL('image/jpeg', q); }
        if (!isSafeLogo(url) || url.length > 140000) { toast('Could not process that image', 'error'); return; }
        saveAvatar(url);
      };
      img.onerror = () => toast('That file is not a valid image', 'error');
      img.src = String(reader.result || '');
    };
    reader.onerror = () => toast('Could not read that file', 'error');
    reader.readAsDataURL(file);
  }
  async function saveAvatar(url) {
    await withBusy('avatar', null, '', async () => {
      try {
        await api('/api/v2/auth/avatar', { method: 'PUT', body: { avatar_base64: url } });
        state.user.avatar_base64 = url; paintAvatars(); toast('Profile photo updated', 'success');
      } catch (e) { toast(e.message, 'error'); }
    });
  }
  async function removeAvatar() {
    if (!state.user || !state.user.avatar_base64) { toast('You have no profile photo to remove', 'info'); return; }
    await withBusy('avatar', null, '', async () => {
      try {
        await api('/api/v2/auth/avatar', { method: 'DELETE' });
        state.user.avatar_base64 = ''; paintAvatars(); toast('Profile photo removed', 'success');
      } catch (e) { toast(e.message, 'error'); }
    });
  }
  async function adminResetPassword(code) {
    code = str(code); if (!code) return;
    if (!window.confirm(`Reset the password for ${code}?\n\nA new temporary password will be generated, the user will be signed out everywhere, and must choose a new password at the next login.`)) return;
    try {
      const res = await api(`/api/v2/users/${encodeURIComponent(code)}/reset-password`, { method: 'POST', body: {} });
      setText('resetPwUser', code); setText('resetPwValue', res.temporary_password);
      $('resetPwModal').classList.remove('hidden');
    } catch (e) { toast(e.message, 'error'); }
  }
  async function copyTempPassword() {
    const v = $('resetPwValue').textContent;
    try { await navigator.clipboard.writeText(v); toast('Copied to clipboard', 'success'); }
    catch {
      const r = document.createRange(); r.selectNodeContents($('resetPwValue'));
      const sel = window.getSelection(); sel.removeAllRanges(); sel.addRange(r); toast('Press Ctrl+C to copy', 'info');
    }
  }

  // ================= GLOBAL SEARCH (top bar) =================
  // Looks through tickets (+ users and assets for admins) and shows matches in a dropdown.
  // Enter opens the ticket list filtered by the typed text. Typing a section name ("tickets", "users"...) offers a shortcut.
  const gsState = { usersTried: false, assetsTried: false, timer: null };
  function gsSections() {
    if (!state.user) return [];
    if (state.user.role === 'engineer') {
      return [
        { tab: 'eng-tickets', label: 'My Tickets', words: ['ticket', 'tickets', 'queue'] },
        { tab: 'eng-overdue', label: 'Overdue / SLA', words: ['overdue', 'sla'] },
        { tab: 'eng-performance', label: 'My Performance', words: ['performance', 'stats'] },
      ];
    }
    const all = [
      { tab: 'overview', label: 'Overview', words: ['overview', 'dashboard', 'home'] },
      { tab: 'tickets', label: 'All Tickets', words: ['ticket', 'tickets'] },
      { tab: 'escalations', label: 'Escalations', words: ['escalation', 'escalations'] },
      { tab: 'analytics', label: 'Analytics', words: ['analytics', 'report', 'reports'] },
      { tab: 'workload', label: 'Engineer Workload', words: ['workload', 'engineer', 'engineers'] },
      { tab: 'users', label: 'User Management', words: ['user', 'users'] },
      { tab: 'assets', label: 'Asset Management', words: ['asset', 'assets'] },
      { tab: 'audit', label: 'Audit Logs', words: ['audit', 'log', 'logs'] },
      { tab: 'emails', label: 'Email Log', words: ['email', 'emails', 'mail'] },
      { tab: 'sla', label: 'SLA Policy', words: ['sla', 'policy'] },
      { tab: 'customization', label: 'Customization', words: ['customization', 'settings', 'branding', 'theme'] },
    ];
    return all.filter((s) => Policy.has(ADMIN_TABS[s.tab]));
  }
  function gsPop(inp) {
    const box = inp.closest('.top-search'); let pop = box.querySelector('.gs-pop');
    if (!pop) { pop = document.createElement('div'); pop.className = 'gs-pop hidden'; box.appendChild(pop); }
    return pop;
  }
  function gsClose() { document.querySelectorAll('.gs-pop').forEach((p) => p.classList.add('hidden')); }
  async function gsLoadExtras(inp) {
    if (!state.user || state.user.role !== 'admin') return;
    const jobs = [];
    if (Policy.has('users.manage') && !state.users.length && !gsState.usersTried) {
      gsState.usersTried = true;
      jobs.push(api('/api/v2/users').then((r) => { if (!state.users.length) state.users = arr(r.users || r.items).map(normalizeUser).filter(Boolean); }).catch(() => {}));
    }
    if (Policy.has('assets.manage') && !state.assets.length && !gsState.assetsTried) {
      gsState.assetsTried = true;
      jobs.push(loadAssetsData().catch(() => {}));
    }
    if (jobs.length) { await Promise.all(jobs); if (document.activeElement === inp) gsRender(inp); }
  }
  function gsRender(inp) {
    const pop = gsPop(inp); const q = inp.value.trim().toLowerCase();
    if (!q || !state.user) { pop.classList.add('hidden'); return; }
    const has = (vals) => vals.some((v) => str(v).toLowerCase().includes(q));
    const secs = gsSections().filter((s) => s.words.some((w) => w === q || (q.length >= 2 && w.startsWith(q))) || (q.length >= 3 && s.label.toLowerCase().includes(q))).slice(0, 3);
    const tickets = state.tickets.filter((t) => has([t.id, t.subject, t.category, t.raised_by_name, t.raised_by, t.assigned_to_name, t.department, t.status, t.priority, t.assigned_team]));
    const users = state.user.role === 'admin' ? state.users.filter((u) => has([u.full_name, u.employee_code, u.email, u.department, u.designation])) : [];
    const assets = state.user.role === 'admin' ? state.assets.filter((a) => has([a.asset_code, a.serial_number, a.brand, a.model, a.assigned_user_name, a.assigned_user])) : [];
    let html = '';
    if (secs.length) html += `<div class="gs-group">Go to</div>${secs.map((s) => `<button type="button" class="gs-item" data-action="gsPick" data-arg="tab:${esc(s.tab)}"><span class="gs-ic">➡️</span><span class="gs-t">${esc(s.label)}</span></button>`).join('')}`;
    if (tickets.length) html += `<div class="gs-group">Tickets (${tickets.length})</div>${tickets.slice(0, 6).map((t) => `<button type="button" class="gs-item" data-action="gsPick" data-arg="ticket:${esc(t.id)}"><span class="gs-ic">🎫</span><span class="gs-t"><b>${esc(t.id)}</b> · ${esc(t.subject)}</span><span class="gs-m">${esc(t.status)}</span></button>`).join('')}`;
    if (users.length) html += `<div class="gs-group">Users (${users.length})</div>${users.slice(0, 4).map((u) => `<button type="button" class="gs-item" data-action="gsPick" data-arg="user:${esc(u.employee_code)}"><span class="gs-ic">👤</span><span class="gs-t"><b>${esc(u.full_name)}</b> · ${esc(u.employee_code)}</span><span class="gs-m">${esc(u.role)}</span></button>`).join('')}`;
    if (assets.length) html += `<div class="gs-group">Assets (${assets.length})</div>${assets.slice(0, 4).map((a) => `<button type="button" class="gs-item" data-action="gsPick" data-arg="asset:${esc(a.asset_code)}"><span class="gs-ic">💻</span><span class="gs-t"><b>${esc(a.asset_code)}</b> · ${esc([a.brand, a.model].filter(Boolean).join(' ') || a.asset_type)}</span><span class="gs-m">${esc(a.status)}</span></button>`).join('')}`;
    if (!html) html = `<div class="gs-empty">No match for “${esc(inp.value.trim())}”.<br>Try a ticket ID, subject, name${state.user.role === 'admin' ? ', employee code or asset code' : ''}.</div>`;
    else if (tickets.length) html += '<div class="gs-foot">Press <kbd>Enter</kbd> to filter the full ticket list</div>';
    pop.innerHTML = html; pop.classList.remove('hidden');
    gsLoadExtras(inp);
  }
  function gsGoTab(tab) {
    if (tab.startsWith('eng-')) switchEngTab(tab); else switchAdminTab(tab);
  }
  function gsSubmit(inp) {
    const q = inp.value.trim(); if (!q || !state.user) return;
    const low = q.toLowerCase();
    const sec = gsSections().find((s) => s.words.includes(low));
    if (sec) gsGoTab(sec.tab);
    else if (state.user.role === 'engineer') {
      state.engView = 'all'; $('engTeamFilter').value = ''; $('engSearch').value = q; switchEngTab('eng-tickets'); renderEngTickets();
    } else {
      state.adminView = 'all'; $('adminTeamFilter').value = ''; $('adminPriorityFilter').value = ''; $('adminTicketSearch').value = q; switchAdminTab('tickets');
    }
    inp.value = ''; gsClose(); inp.blur();
  }
  function gsPick(arg) {
    const i = str(arg).indexOf(':'); const kind = str(arg).slice(0, i); const val = str(arg).slice(i + 1);
    document.querySelectorAll('.top-search input').forEach((x) => { x.value = ''; });
    gsClose();
    if (kind === 'tab') gsGoTab(val);
    else if (kind === 'ticket') openTicket(val);
    else if (kind === 'user') {
      ['userRoleFilter', 'userTeamFilter', 'userStatusFilter'].forEach((id) => { if ($(id)) $(id).value = ''; });
      $('userSearch').value = val; switchAdminTab('users');
    } else if (kind === 'asset') {
      ['assetFilterType', 'assetFilterStatus', 'assetFilterBrand'].forEach((id) => { if ($(id)) $(id).value = ''; });
      $('assetSearch').value = val; switchAdminTab('assets');
    }
  }
  function bindGlobalSearch() {
    document.querySelectorAll('.top-search input').forEach((inp) => {
      inp.addEventListener('input', () => { clearTimeout(gsState.timer); gsState.timer = setTimeout(() => gsRender(inp), 120); });
      inp.addEventListener('focus', () => gsRender(inp));
      inp.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') { e.preventDefault(); gsSubmit(inp); }
        else if (e.key === 'Escape') { gsClose(); }
        else if (e.key === 'ArrowDown') { const f = gsPop(inp).querySelector('.gs-item'); if (f) { e.preventDefault(); f.focus(); } }
      });
    });
    document.addEventListener('keydown', (e) => {
      const t = e.target;
      if (e.key === '/' && !(t.closest && t.closest('input, textarea, select, [contenteditable]'))) {
        const vis = [...document.querySelectorAll('.top-search input')].find((i) => i.offsetParent);
        if (vis) { e.preventDefault(); vis.focus(); }
      } else if ((e.key === 'ArrowDown' || e.key === 'ArrowUp') && t.classList && t.classList.contains('gs-item')) {
        const items = [...t.closest('.gs-pop').querySelectorAll('.gs-item')]; const n = items.indexOf(t) + (e.key === 'ArrowDown' ? 1 : -1);
        e.preventDefault();
        if (items[n]) items[n].focus(); else if (n < 0) t.closest('.top-search').querySelector('input').focus();
      }
    });
    document.addEventListener('click', (e) => { if (!e.target.closest || !e.target.closest('.top-search')) gsClose(); });
  }

  const actions = {
    togglePw: (id) => { const el = $(id); if (el) el.type = el.type === 'password' ? 'text' : 'password'; },
    showForgotPassword, backToLogin, logout, toggleTheme,
    showStep, openAssetRequest, submitAssetRequest, openChat, closeChat, minimizeChat, selectAsset, selectIssueType, proceedToForm, submitTicket, closeGreet,
    toggleNotifPanel, markAllRead, openNotif,
    switchEngTab, setEngView, setEngPeriod, refreshTickets,
    switchAdminTab, gotoTickets, setAdminView, setChartType, setPeriod, exportTicketsCsv,
    openTicket, quickSelfAssign, tdAction, tdSubmit, tdCancel: () => { state.tdForm = null; renderTdForm(); }, setTdTab, tdConfirm, tdBackToForm, openStatList, statListPage,
    openUserForm, deactivateUser, reactivateUser,
    openAssetForm, openAssetAction, pickEmployee, toggleAssetHistory, setAssetStatusFilter,
    loadAuditLog: () => loadAuditLog(), showEmailDetails,
    pickFile: (id) => $(id)?.click(),
    openProfile, removeAvatar, adminResetPassword, copyTempPassword, gsPick,
    downloadUserTemplate: () => downloadCsv('users_template.csv', USER_CSV, [['EMP101', 'Jane Doe', 'jane.doe@company.com', 'ChangeMe123', 'user', '', 'Executive', 'Sales', 'EMP050', 'Noida Head Office'], ['ENG101', 'John Smith', 'john.smith@company.com', 'ChangeMe123', 'engineer', 'NOC', 'Network Engineer', 'IT', 'ADMIN', 'Noida Head Office']]),
    downloadAssetTemplate: () => downloadCsv('assets_template.csv', ASSET_CSV, [['AST-0101', 'SN123456', 'Laptop', 'Dell', 'Latitude 5440', 'i5 / 16GB / 512GB SSD']]),
    resetLogoPreview, resetBgPreview, resetCustomization, previewCustomization, saveCustomization,
    exportServer, toggleSelectTicket, selectShown, clearSelected, setAn2Gran, an2Reset,
    slaAddCat, slaDelCat, slaApplyGroup, saveSlaPolicy, slaReload,
    closeOverlay,
  };
  const handlers = {
    onAvatarSelected,
    onOfficeLocationChange, onCategoryChange, updateDescCount, onAssetReqChange,
    renderEngTickets, renderAdminTickets, renderEscalations, renderAnalytics,
    renderUsersTable, renderAssetsTable, renderAuditLog, renderEmailLog, renderEmployeePicker,
    onUserRoleChange, onTdTeamChange, onClsMainChange, onClsSubChange, onClsIssueChange, statListSearch,
    syncColor, onLogoSelected, onBgSelected, onBgOpacityInput, handleBulkAssetUpload, bulkUploadUsers,
    an2Schedule, onAn2Main, onAn2Sub, onAn2Team,
    slaCatChange, slaRuleChange, slaSearch,
  };

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init); else init();
})();
