(() => {
  'use strict';

  const HASH_RE = /^#([A-Za-z0-9_-]+):([A-Za-z0-9_-]+)$/;
  const REF_RE = /(?:#|^)([A-Za-z0-9_-]+):([A-Za-z0-9_-]+)$/;
  const DOMAIN_RE = /^(\*\.)?[a-z0-9_-]+(\.[a-z0-9_-]+)*$/;
  const APP_PLATFORMS = new Set(['ios', 'mac', 'android']);
  const RECOMMENDED_LISTS = ['hagezi-pro', 'hagezi-tif'];
  const ALL_IN_ONE_LISTS = new Set([
    'hagezi-light', 'hagezi-normal', 'hagezi-pro', 'hagezi-pro-plus', 'hagezi-ultimate',
    'oisd-small', 'oisd-big',
  ]);
  const HAGEZI_TIERS = ['hagezi-light', 'hagezi-normal', 'hagezi-pro', 'hagezi-pro-plus', 'hagezi-ultimate'];
  const GAMBLING_TIERS = ['hagezi-gambling-mini', 'hagezi-gambling-medium', 'hagezi-gambling'];
  const LOG_REFRESH_MS = 5000;
  const SAVED_PROFILES_KEY = 'wdns.profiles.v1';
  const MAX_SAVED_PROFILES = 25;

  const $ = (id) => document.getElementById(id);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));
  const cfg = (key) => (state.profile ? state.profile.config[key] : undefined);

  const state = {
    id: null,
    admin: null,
    info: null,
    profile: null,
    linkUrls: Object.create(null),
    pausedUntil: 0,
    logs: [],
    logBusy: false,
    logGen: 0,
    logEtag: null,
    loadGen: 0,
    saveQueues: Object.create(null),
    logKind: 'all',
    ruleKind: 'blocked',
    tab: 'devices',
    platform: 'ios',
    proto: 'doh',
    justCreated: false,
    linkSaved: false,
    timers: {},
    toastTimer: null,
    confirmAction: null,
  };

  function el(tag, text, cls) {
    const node = document.createElement(tag);
    if (text !== undefined) node.textContent = text;
    if (cls) node.className = cls;
    return node;
  }

  function say(node, text, kind = '') {
    node.textContent = text;
    node.hidden = !text;
    node.classList.toggle('error', kind === 'error');
  }

  function toast(text, kind = '') {
    const node = $('toast');
    node.textContent = text;
    node.classList.toggle('error', kind === 'error');
    node.hidden = false;
    clearTimeout(state.toastTimer);
    state.toastTimer = setTimeout(() => { node.hidden = true; }, 3200);
  }

  function clearTimer(key) {
    if (state.timers[key]) {
      clearInterval(state.timers[key]);
      state.timers[key] = null;
    }
  }

  function openConfirm(title, body, okLabel, onConfirm) {
    if (!state.id || !state.profile || state.profile.id !== state.id) return;
    const profileId = state.id;
    const admin = state.admin;
    const gen = state.loadGen;
    $('confirm-title').textContent = title;
    $('confirm-body').textContent = body;
    $('confirm-ok').textContent = okLabel;
    state.confirmAction = () => {
      if (state.id !== profileId || state.loadGen !== gen) return;
      return onConfirm(profileId, admin, gen);
    };
    $('confirm-dialog').showModal();
  }

  function closeConfirm() {
    state.confirmAction = null;
    const dlg = $('confirm-dialog');
    if (dlg && dlg.open) dlg.close();
  }

  async function api(path, { method = 'GET', body, auth = true, token, blob = false } = {}) {
    const headers = {};
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    if (auth) headers.Authorization = `Bearer ${token ?? state.admin}`;
    const res = await fetch(path, {
      method,
      headers,
      cache: 'no-store',
      credentials: 'omit',
      referrerPolicy: 'no-referrer',
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    if (blob && res.ok) return res.blob();
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const err = new Error(data.error || `Request failed (${res.status}).`);
      err.status = res.status;
      throw err;
    }
    return data;
  }

  function cleanDomains(text) {
    const out = [];
    for (const raw of text.split(/\r?\n/)) {
      const line = raw.split('#')[0].trim();
      if (!line || line.startsWith('!')) continue;
      const parts = line.split(/\s+/);
      let host = parts.length > 1 && /^[0-9a-f.:]+$/i.test(parts[0]) ? parts[1] : parts[0];
      host = host.replace(/^\|\|/, '').split(/[\^$\/]/)[0].replace(/\.$/, '').toLowerCase();
      if (host && DOMAIN_RE.test(host)) out.push(host);
    }
    return [...new Set(out)];
  }

  function isIPv4(ip) {
    return /^\d{1,3}(\.\d{1,3}){3}$/.test(ip) && ip.split('.').every((n) => Number(n) <= 255);
  }

  function isIPv6(ip) {
    return ip.includes(':') && /^[0-9a-fA-F:]+$/.test(ip) && ip.length >= 2 && ip.length <= 45;
  }

  function deviceLabel() {
    const node = $('device-name');
    return node ? node.value.trim().toLowerCase().replace(/[^a-z0-9-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 32) : '';
  }

  function deviceHost() {
    const d = deviceLabel();
    return `${d ? `${d}-` : ''}${state.id}.${state.info.dns_host}`;
  }

  function excludeList() {
    const node = $('exclude-wifi');
    return node ? node.value.split(',').map((s) => s.trim()).filter(Boolean).join(',') : '';
  }

  async function downloadMobileConfig() {
    const id = state.id;
    const device = deviceLabel();
    try {
      const blob = await api(`/api/profiles/${id}/apple.mobileconfig`, {
        method: 'POST', blob: true,
        body: { proto: state.proto, device, exclude_wifi: excludeList() },
      });
      if (state.id === id) download(`wdns-${id}${device ? '-' + device : ''}.mobileconfig`, blob);
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  async function checkConnection() {
    const elStatus = $('conn-status');
    elStatus.textContent = 'Checking…';
    const bytes = new Uint8Array(8);
    crypto.getRandomValues(bytes);
    const nonce = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 4000);
    const t0 = performance.now();
    await fetch(`https://c-${nonce}.${state.info.dns_host}/`, { mode: 'no-cors', cache: 'no-store', signal: ctrl.signal }).catch(() => {});
    const ms = Math.round(performance.now() - t0);
    clearTimeout(timer);
    try {
      const res = await api(`/api/profiles/${state.id}/check?nonce=${nonce}`);
      if (res.same_profile) {
        elStatus.textContent = `Connected to this profile (${res.transport}${res.device ? ', ' + res.device : ''}, ${ms} ms)`;
      } else if (res.connected) {
        elStatus.textContent = 'Connected to a different wDNS Everywhere profile';
      } else {
        elStatus.textContent = 'Not using this profile on this device (if the wDNS app is on without Work with VPNs, it may be handling DNS instead)';
      }
    } catch (err) {
      elStatus.textContent = err.message || 'Could not check connection.';
    }
  }

  function secondsUntilTomorrow6am() {
    const now = new Date();
    const t = new Date(now);
    t.setDate(t.getDate() + 1);
    t.setHours(6, 0, 0, 0);
    return Math.min(86400, Math.round((t - now) / 1000));
  }

  function fmtLeft(sec) {
    const s = Math.max(0, Math.ceil(sec));
    const h = Math.floor(s / 3600);
    const m = String(Math.floor((s % 3600) / 60)).padStart(2, '0');
    const r = String(s % 60).padStart(2, '0');
    return h ? `${h}:${m}:${r}` : `${m}:${r}`;
  }

  function ago(ts) {
    const s = Math.max(0, Date.now() / 1000 - ts);
    if (s < 60) return `${Math.floor(s)}s ago`;
    if (s < 3600) return `${Math.floor(s / 60)}m ago`;
    if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
    return `${Math.floor(s / 86400)}d ago`;
  }

  function fmtCount(n) {
    if (n >= 999_500) return `${(n / 1_000_000).toFixed(1).replace(/\.0$/, '')}M`;
    if (n >= 1_000) return `${Math.round(n / 1_000)}k`;
    return String(n);
  }

  function download(name, text) {
    const url = URL.createObjectURL(text instanceof Blob ? text : new Blob([text], { type: 'text/plain' }));
    const a = el('a');
    a.href = url;
    a.download = name;
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function rowItem(text, btnLabel, onClick, detail) {
    const li = el('li', undefined, btnLabel ? 'row-item' : 'row-item muted');
    const main = el('div', undefined, 'row-main');
    main.append(el('span', text, detail ? 'row-title' : undefined));
    if (detail) main.append(el('span', detail, 'row-detail'));
    li.append(main);
    if (btnLabel) {
      const b = el('button', btnLabel);
      b.type = 'button';
      b.addEventListener('click', onClick);
      li.append(b);
    }
    return li;
  }

  // ---------- browser-saved profiles ----------

  function loadSavedProfiles() {
    try {
      const raw = localStorage.getItem(SAVED_PROFILES_KEY);
      const list = raw ? JSON.parse(raw) : [];
      if (!Array.isArray(list)) return [];
      return list.filter((p) => p && typeof p.id === 'string' && typeof p.admin === 'string');
    } catch {
      return [];
    }
  }

  function writeSavedProfiles(list) {
    try {
      localStorage.setItem(SAVED_PROFILES_KEY, JSON.stringify(list.slice(0, MAX_SAVED_PROFILES)));
    } catch {}
  }

  function rememberProfile(id, admin, name) {
    if (!id || !admin) return;
    const list = loadSavedProfiles();
    const cleanName = typeof name === 'string' ? name.trim() : '';
    const existing = list.find((p) => p.id === id);
    if (existing) {
      existing.admin = admin;
      existing.name = cleanName;
    } else {
      list.push({ id, admin, name: cleanName });
    }
    writeSavedProfiles(list);
    renderProfileSwitcher();
  }

  function forgetProfile(id) {
    const list = loadSavedProfiles().filter((p) => p.id !== id);
    writeSavedProfiles(list);
    renderSavedProfiles();
    renderProfileSwitcher();
  }

  function openSavedProfile(p) {
    const sw = $('profile-switcher');
    if (sw) sw.open = false;
    state.justCreated = false;
    location.hash = `${p.id}:${p.admin}`;
  }

  function renderSavedProfiles() {
    const section = $('saved-profiles-section');
    const box = $('saved-profiles-list');
    if (!section || !box) return;
    const list = loadSavedProfiles();
    section.hidden = list.length === 0;
    box.replaceChildren(...list.map((p) => {
      const li = el('li', undefined, 'row-item');
      const main = el('div', undefined, 'row-main');
      main.append(el('span', p.name || 'Unnamed Profile', 'row-title'));
      main.append(el('span', p.id, 'row-detail mono'));
      const actions = el('div', undefined, 'row-actions');
      const openBtn = el('button', 'Open');
      openBtn.type = 'button';
      openBtn.addEventListener('click', () => openSavedProfile(p));
      const forgetBtn = el('button', 'Forget');
      forgetBtn.type = 'button';
      forgetBtn.addEventListener('click', () => {
        forgetProfile(p.id);
        toast('Removed from this browser.');
      });
      actions.append(openBtn, forgetBtn);
      li.append(main, actions);
      return li;
    }));
  }

  function renderProfileSwitcher() {
    const menu = $('profile-menu');
    const label = $('profile-switcher-label');
    if (!menu || !label) return;
    const list = loadSavedProfiles();
    label.textContent = list.length > 1 ? `Profiles (${list.length})` : 'Profiles';
    const items = list.map((p) => {
      const btn = el('button');
      btn.type = 'button';
      if (p.id === state.id) btn.className = 'is-current';
      btn.append(el('span', p.name || 'Unnamed Profile', 'profile-menu-name'));
      btn.append(el('span', p.id, 'profile-menu-id'));
      btn.addEventListener('click', () => {
        if (p.id === state.id) {
          $('profile-switcher').open = false;
          return;
        }
        openSavedProfile(p);
      });
      return btn;
    });
    if (items.length) items.push(el('div', undefined, 'menu-sep'));
    const addBtn = el('button', '+ New Profile');
    addBtn.type = 'button';
    addBtn.addEventListener('click', () => {
      $('profile-switcher').open = false;
      leave();
      const target = !$('invite-field').hidden ? $('invite-code') : $('create-btn');
      if (target) target.focus();
    });
    const openLinkBtn = el('button', 'Open Saved Link…');
    openLinkBtn.type = 'button';
    openLinkBtn.addEventListener('click', () => {
      $('profile-switcher').open = false;
      leave();
      $('open-card').hidden = false;
      $('open-input').focus();
    });
    items.push(addBtn, openLinkBtn);
    menu.replaceChildren(...items);
  }

  // ---------- routing ----------

  function route() {
    for (const key of Object.keys(state.timers)) clearTimer(key);
    closeConfirm();
    state.loadGen += 1;
    state.logGen += 1;
    state.logs = [];
    state.logBusy = false;
    state.logEtag = null;
    state.pausedUntil = 0;
    state.linkSaved = false;
    const m = location.hash.match(HASH_RE);
    if (!m) {
      showLanding();
      return;
    }
    state.id = m[1];
    state.admin = m[2];
    state.profile = null;
    showDashboard();
  }

  function renderVersion() {
    const node = $('portal-version');
    if (!node || !state.info?.version) return;
    node.replaceChildren(`wDNS Everywhere v${state.info.version}`);
    if (state.info.commit) {
      const link = el('a', state.info.commit);
      link.href = `https://github.com/0xCUB3/wDNS/commit/${state.info.commit}`;
      link.target = '_blank';
      link.rel = 'noopener';
      node.append(' (', link, ')');
    }
  }

  function showLanding() {
    closeConfirm();
    state.loadGen += 1;
    state.logGen += 1;
    state.id = null;
    state.admin = null;
    state.profile = null;
    state.logs = [];
    state.logBusy = false;
    state.logEtag = null;
    state.pausedUntil = 0;
    state.linkSaved = false;
    $('dashboard').hidden = true;
    $('landing').hidden = false;
    renderSavedProfiles();
    const gen = state.loadGen;
    $('create-btn').disabled = true;
    api('/api/info', { auth: false }).then((info) => {
      if (state.loadGen !== gen) return;
      state.info = info;
      renderVersion();
      $('invite-field').hidden = $('invite-code').disabled = !info.invite_required;
      $('create-btn').disabled = false;
    }).catch((err) => {
      if (state.loadGen === gen) say($('create-error'), err.message, 'error');
    });
    document.title = 'wDNS Everywhere';
  }

  function leave(message) {
    history.replaceState(null, '', location.pathname + location.search);
    route();
    if (message) say($('landing-flash'), message);
  }

  async function showDashboard() {
    const gen = state.loadGen;
    const profileId = state.id;
    $('landing').hidden = true;
    $('dashboard').hidden = false;
    renderProfileSwitcher();
    say($('landing-flash'), '');
    say($('dash-error'), '');
    $('bookmark-note').hidden = !(state.justCreated && !state.linkSaved);
    document.title = 'wDNS Everywhere';
    setTab(state.tab);
    try {
      if (!state.info) state.info = await api('/api/info', { auth: false });
      if (gen !== state.loadGen || state.id !== profileId) return;
      renderVersion();
      buildCatalog();
      await loadProfile();
    } catch (err) {
      if (gen !== state.loadGen || state.id !== profileId) return;
      if (err.status === 403) return say($('dash-error'), err.message, 'error');
      const badRef = [401, 404].includes(err.status);
      say($('dash-error'), badRef
        ? 'This bookmark link does not open a profile. Check the link or create a new profile.'
        : 'Could not reach wDNS Everywhere. Reload to try again.', 'error');
    }
  }

  async function loadProfile() {
    const gen = state.loadGen;
    const profileId = state.id;
    const admin = state.admin;
    if (!profileId) return;
    const startSeq = state.saveQueues[profileId]?.saveSeq || 0;
    const hadPending = (state.saveQueues[profileId]?.pending || 0) > 0;
    const p = await api(`/api/profiles/${profileId}`, { token: admin });
    if (gen !== state.loadGen || state.id !== profileId) return;
    const queue = state.saveQueues[profileId];
    const hasNewerSave = hadPending || (queue && (queue.pending > 0 || queue.saveSeq !== startSeq));
    if (hasNewerSave && queue.config) {
      p.config = JSON.parse(JSON.stringify(queue.config));
    } else {
      state.saveQueues[profileId] = {
        chain: queue ? queue.chain : Promise.resolve(),
        config: JSON.parse(JSON.stringify(p.config)),
        pending: queue ? queue.pending : 0,
        saveSeq: queue ? queue.saveSeq : 0,
      };
    }
    state.profile = p;
    const pu = p.paused_until ?? p.config.paused_until;
    if (pu !== undefined) state.pausedUntil = Number(pu) || 0;
    renderAll();
    if (state.tab === 'activity' && p.config.log_enabled) loadLogs();
  }

  async function mutate(fn, message) {
    if (!state.id || !state.profile || state.profile.id !== state.id) return;
    const profileId = state.id;
    const admin = state.admin;
    const gen = state.loadGen;
    try {
      await fn(profileId, admin, gen);
      if (state.id === profileId && state.loadGen === gen) {
        if (message) toast(message);
        await loadProfile();
      }
    } catch (err) {
      if (state.id === profileId && state.loadGen === gen) toast(err.message, 'error');
    }
  }

  function save(patchOrFn, message = 'Saved.', onError = (m) => toast(m, 'error')) {
    const profileId = state.id;
    const admin = state.admin;
    if (!profileId || !state.profile || state.profile.id !== profileId) return Promise.resolve(null);
    let queue = state.saveQueues[profileId];
    if (!queue) {
      queue = { chain: Promise.resolve(), config: JSON.parse(JSON.stringify(state.profile.config)), pending: 0, saveSeq: 0 };
      state.saveQueues[profileId] = queue;
    } else if (!queue.config) {
      queue.config = JSON.parse(JSON.stringify(state.profile.config));
    }
    queue.pending += 1;
    queue.saveSeq += 1;
    const run = queue.chain.then(async () => {
      try {
        const base = queue.config || (state.id === profileId && state.profile ? state.profile.config : null);
        if (!base) return null;
        const patch = typeof patchOrFn === 'function' ? patchOrFn(base) : patchOrFn;
        if (!patch || !Object.keys(patch).length) return null;
        const r = await api(`/api/profiles/${profileId}`, { method: 'PATCH', body: patch, token: admin });
        queue.config = JSON.parse(JSON.stringify(r.config));
        if (state.id === profileId && state.profile) {
          state.profile.config = r.config;
          if (r.custom_list_statuses) state.profile.custom_list_statuses = r.custom_list_statuses;
          renderAll();
          toast(message);
        }
        return r;
      } catch (err) {
        if (state.id === profileId) {
          onError(err.message);
          renderAll();
        }
        return null;
      } finally {
        queue.pending = Math.max(0, queue.pending - 1);
      }
    });
    queue.chain = run.catch(() => null);
    return run;
  }

  // ---------- rendering ----------

  function renderAll() {
    if (!state.profile || !state.info) return;
    const name = cfg('name') || '';
    rememberProfile(state.id, state.admin, name);
    document.title = name ? `${name} · wDNS Everywhere` : 'wDNS Everywhere';
    $('profile-badge').textContent = state.id;
    const linked = (state.profile.linked_ips || []).length;
    $('profile-meta').textContent = linked
      ? `${linked} ${linked === 1 ? 'network' : 'networks'} linked`
      : 'No networks linked yet';

    renderState();
    $('keep-relay-warn').hidden = !!cfg('keep_apple_relay');
    const q = Number(state.profile.stats?.queries ?? 0);
    const b = Number(state.profile.stats?.blocked ?? 0);
    $('stat-queries').textContent = q.toLocaleString();
    $('stat-blocked').textContent = b.toLocaleString();
    $('stat-rate').textContent = q > 0 ? `${Math.round((b / q) * 100)}%` : '0%';
    const since = Number(state.profile.stats?.since ?? 0);
    const sinceEl = $('stat-since');
    if (sinceEl) {
      if (since > 0) {
        const formatted = new Date(since * 1000).toLocaleString(undefined, {
          month: 'short',
          day: 'numeric',
          year: 'numeric',
          hour: 'numeric',
          minute: '2-digit',
        });
        sinceEl.textContent = `Since ${formatted}`;
        sinceEl.hidden = false;
      } else {
        sinceEl.hidden = true;
      }
    }

    renderSetup();
    renderLists();
    renderRules();
    renderLog();
    syncConfigControls();
  }

  function syncConfigControls() {
    for (const node of $$('[data-config]')) {
      const v = cfg(node.dataset.config);
      if (node.type === 'checkbox') node.checked = !!v;
      else if (document.activeElement !== node) node.value = v ?? '';
    }
  }

  function renderState() {
    const enabled = !!cfg('enabled');
    const now = Date.now() / 1000;
    const paused = enabled && state.pausedUntil > now;
    const hasBlocking = (cfg('selected_lists') || []).length > 0
      || (cfg('custom_lists') || []).length > 0
      || (cfg('blocked') || []).length > 0;
    const waiting = enabled && !paused && !Number(state.profile.stats?.queries ?? 0);
    $('state-card').dataset.state = !enabled ? 'off' : paused ? 'paused' : !hasBlocking ? 'paused' : 'on';
    $('state-text').textContent = !enabled ? 'Off' : paused ? 'Paused' : !hasBlocking ? 'No Lists On' : waiting ? 'Ready' : 'Protected';
    $('state-sub').textContent = !enabled ? 'Filtering is off for this profile.'
      : paused ? `Resumes in ${fmtLeft(state.pausedUntil - now)}`
      : !hasBlocking ? 'Turn on a block list in Filters.'
      : waiting ? 'Set up a device below.' : 'Blocking ads and trackers for linked devices.';
    $('hero-turn-on').hidden = enabled;
    $('pause-menu').hidden = !enabled || paused;
    $('resume').hidden = !paused;
    syncPauseTimer();
  }

  function syncPauseTimer() {
    const running = state.pausedUntil > Date.now() / 1000;
    if (running && !state.timers.pause) {
      state.timers.pause = setInterval(() => {
        if (state.pausedUntil <= Date.now() / 1000) {
          clearTimer('pause');
          state.pausedUntil = 0;
          renderState();
          loadProfile().catch(() => {});
        } else {
          renderState();
        }
      }, 1000);
    }
    if (!running) clearTimer('pause');
  }

  function renderSetup() {
    const p = state.profile;
    $('client-ip').textContent = p.client_ip || 'Not detected';
    const linked = p.linked_ips || [];
    $('linked-ips').replaceChildren(...(linked.length
      ? linked.map((ip) => rowItem(ip, 'Remove', () => mutate(
        (profileId, admin) => api(`/api/profiles/${profileId}/link-ip`, { method: 'DELETE', body: { ip }, token: admin }),
        'Removed.',
      )))
      : [rowItem('No linked networks yet.')]));
    renderFields();
    applyPlatform();
  }

  function renderFields() {
    if (!state.profile || !state.info) return;
    const e = state.profile.endpoints;
    const d = deviceLabel();
    const host = deviceHost();
    const doh = d ? `${e.doh}/${d}` : e.doh;
    const linkUrl = state.linkUrls[state.id] || e.link_url || '';
    const ipv4 = state.info.ipv4 || 'Not configured';
    const ipv6 = state.info.ipv6 || '';
    const fields = {
      ipv4,
      ipv6,
      doh,
      host,
      linkUrl: linkUrl || 'Click "Reset Refresh Link" below to generate one.',
      curl: linkUrl ? `curl -fsS "${linkUrl}"` : 'Generate a refresh link first.',
      linux: state.info.ipv4
        ? `[Resolve]\nDNS=${state.info.ipv4}#${host}\nDNSOverTLS=yes`
        : `[Resolve]\nDNS=${host}\nDNSOverTLS=yes`,
    };
    for (const node of $$('[data-field]')) {
      const key = node.dataset.field;
      node.textContent = fields[key] ?? '';
      if (key === 'linkUrl' || key === 'curl') node.classList.toggle('is-placeholder', !linkUrl);
    }
    for (const btn of $$('[data-copy="linkUrl"], [data-copy="curl"]')) btn.hidden = !linkUrl;
  }

  function applyPlatform() {
    const p = state.platform;
    for (const pill of $$('[data-platform]')) {
      pill.setAttribute('aria-pressed', String(pill.dataset.platform === p));
    }
    $('app-tip').hidden = !APP_PLATFORMS.has(p);
    for (const node of $$('[data-panel]')) {
      const platformMatch = node.dataset.panel.split(' ').includes(p);
      const optionalOk = node.dataset.optional !== 'ipv6' || !!state.info?.ipv6;
      node.hidden = !(platformMatch && optionalOk);
    }
    for (const b of $$('[data-proto]')) {
      b.setAttribute('aria-pressed', String(b.dataset.proto === state.proto));
    }
  }

  function buildCatalog() {
    const box = $('catalog');
    if (box.childElementCount) return;
    for (const entry of state.info.catalog) {
      const li = el('li', undefined, 'list-item');
      const label = el('label', undefined, 'check');
      const cb = el('input');
      cb.type = 'checkbox';
      cb.setAttribute('switch', '');
      cb.dataset.list = entry.id;
      const text = el('span');
      text.append(el('span', entry.name, 'list-name'));
      if (entry.recommended) {
        const mark = el('span', '✓', 'rec-check');
        mark.title = 'Recommended';
        text.append(mark);
      }
      if (entry.description) {
        text.append(el('span', entry.description, 'list-desc'));
      }
      const meta = el('span', undefined, 'list-meta');
      const count = Number(entry.domains) > 0 ? `${fmtCount(Number(entry.domains))} domains · ` : '';
      meta.append(`${entry.flavor} · ${count}`);
      const link = el('a', entry.maintainer);
      link.href = entry.homepage;
      link.target = '_blank';
      link.rel = 'noopener';
      meta.append(link, ` · ${entry.license}`);
      text.append(meta);
      label.append(cb, text);
      li.append(label);
      box.append(li);
    }
    box.addEventListener('change', (e) => {
      const id = e.target.dataset.list;
      if (!id) return;
      const checked = e.target.checked;
      save((c) => {
        const cur = c.selected_lists || [];
        const next = checked ? [...new Set([...cur, id])] : cur.filter((x) => x !== id);
        return { selected_lists: next };
      }, 'Lists saved.');
    });
  }

  function customListHost(url) {
    try { return new URL(url).host || url; } catch { return url; }
  }

  function listLabel(id) {
    const custom = (cfg('custom_lists') || []).find((c) => c.id === id);
    return custom ? customListHost(custom.url) : id;
  }

  function catalogName(id) {
    const entry = (state.info?.catalog || []).find((c) => c.id === id);
    return entry ? entry.name : id;
  }

  function joinNames(names) {
    if (names.length <= 2) return names.join(' and ');
    return `${names.slice(0, -1).join(', ')}, and ${names[names.length - 1]}`;
  }

  function overlapWarnings(on) {
    const notes = [];
    const allInOne = [...on].filter((id) => ALL_IN_ONE_LISTS.has(id));
    if (allInOne.length >= 2) {
      notes.push(`${joinNames(allInOne.map(catalogName))} overlap (all-in-one lists; one is usually enough).`);
    }
    const gambling = GAMBLING_TIERS.filter((id) => on.has(id));
    if (gambling.length >= 2) {
      notes.push(`${joinNames(gambling.map(catalogName))} overlap (pick one tier).`);
    }
    const topTier = [...HAGEZI_TIERS].reverse().find((id) => on.has(id));
    if (on.has('hagezi-fake')) {
      if (topTier && topTier !== 'hagezi-light') {
        notes.push(`${catalogName('hagezi-fake')} is already included in ${catalogName(topTier)}.`);
      } else if (on.has('hagezi-tif')) {
        notes.push(`${catalogName('hagezi-fake')} is already included in ${catalogName('hagezi-tif')}.`);
      }
    }
    if (on.has('hagezi-popupads') && ['hagezi-pro', 'hagezi-pro-plus', 'hagezi-ultimate'].includes(topTier)) {
      notes.push(`${catalogName('hagezi-popupads')} is already included in ${catalogName(topTier)}.`);
    }
    if (on.has('hagezi-native-apple') && topTier === 'hagezi-ultimate') {
      notes.push(`${catalogName('hagezi-native-apple')} is already included in ${catalogName('hagezi-ultimate')}.`);
    }
    return notes.join(' ');
  }

  function renderLists() {
    const selected = cfg('selected_lists') || [];
    const on = new Set(selected);
    for (const cb of $$('input[data-list]', $('catalog'))) cb.checked = on.has(cb.dataset.list);
    $('use-recommended').hidden = selected.length === RECOMMENDED_LISTS.length && RECOMMENDED_LISTS.every((id) => on.has(id));
    const overlap = overlapWarnings(on);
    $('list-overlap').textContent = overlap;
    $('list-overlap').hidden = !overlap;

    const custom = cfg('custom_lists') || [];
    const statuses = state.profile.custom_list_statuses || {};
    $('custom-list-count').textContent = String(custom.length);
    const ul = $('custom-list-rows');
    if (!custom.length) {
      ul.replaceChildren(rowItem('No custom lists yet.'));
      return;
    }
    ul.replaceChildren(...custom.map((item) => {
      const st = statuses[item.id];
      const parts = [item.url];
      if (st) {
        parts.push(`${Number(st.domains || 0).toLocaleString()} domains`);
        if (st.updated_at) parts.push(`updated ${ago(st.updated_at)}`);
        if (st.error) parts.push(`refresh failed: ${st.error}`);
      } else {
        parts.push('loading…');
      }
      return rowItem(customListHost(item.url), 'Remove', () => save(
        (c) => ({ custom_lists: (c.custom_lists || []).filter((x) => x.id !== item.id) }),
        'Custom list removed.',
      ), parts.join(' · '));
    }));
  }

  function renderRules() {
    const blocked = cfg('blocked') || [];
    const allowed = cfg('allowed') || [];
    $('block-count').textContent = String(blocked.length);
    $('allow-count').textContent = String(allowed.length);
    for (const btn of $$('[data-export]')) {
      btn.disabled = !(cfg(btn.dataset.export) || []).length;
    }

    for (const b of $$('[data-rule-kind]')) {
      b.setAttribute('aria-pressed', String(b.dataset.ruleKind === state.ruleKind));
    }
    const isBlock = state.ruleKind === 'blocked';
    $('rule-add').textContent = isBlock ? 'Add to Blocked' : 'Add to Allowed';
    $('rule-hint').textContent = isBlock
      ? 'Accepts domains, hosts lines, or adblock lines.'
      : 'Allowed domains are never blocked, even if a list matches them.';

    const items = isBlock ? blocked : allowed;
    const ruleKey = state.ruleKind;
    $('rule-list').replaceChildren(...(items.length
      ? items.map((d) => rowItem(d, 'Remove', () => save(
        (c) => ({ [ruleKey]: (c[ruleKey] || []).filter((x) => x !== d) }),
        'Removed.',
      )))
      : [rowItem(isBlock ? 'No blocked domains yet.' : 'No allowed domains yet.')]));

    const rewrites = cfg('rewrites') || [];
    $('rewrite-rows').replaceChildren(...(rewrites.length
      ? rewrites.map((r) => rowItem(`${r.name} → ${r.address}`, 'Remove', () => save(
        (c) => ({ rewrites: (c.rewrites || []).filter((x) => !(x.name === r.name && x.address === r.address)) }),
        'Removed.',
      )))
      : [rowItem('No network names yet.')]));
  }

  function renderLog() {
    const on = !!cfg('log_enabled');
    $('log-on').hidden = !on;
    $('log-off').hidden = on;
    if (on) renderLogRows();
    syncLogTimer();
  }

  function renderLogRows() {
    for (const b of $$('[data-log-kind]')) {
      b.setAttribute('aria-pressed', String(b.dataset.logKind === state.logKind));
    }
    const q = $('log-filter').value.trim().toLowerCase();
    const rows = state.logs.filter((e) => {
      if (state.logKind === 'blocked' && e.action !== 'blocked') return false;
      if (!q) return true;
      return [e.domain, e.reason, e.device || '', ...(e.lists || [])].join(' ').toLowerCase().includes(q);
    });
    const empty = $('log-empty');
    empty.textContent = state.logs.length ? 'No entries match this filter.' : 'No lookups recorded yet.';
    empty.hidden = rows.length > 0;
    $('log-rows').replaceChildren(...rows.map(logRow));
  }

  function formatReason(reason, lists) {
    const names = (lists || []).map(listLabel).join(', ');
    switch (reason) {
      case 'list': return names || 'Block list';
      case 'list-allow': return names ? `Allowed by ${names}` : 'List allow';
      case 'cname': return names ? `Hidden tracker (${names})` : 'Hidden tracker';
      case 'user-block': return 'Your block rule';
      case 'user-allow': return 'Your allow rule';
      case 'rewrite': return 'Network name';
      case 'self-test': return 'Self-test';
      case 'rebinding': return 'Rebinding protection';
      case 'bypass-firefox': return 'Firefox DoH bypass';
      case 'bypass-doh': return 'Encrypted DNS bypass';
      case 'exception': return 'Apple exception';
      case 'paused': return 'Paused';
      case 'disabled': return 'Filtering off';
      case 'default': return 'Allowed';
      default: return names ? `${reason} (${names})` : reason;
    }
  }

  function logRow(entry) {
    const blocked = entry.action === 'blocked';
    const li = el('li', undefined, 'row-item');
    const main = el('div', undefined, 'row-main');
    main.append(el('span', entry.domain, 'row-title mono'));
    const detail = el('span', undefined, 'row-detail');
    detail.append(el('span', blocked ? 'Blocked' : 'Allowed', blocked ? 'tag-blocked' : 'tag-allowed'));
    const bits = [formatReason(entry.reason, entry.lists), entry.device || null, entry.qtype, ago(entry.ts)].filter(Boolean);
    detail.append(` · ${bits.join(' · ')}`);
    main.append(detail);
    const btn = el('button', blocked ? 'Allow' : 'Block');
    btn.type = 'button';
    btn.addEventListener('click', () => flipRule(entry));
    li.append(main, btn);
    return li;
  }

  function flipRule(entry) {
    const d = entry.domain;
    const toAllow = entry.action === 'blocked';
    return save((c) => {
      const block = c.blocked || [];
      const allow = c.allowed || [];
      return toAllow
        ? { allowed: [...new Set([...allow, d])], blocked: block.filter((x) => x !== d) }
        : { blocked: [...new Set([...block, d])], allowed: allow.filter((x) => x !== d) };
    }, toAllow ? `Allowed ${d}.` : `Blocked ${d}.`);
  }

  async function loadLogs() {
    if (state.logBusy || !state.id) return;
    const gen = state.logGen;
    const profileId = state.id;
    const admin = state.admin;
    state.logBusy = true;
    try {
      const headers = { Authorization: `Bearer ${admin}` };
      if (state.logEtag) headers['If-None-Match'] = state.logEtag;
      const res = await fetch(`/api/profiles/${profileId}/logs`, {
        method: 'GET',
        headers,
        cache: 'no-store',
        credentials: 'omit',
        referrerPolicy: 'no-referrer',
      });
      if (gen !== state.logGen || state.id !== profileId) return;
      if (res.status === 304) {
        say($('log-status'), '');
        return;
      }
      const r = await res.json().catch(() => ({}));
      if (gen !== state.logGen || state.id !== profileId) return;
      if (!res.ok) throw new Error(r.error || `Request failed (${res.status}).`);
      state.logEtag = res.headers?.get ? res.headers.get('etag') : null;
      state.logs = r.entries || [];
      say($('log-status'), '');
      renderLogRows();
    } catch (err) {
      if (gen === state.logGen && state.id === profileId) say($('log-status'), err.message, 'error');
    } finally {
      if (gen === state.logGen) state.logBusy = false;
    }
  }

  function syncLogTimer() {
    const want = state.tab === 'activity' && !!cfg('log_enabled') && document.visibilityState === 'visible';
    if (want && !state.timers.log) state.timers.log = setInterval(loadLogs, LOG_REFRESH_MS);
    if (!want) clearTimer('log');
  }

  function setTab(name) {
    state.tab = name;
    for (const t of $$('[role="tab"]')) {
      const on = t.dataset.tab === name;
      t.setAttribute('aria-selected', String(on));
      t.tabIndex = on ? 0 : -1;
    }
    for (const p of $$('[data-tabpanel]')) p.hidden = p.dataset.tabpanel !== name;
    if (name === 'activity' && cfg('log_enabled')) loadLogs();
    syncLogTimer();
  }

  async function pause(seconds) {
    $('pause-menu').open = false;
    if (!state.id || !state.profile || state.profile.id !== state.id) return;
    const profileId = state.id;
    const admin = state.admin;
    const gen = state.loadGen;
    try {
      const r = await api(`/api/profiles/${profileId}/pause`, { method: 'POST', body: { seconds }, token: admin });
      if (state.id !== profileId || state.loadGen !== gen) return;
      state.pausedUntil = Number(r.paused_until) || 0;
      renderState();
      toast(seconds ? 'Filtering paused.' : 'Filtering resumed.');
    } catch (err) {
      if (state.id === profileId && state.loadGen === gen) toast(err.message, 'error');
    }
  }

  function downloadBackup() {
    if (!state.profile || !state.info) return;
    const e = state.profile.endpoints;
    const lists = cfg('selected_lists') || [];
    const blocked = cfg('blocked') || [];
    const allowed = cfg('allowed') || [];
    const rewrites = cfg('rewrites') || [];
    const lines = [
      'wDNS Everywhere Profile Backup',
      `Profile ID: ${state.id}`,
      `Bookmark Link: ${location.href}`,
      `DoH URL: ${e.doh}`,
      `DoT Hostname: ${e.dot}`,
      '',
      `Selected Lists (${lists.length}):`,
      ...(lists.length ? lists : ['(none)']),
      '',
      `Blocked Domains (${blocked.length}):`,
      ...(blocked.length ? blocked : ['(none)']),
      '',
      `Allowed Domains (${allowed.length}):`,
      ...(allowed.length ? allowed : ['(none)']),
      '',
      `Rewrites (${rewrites.length}):`,
      ...(rewrites.length ? rewrites.map((r) => `${r.name} -> ${r.address}`) : ['(none)']),
    ];
    download(`wdns-everywhere-${state.id}.txt`, `${lines.join('\n')}\n`);
    toast('Backup saved.');
  }

  function exportList(key, format) {
    const list = cfg(key) || [];
    if (!list.length) {
      toast(`No custom ${key} rules to export yet.`);
      return;
    }
    const body = format === 'hosts' ? list.map((d) => `0.0.0.0 ${d}`).join('\n') : list.join('\n');
    download(`wdns-${key}-${format}.txt`, `${body}\n`);
  }

  async function copyField(btn) {
    const src = btn.closest('.copy-well')?.querySelector('[data-field]');
    if (!src) return;
    try {
      await navigator.clipboard.writeText(src.textContent);
      btn.textContent = 'Copied';
      setTimeout(() => { btn.textContent = 'Copy'; }, 1500);
    } catch {
      toast('Copy failed. Select the text and copy it.', 'error');
    }
  }

  async function copyBookmark() {
    try {
      await navigator.clipboard.writeText(location.href);
      state.linkSaved = true;
      $('bookmark-note').hidden = true;
      toast('Bookmark link copied.');
    } catch {
      toast('Copy failed. Bookmark this page from your browser menu.', 'error');
    }
  }

  // ---------- wiring ----------

  $('create-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    if ($('create-btn').disabled) return;
    const btn = $('create-btn');
    btn.disabled = true;
    say($('create-error'), '');
    try {
      const body = state.info.invite_required ? { invite_code: $('invite-code').value.trim() } : {};
      const r = await api('/api/profiles', { method: 'POST', body, auth: false });
      $('invite-code').value = '';
      state.justCreated = true;
      state.linkSaved = false;
      if (r.endpoints?.link_url) state.linkUrls[r.id] = r.endpoints.link_url;
      location.hash = `${r.id}:${r.admin_token}`;
    } catch (err) {
      say($('create-error'), err.message, 'error');
    } finally {
      btn.disabled = false;
    }
  });

  $('toggle-open').addEventListener('click', () => {
    const card = $('open-card');
    card.hidden = !card.hidden;
    if (!card.hidden) $('open-input').focus();
  });

  $('open-form').addEventListener('submit', (e) => {
    e.preventDefault();
    const m = $('open-input').value.match(REF_RE);
    if (!m) {
      say($('open-error'), 'Paste the full bookmark link for your profile.', 'error');
      return;
    }
    say($('open-error'), '');
    location.hash = `${m[1]}:${m[2]}`;
  });

  $('copy-bookmark').addEventListener('click', copyBookmark);
  $('settings-copy-link').addEventListener('click', copyBookmark);
  $('settings-backup').addEventListener('click', downloadBackup);
  $('hero-turn-on').addEventListener('click', () => save({ enabled: true }, 'Filtering turned on.'));
  async function refreshDashboard(btn) {
    if (!state.id || state.refreshBusy) return;
    state.refreshBusy = true;
    const buttons = [$('hero-refresh'), $('log-refresh')].filter(Boolean);
    for (const b of buttons) b.disabled = true;
    if (btn) btn.textContent = 'Refreshing…';
    try {
      const tasks = [loadProfile()];
      if (cfg('log_enabled')) tasks.push(loadLogs());
      await Promise.all(tasks);
    } catch (err) {
      toast(err.message || 'Could not refresh.', 'error');
    } finally {
      state.refreshBusy = false;
      for (const b of buttons) {
        b.disabled = false;
        b.textContent = 'Refresh';
      }
    }
  }
  $('hero-refresh').addEventListener('click', (e) => refreshDashboard(e.currentTarget));
  $('log-refresh').addEventListener('click', (e) => refreshDashboard(e.currentTarget));
  $('switch-profile').addEventListener('click', () => leave());
  $('link-ip').addEventListener('click', () => mutate(
    (profileId, admin) => api(`/api/profiles/${profileId}/link-ip`, { method: 'POST', body: {}, token: admin }),
    'Network linked.',
  ));
  for (const btn of $$('[data-mobileconfig]')) btn.addEventListener('click', downloadMobileConfig);
  $('check-conn').addEventListener('click', checkConnection);
  $('use-recommended').addEventListener('click', () => {
    const rec = new Set(RECOMMENDED_LISTS);
    const selected = cfg('selected_lists') || [];
    const custom = cfg('custom_lists') || [];
    const apply = () => save({ selected_lists: [...RECOMMENDED_LISTS] }, 'Recommended lists applied.');
    if (selected.some((id) => !rec.has(id)) || custom.length > 0) {
      openConfirm(
        'Use Recommended Lists?',
        'This replaces your current block list selection with HaGeZi Multi Pro and Threat Intelligence Feeds.',
        'Use Recommended',
        apply,
      );
      return;
    }
    apply();
  });

  $('rotate-link').addEventListener('click', () => {
    openConfirm(
      'Reset refresh link?',
      'Any router cron job or bookmark using the previous refresh link will stop working.',
      'Reset Link',
      async (profileId, admin, gen) => {
        const r = await api(`/api/profiles/${profileId}/rotate-link-token`, { method: 'POST', body: {}, token: admin });
        if (r.link_url) state.linkUrls[profileId] = r.link_url;
        else delete state.linkUrls[profileId];
        if (state.id === profileId && state.loadGen === gen) {
          renderFields();
          toast('Generated a new refresh link.');
        }
      },
    );
  });

  $('reset-stats').addEventListener('click', () => {
    openConfirm(
      'Reset stats?',
      'Sets your Queries, Blocked, and Rate totals back to zero.',
      'Reset',
      async (profileId, admin, gen) => {
        await api(`/api/profiles/${profileId}/stats/reset`, { method: 'POST', body: {}, token: admin });
        if (state.id === profileId && state.loadGen === gen) {
          await loadProfile();
          toast('Stats reset.');
        }
      },
    );
  });

  $('device-name').addEventListener('input', renderFields);
  $('exclude-wifi').addEventListener('input', renderFields);

  $('tabs').addEventListener('keydown', (e) => {
    if (e.key !== 'ArrowRight' && e.key !== 'ArrowLeft') return;
    const tabs = $$('[role="tab"]');
    const i = tabs.findIndex((t) => t.dataset.tab === state.tab);
    const next = tabs[(i + (e.key === 'ArrowRight' ? 1 : tabs.length - 1)) % tabs.length];
    next.focus();
    setTab(next.dataset.tab);
  });

  $('custom-list-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const input = $('custom-list-url');
    const errEl = $('custom-list-error');
    const btn = $('custom-list-add');
    const url = input.value.trim();
    say(errEl, '');
    if (!url.startsWith('https://')) {
      say(errEl, 'Enter an https:// URL for the filter list.', 'error');
      return;
    }
    const existing = cfg('custom_lists') || [];
    if (existing.some((c) => c.url === url)) {
      say(errEl, 'That list is already on this profile.', 'error');
      return;
    }
    btn.disabled = true;
    btn.textContent = 'Adding…';
    const profileId = state.id;
    const gen = state.loadGen;
    const r = await save(
      (c) => {
        const cur = c.custom_lists || [];
        return cur.some((item) => item.url === url) ? null : { custom_lists: [...cur, { url }] };
      },
      'Custom list added.',
      (m) => say(errEl, m, 'error'),
    );
    if (r && state.id === profileId && state.loadGen === gen) input.value = '';
    btn.disabled = false;
    btn.textContent = 'Add List';
  });

  $('rule-add').addEventListener('click', async () => {
    const input = $('rule-input');
    const notice = $('rule-notice');
    const add = cleanDomains(input.value);
    if (!add.length) {
      say(notice, 'Nothing to add. Check the format and try again.', 'error');
      return;
    }
    const profileId = state.id;
    const gen = state.loadGen;
    const key = state.ruleKind;
    const other = key === 'blocked' ? 'allowed' : 'blocked';
    const addSet = new Set(add);
    const r = await save((c) => ({
      [key]: [...new Set([...(c[key] || []), ...add])],
      [other]: (c[other] || []).filter((x) => !addSet.has(x)),
    }), `Added ${add.length} ${add.length === 1 ? 'domain' : 'domains'}.`);
    if (!r || state.id !== profileId || state.loadGen !== gen) return;
    input.value = '';
    const invalid = r.invalid_domains || [];
    say(notice, invalid.length ? `Skipped invalid entries: ${invalid.join(', ')}` : '', 'error');
  });

  $('rewrite-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const name = cleanDomains($('rewrite-domain').value)[0];
    const address = $('rewrite-ip').value.trim();
    if (!name || !(isIPv4(address) || isIPv6(address))) {
      toast('Enter a domain and an IPv4 or IPv6 address.', 'error');
      return;
    }
    const profileId = state.id;
    const gen = state.loadGen;
    const r = await save((c) => ({ rewrites: [...(c.rewrites || []), { name, address }] }), 'Network name added.');
    if (r && state.id === profileId && state.loadGen === gen) {
      $('rewrite-domain').value = '';
      $('rewrite-ip').value = '';
    }
  });

  $('explain-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    if (!state.id || !state.profile || state.profile.id !== state.id) return;
    const out = $('explain-result');
    const domain = cleanDomains($('explain-domain').value)[0];
    if (!domain) {
      say(out, 'Enter a domain name, for example ads.example.com.', 'error');
      return;
    }
    const profileId = state.id;
    const admin = state.admin;
    const gen = state.loadGen;
    try {
      const r = await api(`/api/profiles/${profileId}/explain?domain=${encodeURIComponent(domain)}`, { token: admin });
      if (state.id !== profileId || state.loadGen !== gen) return;
      const blocked = r.action === 'blocked';
      out.replaceChildren(
        el('p', `${r.domain}: ${blocked ? 'Blocked' : 'Allowed'}`, `verdict ${blocked ? 'blocked' : 'allowed'}`),
        el('p', formatReason(r.reason, r.lists), 'muted'),
      );
      out.hidden = false;
    } catch (err) {
      if (state.id === profileId && state.loadGen === gen) say(out, err.message, 'error');
    }
  });

  $('log-enable-btn').addEventListener('click', () => {
    save({ log_enabled: true }, 'Activity log turned on.').then((r) => { if (r) loadLogs(); });
  });
  $('log-filter').addEventListener('input', renderLogRows);
  $('log-clear').addEventListener('click', () => mutate(async (profileId, admin, gen) => {
    state.logGen += 1;
    state.logBusy = false;
    state.logEtag = null;
    await api(`/api/profiles/${profileId}/logs`, { method: 'DELETE', token: admin });
    if (state.id === profileId && state.loadGen === gen) {
      state.logs = [];
      renderLogRows();
    }
  }, 'Activity log cleared.'));

  $('delete-start').addEventListener('click', () => {
    openConfirm(
      'Delete this profile?',
      'All rules, lists, and linked networks for this profile will be removed permanently.',
      'Delete Permanently',
      async (profileId, admin, gen) => {
        await api(`/api/profiles/${profileId}`, { method: 'DELETE', token: admin });
        delete state.linkUrls[profileId];
        delete state.saveQueues[profileId];
        forgetProfile(profileId);
        if (state.id === profileId && state.loadGen === gen) {
          leave('Profile deleted. You can create a new one anytime.');
        }
      },
    );
  });

  $('confirm-cancel').addEventListener('click', closeConfirm);
  $('confirm-dialog').addEventListener('click', (e) => {
    if (e.target === e.currentTarget) closeConfirm();
  });
  $('confirm-ok').addEventListener('click', async () => {
    const fn = state.confirmAction;
    closeConfirm();
    if (!fn) return;
    try { await fn(); } catch (err) { toast(err.message, 'error'); }
  });

  document.addEventListener('change', (e) => {
    const node = e.target;
    const key = node.dataset && node.dataset.config;
    if (!key) return;
    const value = node.type === 'checkbox' ? node.checked : node.value.trim();
    save({ [key]: value }).then((r) => {
      if (r && key === 'log_enabled' && value) loadLogs();
    });
  });

  document.addEventListener('click', (e) => {
    const pm = $('pause-menu');
    if (pm && pm.open && !pm.contains(e.target)) pm.open = false;
    const ps = $('profile-switcher');
    if (ps && ps.open && !ps.contains(e.target)) ps.open = false;
    const node = e.target.closest('button');
    if (!node) return;
    const d = node.dataset;
    if (d.platform) {
      state.platform = d.platform;
      applyPlatform();
    } else if (d.proto) {
      state.proto = d.proto;
      applyPlatform();
      renderFields();
    } else if (d.tab) {
      setTab(d.tab);
    } else if (d.ruleKind) {
      state.ruleKind = d.ruleKind;
      renderRules();
    } else if (d.logKind) {
      state.logKind = d.logKind;
      renderLogRows();
    } else if (d.pause !== undefined) {
      pause(d.pause === 'until-tomorrow' ? secondsUntilTomorrow6am() : Number(d.pause));
    } else if (node.id === 'resume') {
      pause(0);
    } else if (d.copy) {
      copyField(node);
    } else if (d.export) {
      exportList(d.export, d.format);
    }
  });

  document.addEventListener('visibilitychange', syncLogTimer);
  window.addEventListener('hashchange', route);
  route();
})();
