window.IPV = window.IPV || {};
window.IPV.tools = (() => {
  const N = window.IPV.net;
  const HK = 'ipv.history', MAX = 20;
  const TYPES = ['A', 'AAAA', 'MX', 'TXT', 'NS', 'CNAME', 'SOA'];
  const TARGETS = [
    ['ifconfig.me', 'https://ifconfig.me/ip', 'ifconfig'],
    ['icanhazip', 'https://icanhazip.com', 'icanhazip'],
    ['ipwho.is', 'https://ipwho.is/1.1.1.1', 'ipwho'],
    ['ipapi.is', 'https://api.ipapi.is/?q=1.1.1.1', 'ipapi'],
    ['rdap.org', 'https://rdap.org/ip/1.1.1.1', 'rdap'],
    ['Cloudflare DoH', 'https://cloudflare-dns.com/dns-query?name=example.com&type=A', 'doh'],
  ];
  const CLEAR = '<svg class="i" viewBox="0 0 24 24" aria-hidden="true"><path d="M19 6.41L17.59 5 12 10.59 6.41 5 5 6.41 10.59 12 5 17.59 6.41 19 12 13.41 17.59 19 19 17.59 13.41 12z"/></svg>';
  const S = { addr: null, sec: null, secErr: null, secIp: '', rdap: null, rdapErr: null, dns: null, dnsErr: null, dnsType: 'A', sig: '', lang: '' };
  const ids = { addr: 0, sec: 0, rdap: 0, dns: 0 };
  const F = {}, L = {}, B = {}, NT = {}, D = {};
  let X, el, T, hist = [];

  const warn = (n, e) => { if (!e.disabled) console.warn(n, e); };
  const errText = (e, key) => (e.disabled ? T('err.disabled') : e.rate ? T('err.rate') : T(key, { msg: e.timeout ? T('diag.timeout') : e.message }));

  function readHist() {
    try {
      const a = JSON.parse(localStorage.getItem(HK) || '[]');
      if (!Array.isArray(a)) return [];
      return a.filter(e => e && typeof e.q === 'string' && (N.isIp(e.q) || N.domain(e.q)) &&
        typeof e.k === 'string' && /^(ip|rdap|dns(-[A-Z]{1,5})?)$/.test(e.k) && Number.isFinite(e.t))
        .slice(0, MAX).map(e => ({ q: e.q, k: e.k, t: e.t, c: typeof e.c === 'string' ? e.c.slice(0, 60) : '' }));
    } catch (e) { console.warn('history read', e); return []; }
  }
  function saveHist() {
    try { localStorage.setItem(HK, JSON.stringify(hist)); } catch (e) { console.warn('history save', e); }
  }
  function addHistory(q, k, c) {
    hist = hist.filter(e => !(e.q === q && e.k === k));
    hist.unshift({ q, k, t: Date.now(), c: c || '' });
    hist = hist.slice(0, MAX);
    saveHist(); renderHist();
  }

  function card(titleKey, subKey, id) {
    const c = el('section', 'card');
    c.dataset.card = id;
    c.append(el('div', 'card-title', { 'data-i18n': titleKey }), el('div', 'card-sub', { 'data-i18n': subKey }));
    return c;
  }
  function field(id, labelKey, ph) {
    const input = el('input', '', { id, type: 'text', autocomplete: 'off', spellcheck: false, placeholder: ph });
    input.setAttribute('aria-describedby', id + 'H');
    const helper = el('span', 'helper', { id: id + 'H' });
    const clear = el('button', 'icon-btn clear', { type: 'button', hidden: true, 'data-i18n-aria': 'clear' });
    clear.innerHTML = CLEAR;
    const box = el('div', 'field', {}, [el('label', '', { htmlFor: id, 'data-i18n': labelKey }), input, clear, helper]);
    const reset = () => { box.classList.remove('error'); input.removeAttribute('aria-invalid'); };
    input.addEventListener('input', () => { clear.hidden = !input.value; reset(); });
    clear.addEventListener('click', () => { input.value = ''; clear.hidden = true; reset(); input.focus(); });
    return {
      box, input,
      set(v) { input.value = v; clear.hidden = !v; reset(); },
      err(k) { box.classList.add('error'); input.setAttribute('aria-invalid', 'true'); helper.textContent = T(k); input.focus(); },
    };
  }
  function fill(ul, pairs, empty) {
    ul.replaceChildren();
    let n = 0;
    for (const [k, v] of pairs) {
      if (v == null || typeof v === 'object' || String(v).trim() === '') continue;
      const li = el('li', 'enter');
      li.style.setProperty('--n', Math.min(n++, 12));
      li.append(el('span', 'k', { text: k }), el('span', 'v', { text: String(v) }));
      ul.append(li);
    }
    if (!n) ul.append(el('li', '', {}, [el('span', 'k', { text: empty || T('no.data') })]));
  }
  function skel(ul, n) {
    ul.hidden = false;
    ul.replaceChildren();
    for (let i = 0; i < n; i++) ul.append(el('li', '', {}, [el('span', 'k skeleton', { text: 'Loading' }), el('span', 'v skeleton', { text: 'Loading data' })]));
  }
  function note(n, text, err) { n.textContent = text || ''; n.classList.toggle('err', !!err); }
  const btn = (key, cls = 'btn') => el('button', cls, { type: 'button', 'data-i18n': key });

  function renderAddr() {
    if (!S.addr) { skel(L.addr, 4); return; }
    const me = X.myIp(), c = (X.myGeo() || {}).connection || {}, na = S.addr.off ? T('svc.off') : T('addr.na');
    fill(L.addr, [
      [T('row.ip4'), S.addr.v4 || na],
      [T('row.ip6'), S.addr.v6 || na],
      [T('addr.type'), me ? (N.isV6(me) ? 'IPv6' : 'IPv4') : null],
      [T('addr.status'), S.addr.v4 || S.addr.v6 || me ? T('addr.online') : T('addr.offline')],
      [T('row.isp'), c.isp], [T('row.org'), c.org], [T('row.asn'), c.asn ? 'AS' + c.asn : null],
    ]);
  }
  async function loadAddr(force) {
    const id = ++ids.addr;
    S.addr = null; S.sig = ''; renderAddr();
    const get = v => N.cached('v' + v, 30000, () => N.ownIp(v), force);
    const [a, b] = await Promise.allSettled([get(4), get(6)]);
    if (id !== ids.addr) return;
    S.addr = { v4: a.status === 'fulfilled' ? a.value : null, v6: b.status === 'fulfilled' ? b.value : null, off: !N.on('icanhazip') };
    rerender();
  }

  const yn = v => (v === true ? T('sec.yes') : v === false ? T('sec.no') : T('sec.unk'));
  function renderSec() {
    if (!S.secIp) return;
    if (S.secErr) { L.sec.replaceChildren(); note(NT.sec, errText(S.secErr, 'err.sec'), true); return; }
    const d = S.sec;
    if (!d) return;
    note(NT.sec, T('sec.note'));
    fill(L.sec, [
      [T('sec.vpn'), yn(d.vpn)], [T('sec.proxy'), yn(d.proxy)], [T('sec.tor'), yn(d.tor)],
      [T('sec.dc'), yn(d.dc)], [T('sec.mobile'), yn(d.mobile)], [T('sec.abuser'), yn(d.abuser)],
      [T('sec.class'), d.ctype],
    ]);
  }
  async function view(ip) {
    if (!ip || ip === S.secIp) return;
    S.secIp = ip; S.sec = null; S.secErr = null;
    const id = ++ids.sec;
    skel(L.sec, 5); note(NT.sec, '');
    try {
      const d = await N.cached('sec|' + ip, 600000, () => N.security(ip));
      if (id !== ids.sec) return;
      S.sec = d;
    } catch (e) {
      if (id !== ids.sec) return;
      S.secErr = e; warn('security', e);
    }
    renderSec();
  }

  const fmtDate = s => { const x = new Date(s); return isNaN(x) ? s : x.toLocaleString(X.lang()); };
  const ev = (d, a) => { const e = (d.events || []).find(x => x && x.eventAction === a); return e && typeof e.eventDate === 'string' ? fmtDate(e.eventDate) : null; };
  const joined = a => (Array.isArray(a) ? a.filter(x => typeof x === 'string').join(', ') : null);
  function contacts(d) {
    const out = [];
    for (const e of Array.isArray(d.entities) ? d.entities : []) {
      if (!e || typeof e !== 'object') continue;
      const vc = Array.isArray(e.vcardArray) && Array.isArray(e.vcardArray[1]) ? e.vcardArray[1] : [];
      const p = n => { const f = vc.find(x => Array.isArray(x) && x[0] === n); return f && typeof f[3] === 'string' ? f[3] : null; };
      const text = [p('fn'), p('email')].filter(v => v && !/redacted/i.test(v)).join(' · ') || (typeof e.handle === 'string' ? e.handle : '');
      for (const r of Array.isArray(e.roles) ? e.roles : []) if (typeof r === 'string') out.push([r.charAt(0).toUpperCase() + r.slice(1), text]);
    }
    return out;
  }
  function renderRdap() {
    if (S.rdapErr) {
      L.rdap.hidden = true; B.rdapRaw.hidden = true;
      const miss = S.rdapErr.status === 404;
      note(NT.rdap, miss ? T('rdap.none') : errText(S.rdapErr, 'err.rdap'), !miss);
      return;
    }
    const r = S.rdap;
    if (!r) return;
    const d = r.d, ip = r.kind === 'ip';
    const rows = ip ? [
      [T('rdap.name'), d.name], [T('rdap.handle'), d.handle],
      [T('rdap.range'), d.startAddress && d.endAddress ? d.startAddress + ' – ' + d.endAddress : null],
      [T('rdap.type'), d.type], [T('rdap.country'), d.country], [T('row.asn'), r.asn],
    ] : [
      [T('rdap.domain'), d.ldhName], [T('rdap.handle'), d.handle], [T('rdap.status'), joined(d.status)],
      [T('rdap.ns'), joined((Array.isArray(d.nameservers) ? d.nameservers : []).map(x => x && x.ldhName))],
    ];
    rows.push([T('rdap.reg'), ev(d, 'registration')], [T('rdap.chg'), ev(d, 'last changed')]);
    if (!ip) rows.push([T('rdap.exp'), ev(d, 'expiration')]);
    rows.push(...contacts(d));
    L.rdap.hidden = false;
    fill(L.rdap, rows);
    note(NT.rdap, T('rdap.note'));
    B.rdapRaw.href = 'https://rdap.org/' + (ip ? 'ip/' : 'domain/') + encodeURIComponent(r.q);
    B.rdapRaw.hidden = false;
  }
  async function doRdap(arg) {
    const raw = (typeof arg === 'string' ? arg : F.rdap.input.value).trim();
    let q = raw, kind = 'ip';
    if (!N.isIp(raw)) { q = N.domain(raw); kind = 'domain'; }
    if (!q) return F.rdap.err('err.input.invalid');
    if (typeof arg === 'string') { F.rdap.set(raw); window.IPV.collapse.open('rdap'); }
    const id = ++ids.rdap;
    S.rdap = null; S.rdapErr = null;
    B.rdap.disabled = true; B.rdapRaw.hidden = true; note(NT.rdap, ''); skel(L.rdap, 6);
    try {
      const [d, sec] = await Promise.all([
        N.cached('rdap|' + q, 600000, () => N.rdap(q, kind)),
        kind === 'ip' ? N.cached('sec|' + q, 600000, () => N.security(q)).catch(() => null) : null,
      ]);
      if (id !== ids.rdap) return;
      S.rdap = { q, kind, d, asn: sec && sec.asn ? 'AS' + sec.asn + (sec.org ? ' (' + sec.org + ')' : '') : null };
      addHistory(q, 'rdap');
    } catch (e) {
      if (id !== ids.rdap) return;
      S.rdapErr = e; warn('rdap', e);
    } finally { if (id === ids.rdap) B.rdap.disabled = false; }
    renderRdap();
  }

  function renderDns() {
    const r = S.dns;
    if (S.dnsErr) { L.dns.hidden = true; B.dnsCopy.disabled = true; note(NT.dns, errText(S.dnsErr, 'err.dns'), true); return; }
    if (!r) return;
    const x = r.res;
    B.dnsCopy.disabled = true; L.dns.hidden = true;
    if (x.status === 3) return note(NT.dns, T('dns.nx'));
    if (x.status !== 0) return note(NT.dns, T('dns.fail', { code: x.status }), true);
    if (!x.answers.length) return note(NT.dns, T('dns.none', { type: r.type }));
    L.dns.hidden = false; B.dnsCopy.disabled = false;
    fill(L.dns, x.answers.map(a => [a.type + ' · TTL ' + a.ttl, a.data]));
    note(NT.dns, T('source', { name: x.source }));
  }
  async function doDns(name0, type0) {
    const name = N.domain(name0 || F.dns.input.value), type = type0 || S.dnsType;
    if (!name) return F.dns.err('err.domain.invalid');
    if (name0) { window.IPV.collapse.open('dns'); F.dns.set(name0); S.dnsType = type; L.dnsOpts.querySelector('input[value="' + type + '"]').checked = true; }
    const id = ++ids.dns;
    S.dns = null; S.dnsErr = null;
    B.dns.disabled = true; B.dnsCopy.disabled = true; note(NT.dns, ''); skel(L.dns, 3);
    try {
      const res = await N.cached('dns|' + name + '|' + type, 30000, () => N.dns(name, type));
      if (id !== ids.dns) return;
      S.dns = { name, type, res };
      addHistory(name, 'dns-' + type);
    } catch (e) {
      if (id !== ids.dns) return;
      S.dnsErr = e; warn('dns', e);
    } finally { if (id === ids.dns) B.dns.disabled = false; }
    renderDns();
  }

  function paintDiag(name) {
    const r = S.diag && S.diag[name], v = D[name].v;
    D[name].b.disabled = !N.on(D[name].svc);
    if (!N.on(D[name].svc)) { v.textContent = T('svc.off'); v.classList.remove('bad'); return; }
    v.textContent = !r ? '—' : r.ok ? r.ms + ' ms · HTTP ' + r.status : r.error === 'timeout' ? T('diag.timeout') : r.error ? T('diag.fail') : 'HTTP ' + r.status + ' · ' + r.ms + ' ms';
    v.classList.toggle('bad', !!r && !r.ok);
  }
  S.diag = {};
  async function probeOne(name, url) {
    if (!N.on(D[name].svc)) return;
    D[name].b.disabled = true; D[name].v.textContent = '…';
    S.diag[name] = await N.probe(url);
    D[name].b.disabled = false; paintDiag(name);
  }
  async function probeAll() {
    B.diagAll.disabled = true;
    const t0 = performance.now();
    await Promise.all(TARGETS.filter(x => N.on(x[2])).map(([n, u]) => probeOne(n, u)));
    note(NT.diag, T('diag.note') + ' ' + T('diag.total', { ms: Math.round(performance.now() - t0) }));
    B.diagAll.disabled = false;
  }

  function repeat(e) {
    const [base, type] = e.k.split('-');
    if (base === 'ip') X.lookup(e.q);
    else if (base === 'rdap') doRdap(e.q);
    else if (TYPES.includes(type)) doDns(e.q, type);
  }
  function renderHist() {
    L.hist.replaceChildren();
    B.histClear.disabled = !hist.length;
    if (!hist.length) { L.hist.append(el('li', '', {}, [el('span', 'k', { text: T('hist.empty') })])); return; }
    hist.forEach((e, i) => {
      const [base, type] = e.k.split('-');
      const meta = [new Date(e.t).toLocaleString(X.lang()), T('hist.k.' + base), type, e.c].filter(Boolean).join(' · ');
      const rep = btn('hist.repeat'), del = btn('hist.delete');
      rep.textContent = T('hist.repeat'); del.textContent = T('hist.delete');
      rep.addEventListener('click', () => repeat(e));
      del.addEventListener('click', () => { hist.splice(i, 1); saveHist(); renderHist(); });
      L.hist.append(el('li', 'hi', {}, [el('div', 'hm', {}, [el('b', '', { text: e.q }), el('small', '', { text: meta })]), el('div', 'ha', {}, [rep, del])]));
    });
  }

  function rerender() {
    const lang = X.lang(), changed = S.lang !== lang;
    S.lang = lang;
    const sig = JSON.stringify([S.addr, X.myIp(), (X.myGeo() || {}).connection || null, lang]);
    if (sig !== S.sig) { S.sig = sig; renderAddr(); }
    if (changed) { renderSec(); renderRdap(); renderDns(); renderHist(); Object.keys(D).forEach(paintDiag); }
  }
  function refresh(force) {
    if (force) { N.drop('v4'); N.drop('v6'); }
    S.secIp = '';
    loadAddr(force);
  }

  function init(ctx) {
    X = ctx; el = ctx.mk; T = ctx.t;
    const main = document.querySelector('main');
    const enter = (f, run) => f.input.addEventListener('keydown', e => { if (e.key === 'Enter') run(); });

    const addr = card('addr.title', 'addr.sub', 'addr');
    L.addr = el('ul', 'list');
    addr.append(L.addr, el('div', 'card-actions'));
    document.getElementById('errorCard').after(addr);

    const sec = card('sec.title', 'sec.sub', 'sec');
    L.sec = el('ul', 'list', { hidden: true });
    NT.sec = el('div', 'note', { role: 'status' });
    sec.append(L.sec, NT.sec, el('div', 'card-actions'));
    document.getElementById('geoList').closest('.card').after(sec);

    const rd = card('rdap.title', 'rdap.sub', 'rdap');
    F.rdap = field('rdapIn', 'rdap.label', 'example.com / 8.8.8.8');
    L.rdap = el('ul', 'list', { hidden: true });
    NT.rdap = el('div', 'note', { role: 'status' });
    B.rdap = btn('rdap.find', 'btn raised');
    B.rdapRaw = el('a', 'btn', { target: '_blank', rel: 'noopener noreferrer', hidden: true, 'data-i18n': 'rdap.raw' });
    B.rdap.addEventListener('click', () => doRdap());
    enter(F.rdap, doRdap);
    rd.append(F.rdap.box, el('div', 'card-actions rise', {}, [B.rdap, B.rdapRaw]), L.rdap, NT.rdap);

    const dn = card('dns.title', 'dns.sub', 'dns');
    F.dns = field('dnsIn', 'dns.label', 'example.com');
    L.dnsOpts = el('div', 'opts dns-types', { role: 'radiogroup', 'data-i18n-aria': 'dns.type' });
    TYPES.forEach(ty => {
      const i = el('input', '', { type: 'radio', name: 'dnsType', value: ty, checked: ty === 'A' });
      i.addEventListener('change', () => { S.dnsType = ty; });
      L.dnsOpts.append(el('label', 'opt', {}, [i, el('span', '', { text: ty })]));
    });
    L.dns = el('ul', 'list', { hidden: true });
    NT.dns = el('div', 'note', { role: 'status' });
    B.dns = btn('dns.find', 'btn raised');
    B.dnsCopy = btn('dns.copy');
    B.dnsCopy.disabled = true;
    B.dns.addEventListener('click', () => doDns());
    B.dnsCopy.addEventListener('click', () => S.dns && X.copy(S.dns.res.answers.map(a => [S.dns.name, a.ttl, a.type, a.data].join('\t')).join('\n'), 'dns.copied'));
    enter(F.dns, doDns);
    dn.append(F.dns.box, L.dnsOpts, el('div', 'card-actions', {}, [B.dns, B.dnsCopy]), L.dns, NT.dns);

    const dg = card('diag.title', 'diag.sub', 'diag');
    L.diag = el('ul', 'list');
    TARGETS.forEach(([name, url, svc]) => {
      const v = el('span', 'v', { text: '—' }), b = btn('diag.check');
      b.addEventListener('click', () => probeOne(name, url));
      D[name] = { v, b, svc };
      L.diag.append(el('li', 'act', {}, [el('span', 'k', { text: name }), v, b]));
    });
    NT.diag = el('div', 'note', { role: 'status', textContent: '' });
    B.diagAll = btn('diag.all', 'btn raised');
    B.diagAll.addEventListener('click', probeAll);
    dg.append(L.diag, NT.diag, el('div', 'card-actions', {}, [B.diagAll]));
    note(NT.diag, '');
    NT.diag.setAttribute('data-i18n', 'diag.note');

    const hs = card('hist.title', 'hist.sub', 'hist');
    L.hist = el('ul', 'list');
    B.histClear = btn('hist.clear');
    B.histClear.addEventListener('click', () => { hist = []; saveHist(); renderHist(); X.snack(T('hist.cleared')); });
    hs.append(L.hist, el('div', 'card-actions', {}, [B.histClear]));

    const pv = card('priv.title', 'priv.sub', 'priv');
    pv.append(el('div', 'note', { 'data-i18n': 'priv.body' }), el('div', 'card-actions'));

    main.append(rd, dn, dg, hs, pv);
    hist = readHist();
    S.lang = X.lang();
    renderAddr(); renderHist(); Object.keys(D).forEach(paintDiag);
  }

  const svcChanged = () => { Object.keys(D).forEach(paintDiag); };
  return { init, view, refresh, rerender, addHistory, svcChanged };
})();
