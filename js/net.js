window.IPV = window.IPV || {};
window.IPV.net = (() => {
  const OCT = '(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)';
  const V4 = new RegExp('^' + OCT + '(\\.' + OCT + '){3}$');
  const isV4 = s => typeof s === 'string' && V4.test(s);
  function isV6(s) {
    if (typeof s !== 'string' || s.length > 45 || !/^[0-9a-fA-F:.]+$/.test(s)) return false;
    let tail = s;
    if (s.includes('.')) {
      const li = s.lastIndexOf(':');
      if (li < 0 || !V4.test(s.slice(li + 1))) return false;
      tail = s.slice(0, li + 1) + '0:0';
    }
    const parts = tail.split('::');
    if (parts.length > 2) return false;
    const groups = parts.flatMap(p => (p === '' ? [] : p.split(':')));
    if (!groups.every(g => /^[0-9a-fA-F]{1,4}$/.test(g))) return false;
    return parts.length === 2 ? groups.length < 8 : groups.length === 8;
  }
  const isIp = s => isV4(s) || isV6(s);

  function domain(input) {
    let s = String(input || '').trim().toLowerCase().replace(/\.$/, '');
    if (!s || s.length > 253 || /[\s/?#@:\\]/.test(s) || !s.includes('.')) return null;
    try { s = new URL('http://' + s).hostname; } catch (e) { return null; }
    const labels = s.split('.');
    if (labels.length < 2 || s.length > 253) return null;
    if (!labels.every(l => /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(l))) return null;
    if (/^\d+$/.test(labels[labels.length - 1])) return null;
    return s;
  }

  const enabled = { ifconfig: true, icanhazip: true, ipwho: true, ipapi: true, rdap: true, doh: true };
  const on = k => enabled[k] !== false;
  const setEnabled = m => { for (const k of Object.keys(enabled)) if (k in m) enabled[k] = !!m[k]; };
  const offErr = () => Object.assign(new Error('service disabled'), { disabled: true });

  async function request(url, o, read) {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), o.timeout || 8000);
    try {
      const r = await fetch(url, { signal: ctrl.signal, cache: 'no-store', headers: o.headers });
      if (r.status === 429) throw Object.assign(new Error('rate limit'), { rate: true, status: 429 });
      if (!r.ok) throw Object.assign(new Error('HTTP ' + r.status), { status: r.status });
      return await r[read]();
    } catch (e) {
      if (ctrl.signal.aborted) throw Object.assign(new Error('timeout'), { timeout: true });
      throw e;
    } finally { clearTimeout(timer); }
  }
  const getJson = (url, o = {}) => request(url, o, 'json');
  const getText = (url, o = {}) => request(url, o, 'text');

  async function ownIp(v) {
    if (!on('icanhazip')) throw offErr();
    const host = v === 6 ? 'ipv6.' : v === 4 ? 'ipv4.' : '';
    const s = (await getText('https://' + host + 'icanhazip.com')).trim();
    if (!(v === 6 ? isV6(s) : v === 4 ? isV4(s) : isIp(s))) throw new Error('bad response');
    return s;
  }

  const mem = new Map();
  function cached(key, ttl, fn, force) {
    const h = mem.get(key);
    if (!force && h && Date.now() - h.t < ttl) return h.p;
    const p = fn();
    mem.set(key, { t: Date.now(), p });
    p.catch(() => { if (mem.get(key) && mem.get(key).p === p) mem.delete(key); });
    return p;
  }
  function drop(prefix) { for (const k of [...mem.keys()]) if (k.startsWith(prefix)) mem.delete(k); }

  const DNS_TYPES = { 1: 'A', 2: 'NS', 5: 'CNAME', 6: 'SOA', 15: 'MX', 16: 'TXT', 28: 'AAAA' };
  async function dns(name, type) {
    if (!on('doh')) throw offErr();
    const q = encodeURIComponent(name) + '&type=' + encodeURIComponent(type);
    const sources = [['Cloudflare', 'https://cloudflare-dns.com/dns-query?name='], ['Google', 'https://dns.google/resolve?name=']];
    let last;
    for (const [source, base] of sources) {
      try {
        const d = await getJson(base + q, { headers: { accept: 'application/dns-json' } });
        if (!d || typeof d.Status !== 'number') throw new Error('bad response');
        const answers = (Array.isArray(d.Answer) ? d.Answer : [])
          .filter(a => a && typeof a.data === 'string' && Number.isFinite(a.TTL))
          .map(a => ({ type: DNS_TYPES[a.type] || String(a.type), ttl: a.TTL, data: a.data }));
        return { source, status: d.Status, answers };
      } catch (e) { last = e; console.warn('dns via', source, e); }
    }
    throw last;
  }

  async function rdap(q, kind) {
    if (!on('rdap')) throw offErr();
    const d = await getJson('https://rdap.org/' + (kind === 'ip' ? 'ip/' : 'domain/') + encodeURIComponent(q),
      { timeout: 12000, headers: { accept: 'application/rdap+json, application/json' } });
    if (!d || typeof d !== 'object' || typeof d.objectClassName !== 'string') throw new Error('bad response');
    return d;
  }

  async function security(ip) {
    if (!on('ipapi')) throw offErr();
    const d = await getJson('https://api.ipapi.is/?q=' + encodeURIComponent(ip));
    if (!d || typeof d !== 'object') throw new Error('bad response');
    const b = k => (typeof d[k] === 'boolean' ? d[k] : null);
    const out = {
      vpn: b('is_vpn'), proxy: b('is_proxy'), tor: b('is_tor'), dc: b('is_datacenter'), mobile: b('is_mobile'), abuser: b('is_abuser'),
      ctype: d.company && typeof d.company.type === 'string' ? d.company.type : null,
      asn: d.asn && Number.isInteger(d.asn.asn) ? d.asn.asn : null,
      org: d.asn && typeof d.asn.org === 'string' ? d.asn.org : null,
    };
    if ([out.vpn, out.proxy, out.tor, out.dc, out.mobile].every(v => v === null)) throw new Error('bad response');
    return out;
  }

  async function probe(url, timeout = 8000) {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeout);
    const t0 = performance.now();
    try {
      const r = await fetch(url, { signal: ctrl.signal, cache: 'no-store', headers: url.includes('cloudflare-dns') ? { accept: 'application/dns-json' } : undefined });
      await r.arrayBuffer();
      return { ok: r.ok, ms: Math.round(performance.now() - t0), status: r.status };
    } catch (e) {
      return { ok: false, ms: null, error: ctrl.signal.aborted ? 'timeout' : 'network' };
    } finally { clearTimeout(timer); }
  }

  return { isV4, isV6, isIp, domain, getJson, getText, ownIp, on, setEnabled, offErr, cached, drop, dns, rdap, security, probe };
})();
