window.IPV = window.IPV || {};
window.IPV.collapse = (() => {
  const KEY = 'ipv.cards';
  const OPEN_BY_DEFAULT = new Set(['addr', 'geo', 'lookup']);
  const CHEV = '<svg class="i" viewBox="0 0 24 24" aria-hidden="true"><path d="M7.41 8.59L12 13.17l4.59-4.58L18 10l-6 6-6-6z"/></svg>';
  const setters = {};

  function read() {
    const out = {};
    try {
      const o = JSON.parse(localStorage.getItem(KEY) || '{}');
      if (o && typeof o === 'object' && !Array.isArray(o)) {
        for (const k of Object.keys(o)) if (/^[a-z]{2,8}$/.test(k) && typeof o[k] === 'boolean') out[k] = o[k];
      }
    } catch (e) { console.warn('cards state', e); }
    return out;
  }

  function init() {
    const state = read();
    const save = () => {
      try { localStorage.setItem(KEY, JSON.stringify(state)); } catch (e) { console.warn('cards state', e); }
    };
    document.querySelectorAll('main .card[data-card]').forEach(card => {
      const id = card.dataset.card;
      const title = card.querySelector(':scope > .card-title');
      const sub = card.querySelector(':scope > .card-sub');
      if (!title) return;
      const head = document.createElement('div');
      head.className = 'card-head';
      head.tabIndex = 0;
      head.setAttribute('role', 'button');
      title.before(head);
      head.append(title);
      if (sub) head.append(sub);
      head.insertAdjacentHTML('beforeend', '<span class="chev">' + CHEV + '</span>');
      const body = document.createElement('div');
      body.className = 'card-body';
      const inner = document.createElement('div');
      inner.className = 'card-inner';
      inner.append(...[...card.children].filter(c => c !== head));
      body.append(inner);
      card.append(body);
      const set = open => {
        card.classList.toggle('collapsed', !open);
        head.setAttribute('aria-expanded', String(open));
      };
      setters[id] = set;
      set(id in state ? state[id] : OPEN_BY_DEFAULT.has(id));
      const toggle = () => {
        const open = card.classList.contains('collapsed');
        set(open);
        state[id] = open;
        save();
      };
      head.addEventListener('click', toggle);
      head.addEventListener('keydown', e => {
        if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); toggle(); }
      });
    });
  }

  function open(id) { if (setters[id]) setters[id](true); }

  return { init, open };
})();
