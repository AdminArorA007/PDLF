(() => {
  'use strict';

  const BOOT = JSON.parse(document.getElementById('boot').textContent);
  const $ = id => document.getElementById(id);
  const sleep = ms => new Promise(r => setTimeout(r, ms));
  const NS = 'http://www.w3.org/2000/svg';

  // Safe DOM builder: crawled data is inserted as text, never raw HTML.
  function el(tag, props = {}, ...kids) {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(props)) {
      if (v === false || v == null) continue;
      if (k === 'class') n.className = v;
      else if (k === 'text') n.textContent = v;
      else if (k.startsWith('on')) n.addEventListener(k.slice(2), v);
      else n.setAttribute(k, v === true ? '' : v);
    }
    for (const kid of kids.flat()) if (kid != null) n.append(kid);
    return n;
  }

  const fmtTime = ts => ts ? new Date(ts * 1000).toLocaleString() : '—';
  const shorten = (s, n = 70) => s.length > n ? s.slice(0, n - 1) + '…' : s;
  const pct = (a, b) => b ? Math.round(a / b * 100) : 0;

  async function api(action, data = {}) {
    const fd = new FormData();
    fd.append('action', action);
    fd.append('csrf_token', BOOT.csrf);
    for (const [k, v] of Object.entries(data)) fd.append(k, v);
    const r = await fetch(location.pathname, {
      method: 'POST',
      body: fd,
      credentials: 'same-origin',
      headers: { 'X-CSRF-Token': BOOT.csrf }
    });
    let j;
    try {
      j = await r.json();
    } catch {
      throw new Error('Unexpected server response (HTTP ' + r.status + ')');
    }
    return j;
  }

  // ---------------------------------------------------------------- state
  let activeId = null, running = false, pauseReq = false;
  let rep = { id: null, filter: 'attention', page: 1, pages: 1 };

  // ---------------------------------------------------------------- defaults
  $('maxLinks').value = BOOT.maxLinks;
  $('timeout').value = String(BOOT.timeout);
  if (![...$('timeout').options].some(o => o.value === $('timeout').value)) {
    $('timeout').append(el('option', { value: $('timeout').value, text: $('timeout').value + ' s' }));
  }
  $('timeout').value = String(BOOT.timeout);
  $('skipCrawl').value = BOOT.skipCrawl;
  $('skipCheck').value = BOOT.skipCheck;

  function log(msg) {
    const box = $('log');
    box.textContent += '\n' + msg;
    const lines = box.textContent.split('\n');
    if (lines.length > 300) box.textContent = lines.slice(-300).join('\n');
    box.scrollTop = box.scrollHeight;
  }

  // ---------------------------------------------------------------- scope UI
  const scopeVal = () => document.querySelector('input[name=scope]:checked').value;
  document.querySelectorAll('input[name=scope]').forEach(r =>
    r.addEventListener('change', () => { $('hostBox').hidden = scopeVal() !== 'selected'; })
  );

  $('discoverBtn').addEventListener('click', async () => {
    const b = $('discoverBtn');
    b.disabled = true;
    b.textContent = 'Discovering…';
    try {
      const r = await api('discover', { start_url: $('startUrl').value });
      if (!r.ok) { alert(r.error); return; }
      const box = $('hostList');
      box.replaceChildren();
      if (!r.hosts.length) {
        box.append(el('span', { class: 'muted small', text: 'No other subdomains are linked from the start page. Add them manually below.' }));
      }
      for (const h of r.hosts) {
        box.append(el('label', { class: 'chk' }, el('input', { type: 'checkbox', value: h }), h));
      }
    } catch (e) {
      alert(e.message);
    } finally {
      b.disabled = false;
      b.textContent = '🔍 Discover subdomains linked from the start page';
    }
  });

  // ---------------------------------------------------------------- scan control
  function showProgress(scan, counts) {
    $('progressCard').hidden = false;
    $('progressTitle').textContent = `Scan #${scan.id} — ${shorten(scan.start_url, 80)}`;
    setCounts(counts);
  }

  function setCounts(c) {
    $('cWorking').textContent = c.working;
    $('cBroken').textContent = c.broken;
    $('cUnverified').textContent = c.unverified;
    $('cPending').textContent = c.pending;
    $('cTotal').textContent = c.total;
    $('prog').value = pct(c.checked, c.total);
    $('progText').textContent = `${c.checked} of ${c.total} discovered links checked (${pct(c.checked, c.total)}%) — the total grows while pages are crawled`;
  }

  function buttons() {
    $('pauseBtn').hidden = !running;
    $('stopBtn').hidden = !(running || activeId);
    $('resumeBtn').hidden = running || !activeId;
    $('startBtn').disabled = running;
  }

  $('startBtn').addEventListener('click', async () => {
    const hosts = [...document.querySelectorAll('#hostList input:checked')].map(i => i.value);
    const extra = $('extraHosts').value.trim();
    if (extra) hosts.push(extra);
    const b = $('startBtn');
    b.disabled = true;
    try {
      const r = await api('start', {
        start_url: $('startUrl').value,
        max_links: $('maxLinks').value,
        timeout: $('timeout').value,
        scope: scopeVal(),
        hosts: hosts.join(','),
        skip_crawl: $('skipCrawl').value,
        skip_check: $('skipCheck').value,
        check_external: $('checkExternal').checked ? '1' : '',
        check_resources: $('checkResources').checked ? '1' : '',
      });
      if (!r.ok) { alert(r.error); return; }
      $('reportCard').hidden = true;
      $('log').textContent = 'Scan #' + r.scan.id + ' created at ' + new Date().toLocaleTimeString();
      showProgress(r.scan, r.counts);
      refreshHistory();
      runLoop(r.scan.id);
    } catch (e) {
      alert(e.message);
    } finally {
      b.disabled = running;
    }
  });

  $('pauseBtn').addEventListener('click', () => {
    pauseReq = true;
    $('pauseBtn').disabled = true;
    log('Pausing after the current batch…');
  });

  $('resumeBtn').addEventListener('click', async () => {
    if (activeId) {
      await api('resume', { scan_id: activeId });
      runLoop(activeId);
    }
  });

  $('stopBtn').addEventListener('click', async () => {
    if (!activeId || !confirm('Stop this scan? Results so far are kept and you can resume it later from the history.')) return;
    pauseReq = true;
    await api('stop', { scan_id: activeId });
    log('■ Scan stopped. It can be resumed from the history.');
    if (!running) { activeId = null; buttons(); }
    refreshHistory();
  });

  async function runLoop(id) {
    if (running) return;
    running = true;
    pauseReq = false;
    activeId = id;
    $('pauseBtn').disabled = false;
    buttons();
    let busy = 0, idle = 0;

    try {
      while (!pauseReq) {
        const r = await api('run', { scan_id: id });
        if (!r.ok) { log('✖ ' + r.error); break; }
        if (r.busy) {
          if (++busy > 20) { log('✖ Another batch keeps running. Try again in a minute.'); break; }
          log('Another batch is still running — waiting…');
          await sleep(3000);
          continue;
        }
        busy = 0;
        setCounts(r.counts);
        $('current').textContent = r.last ? 'Last: ' + shorten(r.last, 80) : '';
        for (const n of r.notes || []) log(n);
        log(`Batch: ${r.processed} checked, ${r.discovered} new links discovered · ${r.counts.pending} pending`);
        if (r.done) {
          log('✔ Scan complete.' + (r.truncated ? ' (Max links limit reached.)' : ''));
          activeId = null;
          await openReport(id);
          break;
        }
        idle = (r.processed === 0 && r.discovered === 0) ? idle + 1 : 0;
        if (idle >= 5) { log('✖ No progress for several batches — stopping the loop.'); break; }
        await sleep(100);
      }
      if (pauseReq && activeId) log('⏸ Paused. Press Resume to continue.');
    } catch (e) {
      log('✖ ' + e.message);
    } finally {
      running = false;
      buttons();
      refreshHistory();
    }
  }

  // ---------------------------------------------------------------- history
  async function refreshHistory() {
    let r;
    try { r = await api('state'); } catch { return; }
    if (!r.ok) return;

    const tb = $('history').querySelector('tbody');
    tb.replaceChildren();
    if (!r.scans.length) {
      tb.append(el('tr', {}, el('td', { colspan: 9, class: 'muted', text: 'No scans yet.' })));
    }
    for (const s of r.scans) {
      const c = s.counts;
      const open = s.status !== 'completed';
      const live = s.active || (running && activeId === s.id);
      const label = s.status === 'completed' ? 'Completed' : live ? 'Running' : s.status === 'stopped' ? 'Stopped' : 'Interrupted';
      const cls = s.status === 'completed' ? 'b-working' : live ? 'b-running' : 'b-unverified';

      tb.append(el('tr', {},
        el('td', { text: s.id }),
        el('td', { text: fmtTime(s.created_at) }),
        el('td', { class: 'url', text: shorten(s.start_url, 60) }),
        el('td', {}, el('span', { class: 'badge ' + cls, text: label })),
        el('td', { text: `${c.checked}/${c.total}` }),
        el('td', { text: c.working }),
        el('td', { text: c.broken }),
        el('td', { text: c.unverified }),
        el('td', {},
          el('button', { class: 'linklike', type: 'button', text: 'Report', onclick: () => openReport(s.id) }),
          open && !live ? el('button', {
            class: 'linklike',
            type: 'button',
            text: 'Resume',
            onclick: async () => {
              const x = await api('resume', { scan_id: s.id });
              if (!x.ok) return alert(x.error);
              $('log').textContent = 'Resuming scan #' + s.id;
              showProgress(x.scan, x.counts);
              runLoop(s.id);
            }
          }) : null,
          el('a', { class: 'linklike', href: `?export=csv&scan=${s.id}&filter=all`, text: 'CSV' }),
          !live ? el('button', {
            class: 'linklike',
            type: 'button',
            text: 'Delete',
            onclick: async () => {
              if (!confirm(`Delete scan #${s.id} and all its results?`)) return;
              const x = await api('delete', { scan_id: s.id });
              if (!x.ok) return alert(x.error);
              if (rep.id === s.id) $('reportCard').hidden = true;
              refreshHistory();
            }
          }) : null
        )
      ));
    }

    const unfinished = r.scans.find(s => s.status !== 'completed' && s.counts.pending > 0);
    if (unfinished && !running && !activeId && $('progressCard').hidden) {
      activeId = unfinished.id;
      showProgress(unfinished, unfinished.counts);
      buttons();
      $('log').textContent = `Scan #${unfinished.id} is unfinished (${unfinished.counts.pending} links pending). Press Resume to continue.`;
    }
  }

  // ---------------------------------------------------------------- report
  function donut(parts) {
    const total = parts.reduce((a, p) => a + p.value, 0);
    const svg = document.createElementNS(NS, 'svg');
    svg.setAttribute('viewBox', '0 0 120 120');
    svg.setAttribute('width', '170');
    svg.setAttribute('height', '170');
    svg.setAttribute('role', 'img');
    svg.setAttribute('aria-label', 'Link classification');
    const R = 46, C = 2 * Math.PI * R;
    const mk = (cls, extra = {}) => {
      const c = document.createElementNS(NS, 'circle');
      for (const [k, v] of Object.entries({ cx: 60, cy: 60, r: R, 'stroke-width': 18, class: cls, ...extra })) {
        c.setAttribute(k, v);
      }
      return c;
    };
    svg.append(mk('seg-bg'));
    let off = 0;
    for (const p of parts) {
      if (!p.value) continue;
      const len = p.value / total * C;
      const c = mk('seg seg-' + p.key, {
        'stroke-dasharray': `${len} ${C - len}`,
        'stroke-dashoffset': -off,
        transform: 'rotate(-90 60 60)'
      });
      const t = document.createElementNS(NS, 'title');
      t.textContent = `${p.label}: ${p.value}`;
      c.append(t);
      svg.append(c);
      off += len;
    }
    const tx = document.createElementNS(NS, 'text');
    tx.setAttribute('x', 60);
    tx.setAttribute('y', 65);
    tx.setAttribute('text-anchor', 'middle');
    tx.textContent = total;
    svg.append(tx);
    return svg;
  }

  async function openReport(id) {
    const r = await api('summary', { scan_id: id });
    if (!r.ok) return alert(r.error);
    rep.id = id;
    rep.page = 1;
    const c = r.counts;
    $('reportCard').hidden = false;
    $('reportTitle').textContent = `Report — scan #${id} · ${shorten(r.scan.start_url, 70)}`;
    $('truncNote').hidden = !r.scan.truncated;

    rep.summary = { c, redirected: r.redirected };
    openReportTilesOnly();

    $('donut').replaceChildren(donut([
      { key: 'working', label: 'Working', value: c.working },
      { key: 'broken', label: 'Broken', value: c.broken },
      { key: 'unverified', label: 'Unverified', value: c.unverified }
    ]));

    const bars = $('codeBars');
    bars.replaceChildren(el('div', { class: 'muted small', text: 'Responses by HTTP status code' }));
    const max = Math.max(1, ...r.codes.map(x => x.c));
    for (const x of r.codes) {
      const f = el('i', { class: 'fill b-' + x.status });
      f.style.width = Math.max(1, x.c / max * 100) + '%';
      bars.append(el('div', { class: 'cbar' },
        el('span', { class: 'code', text: x.http_code || 'ERR' }),
        el('span', { class: 'track' }, f),
        el('span', { text: x.c })
      ));
    }
    await loadIssues();
    $('reportCard').scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  function openReportTilesOnly() {
    const { c, redirected } = rep.summary;
    const tile = (key, label, n, filter) => el('button', {
      type: 'button',
      class: `tile t-${key}` + (rep.filter === filter ? ' on' : ''),
      onclick: () => {
        $('filter').value = filter;
        rep.filter = filter;
        rep.page = 1;
        openReportTilesOnly();
        loadIssues();
      }
    }, el('span', { text: label }), el('b', { text: n }));

    $('tiles').replaceChildren(
      tile('working', 'Working', c.working, 'working'),
      tile('broken', 'Broken', c.broken, 'broken'),
      tile('unverified', 'Unverified', c.unverified, 'unverified'),
      tile('redirected', 'Redirected', redirected, 'redirected')
    );
  }

  async function loadIssues() {
    if (rep.id == null) return;
    const q = $('search').value.trim();
    const r = await api('issues', { scan_id: rep.id, filter: rep.filter, page: rep.page, q });
    if (!r.ok) return alert(r.error);
    rep.pages = r.pages;
    rep.page = r.page;
    $('csvLink').href = `?export=csv&scan=${rep.id}&filter=${encodeURIComponent(rep.filter === 'attention' ? 'attention' : rep.filter)}`;

    const tb = $('issues').querySelector('tbody');
    tb.replaceChildren();
    if (!r.rows.length) {
      tb.append(el('tr', {}, el('td', {
        colspan: 4,
        class: 'muted',
        text: rep.filter === 'attention' && !q ? 'No broken or unverified links. 🎉' : 'Nothing matches this filter.'
      })));
    }
    for (const x of r.rows) {
      const code = x.http_code ? String(x.http_code) : 'ERR';
      const details = el('div', {});
      if (x.error) details.append(el('div', { text: x.error }));
      if (x.chain.length) {
        const final = x.final_url || x.url;
        details.append(el('details', {},
          el('summary', { class: 'small', text: `↪ ${x.chain.length} redirect${x.chain.length > 1 ? 's' : ''} → ${shorten(final, 60)}` }),
          el('ol', { class: 'chain' },
            ...x.chain.map(h => el('li', { text: `${h.code} ${h.code === 301 || h.code === 308 ? '(permanent)' : '(temporary)'} → ${h.to}` })),
            el('li', { text: `Final: ${x.http_code || 'ERR'}  ${final}` })
          )
        ));
      }
      if (!x.error && !x.chain.length) details.append(el('span', { class: 'muted', text: '—' }));

      const src = el('div', { class: 'src' });
      for (const s of x.sources) {
        src.append(el('div', {}, el('a', { href: s, target: '_blank', rel: 'noopener noreferrer nofollow', text: shorten(s, 60) })));
      }
      if (x.source_count > x.sources.length) src.append(el('div', { text: `+ ${x.source_count - x.sources.length} more page(s)` }));
      if (!x.sources.length) src.append('start page / redirect');

      tb.append(el('tr', {},
        el('td', {}, el('span', { class: 'badge b-' + x.status, text: code })),
        el('td', { class: 'url' }, el('a', { href: x.url, target: '_blank', rel: 'noopener noreferrer nofollow', text: x.url })),
        el('td', {}, details),
        el('td', {}, src)
      ));
    }
    $('pageInfo').textContent = `${r.total} link${r.total === 1 ? '' : 's'} · page ${r.page} of ${r.pages}`;
    $('prevBtn').disabled = r.page <= 1;
    $('nextBtn').disabled = r.page >= r.pages;
  }

  $('filter').addEventListener('change', () => {
    rep.filter = $('filter').value;
    rep.page = 1;
    if (rep.summary) openReportTilesOnly();
    loadIssues();
  });

  let st;
  $('search').addEventListener('input', () => {
    clearTimeout(st);
    st = setTimeout(() => { rep.page = 1; loadIssues(); }, 300);
  });

  $('prevBtn').addEventListener('click', () => { if (rep.page > 1) { rep.page--; loadIssues(); } });
  $('nextBtn').addEventListener('click', () => { if (rep.page < rep.pages) { rep.page++; loadIssues(); } });

  buttons();
  refreshHistory();
})();