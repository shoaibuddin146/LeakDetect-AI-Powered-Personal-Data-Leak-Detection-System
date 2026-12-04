// Near-real-time dashboard: polls /api/stats every 8 seconds.
// Uses textContent everywhere because detection data comes from the internet (untrusted).
(function () {
  function cell(text) { const td = document.createElement('td'); td.textContent = text; return td; }

  async function refresh() {
    try {
      const r = await fetch('/api/stats', { headers: { Accept: 'application/json' } });
      if (!r.ok) return;
      const data = await r.json();

      for (const [k, v] of Object.entries(data.stats)) {
        const el = document.getElementById('stat-' + k);
        if (el) el.textContent = v;
      }

      const body = document.getElementById('recent-body');
      if (body) {
        body.replaceChildren(...data.recent.map(d => {
          const tr = document.createElement('tr');
          const badge = document.createElement('span');
          badge.className = 'badge badge-' + d.risk;
          badge.textContent = d.risk;
          const risk = document.createElement('td'); risk.appendChild(badge);
          const link = document.createElement('a');
          link.href = window.DETAIL_URL_BASE + '/' + d.id;
          link.className = 'btn btn-secondary';
          link.style.padding = '0.25rem 0.75rem';
          link.textContent = 'View';
          const act = document.createElement('td'); act.appendChild(link);
          tr.append(risk, cell(d.type), cell(d.matched), cell(d.detected_at), act);
          return tr;
        }));
        if (!data.recent.length) {
          const tr = document.createElement('tr');
          const td = cell('No detections for your currently monitored items.');
          td.colSpan = 5;
          tr.appendChild(td);
          body.replaceChildren(tr);
        }
      }

      const sb = document.getElementById('sources-body');
      if (sb && data.sources.length) {
        sb.replaceChildren(...data.sources.map(s => {
          const tr = document.createElement('tr');
          tr.append(cell(s.name), cell(s.status), cell(s.checked_at), cell(s.message));
          return tr;
        }));
      }
    } catch (e) { /* offline or logged out: ignore and retry */ }
  }

  setInterval(refresh, 8000);
})();
