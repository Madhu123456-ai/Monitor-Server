function statusBadge(s) {
  const cls = s === 'healthy' ? 'badge-healthy' : s === 'warning' ? 'badge-warning' : 'badge-critical';
  return `<span class="badge ${cls}">${s || 'unknown'}</span>`;
}

function panelBadge(panel) {
  if (!panel || panel === 'none') return '<span class="badge bg-secondary">No panel</span>';
  return `<span class="badge bg-info text-dark">${panel}</span>`;
}

function buildServerSelect(servers, selectedId) {
  if (!servers || !servers.length) return '<option value="">No servers</option>';
  return servers.map(s =>
    `<option value="${s.id}" ${String(s.id) === String(selectedId) ? 'selected' : ''}>${s.name} (${s.ip_address})</option>`
  ).join('');
}

function renderLogTable(entries) {
  if (!entries || !entries.length) return '<p class="text-muted p-3">No log entries found.</p>';
  const hasAccess = entries.some(e => e.method);
  if (hasAccess) {
    return `<table class="table table-dark-custom table-sm mb-0"><thead><tr><th>Time</th><th>IP</th><th>Method</th><th>Path</th><th>Status</th></tr></thead><tbody>${
      entries.map(l => l.raw && !l.method ? `<tr><td colspan="5"><code class="small">${escapeHtml(l.raw)}</code></td></tr>` :
        `<tr><td>${escapeHtml((l.time||'').slice(0,24))}</td><td>${escapeHtml(l.ip||'-')}</td><td>${escapeHtml(l.method||'-')}</td><td>${escapeHtml(l.path||'-')}</td><td>${escapeHtml(l.status||'-')}</td></tr>`
      ).join('')
    }</tbody></table>`;
  }
  return `<div class="log-viewer p-3">${entries.map(l =>
    `<div class="log-line log-${l.level||'info'}"><code>${escapeHtml(l.raw||'')}</code></div>`
  ).join('')}</div>`;
}

function escapeHtml(str) {
  return String(str).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
}

function renderIoTable(stats) {
  if (!stats || !stats.length) return '<p class="text-muted">No I/O data</p>';
  return `<table class="table table-dark-custom table-sm"><thead><tr><th>Device</th><th>Read</th><th>Write</th><th>Util</th></tr></thead><tbody>${
    stats.map(i => `<tr><td>${escapeHtml(i.device)}</td><td>${i.tps || i.read_mb || '-'}</td><td>${i.write_kb || i.write_mb || '-'}</td><td>${i.util || '-'}</td></tr>`).join('')
  }</tbody></table>`;
}
