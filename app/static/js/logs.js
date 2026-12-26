(function () {
  const { api, esc, statusBadge, fmtTime, connectWS } = window.OfflinePay;
  let cached = [];

  function render() {
    const q = document.getElementById("log-search").value.trim().toLowerCase();
    const rows = cached.filter((l) => {
      if (!q) return true;
      return `${l.event_type} ${l.request_id || ""} ${l.node || ""} ${l.detail}`.toLowerCase().includes(q);
    });
    const body = document.getElementById("logs-body");
    if (!rows.length) {
      body.innerHTML = `<tr><td colspan="7" class="empty-state">No log records found.</td></tr>`;
      return;
    }
    body.innerHTML = rows.map((l) => `
      <tr>
        <td class="mono" style="font-size:11.5px; color:#64748b; white-space:nowrap;">${fmtTime(l.timestamp)}</td>
        <td><span class="badge ${l.stream === "SECURITY" ? "badge-violet" : "badge-info"}">${esc(l.stream)}</span></td>
        <td class="mono" style="font-size:12px;">${esc(l.event_type)}</td>
        <td class="mono" style="font-size:11.5px; color:#94a3b8;">${esc(l.request_id || "—")}</td>
        <td class="mono" style="font-size:11.5px; color:#94a3b8;">${esc(l.node || "—")}</td>
        <td>${statusBadge(l.status)}</td>
        <td style="font-size:12px; color:#cbd5e1;">${esc(l.detail)}</td>
      </tr>
    `).join("");
  }

  async function loadLogs() {
    const kind = document.getElementById("log-kind").value;
    cached = await api(`/api/logs?kind=${encodeURIComponent(kind)}&limit=150`);
    render();
  }

  document.getElementById("log-kind").addEventListener("change", loadLogs);
  document.getElementById("log-search").addEventListener("input", render);
  document.getElementById("btn-logs-refresh").addEventListener("click", loadLogs);

  let timer = null;
  connectWS("global", () => {
    clearTimeout(timer);
    timer = setTimeout(loadLogs, 500);
  });

  loadLogs();
})();
