(function () {
  const { api, esc, statusBadge, fmtTime, connectWS } = window.OfflinePay;
  let activityChart = null;
  let healthChart = null;

  function renderActivityChart(series) {
    const ctx = document.getElementById("activityChart");
    if (!ctx || typeof Chart === "undefined") return;
    const labels = series.labels.length ? series.labels : ["No data"];
    const success = series.success.length ? series.success : [0];
    const failed = series.failed.length ? series.failed : [0];

    if (activityChart) activityChart.destroy();
    activityChart = new Chart(ctx, {
      type: "bar",
      data: {
        labels,
        datasets: [
          {
            label: "Settled",
            data: success,
            backgroundColor: "rgba(34, 211, 238, 0.72)",
            borderRadius: 6,
          },
          {
            label: "Failed",
            data: failed,
            backgroundColor: "rgba(244, 63, 94, 0.65)",
            borderRadius: 6,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
          legend: { labels: { color: "#94a3b8", boxWidth: 10 } },
        },
        scales: {
          x: { ticks: { color: "#64748b" }, grid: { color: "rgba(148,163,184,0.06)" } },
          y: { beginAtZero: true, ticks: { color: "#64748b", precision: 0 }, grid: { color: "rgba(148,163,184,0.08)" } },
        },
      },
    });
  }

  function renderHealthChart(health) {
    const ctx = document.getElementById("healthChart");
    if (!ctx || typeof Chart === "undefined") return;
    if (healthChart) healthChart.destroy();
    healthChart = new Chart(ctx, {
      type: "doughnut",
      data: {
        labels: ["Internet Bridges", "Active Relays / Users", "Offline Nodes"],
        datasets: [
          {
            data: [health.bridges, health.relays, health.offline_nodes],
            backgroundColor: ["#8b5cf6", "#22d3ee", "#334155"],
            borderColor: "#0d1424",
            borderWidth: 3,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        cutout: "66%",
        plugins: {
          legend: { position: "bottom", labels: { color: "#94a3b8", boxWidth: 10, padding: 14 } },
        },
      },
    });
  }

  async function loadStats() {
    try {
      const s = await api("/api/dashboard/stats");
      document.getElementById("kpi-accounts").textContent = s.total_accounts;
      document.getElementById("kpi-total-tx").textContent = s.total_transactions;
      document.getElementById("kpi-success-tx").textContent = s.successful_transactions;
      document.getElementById("kpi-failed-tx").textContent = s.failed_transactions;
      document.getElementById("kpi-nodes").textContent = `${s.active_mesh_nodes}/${s.total_mesh_nodes}`;
      document.getElementById("kpi-bridges").textContent = s.available_bridges;
      document.getElementById("kpi-volume").textContent = `₹${s.total_volume_inr}`;
      document.getElementById("kpi-incidents").textContent = s.security_incidents;

      renderActivityChart(s.activity_series);
      renderHealthChart(s.network_health);

      const accEl = document.getElementById("account-summary");
      accEl.innerHTML = s.accounts.map((a) => `
        <div class="account-tile">
          <div>
            <div class="account-name">${esc(a.owner_name)}</div>
            <div class="account-num">${esc(a.account_number)}</div>
          </div>
          <div class="account-bal">₹${esc(a.balance_inr)}</div>
        </div>
      `).join("");

      const txBody = document.getElementById("recent-tx-body");
      if (!s.recent_transactions.length) {
        txBody.innerHTML = `<tr><td colspan="5" class="empty-state">No transactions yet. Create a transfer on the Send Money page.</td></tr>`;
      } else {
        txBody.innerHTML = s.recent_transactions.map((t) => `
          <tr>
            <td class="mono" style="font-size:12px;">${esc(t.transaction_ref)}</td>
            <td>${esc(t.sender_name || "—")} &rarr; ${esc(t.recipient_name || "—")}</td>
            <td class="mono">₹${esc(t.amount_inr)}</td>
            <td class="mono" style="font-size:12px; color:#94a3b8;">${esc(t.bridge_device_code || "—")}</td>
            <td>${statusBadge(t.status)}</td>
          </tr>
        `).join("");
      }

      const secFeed = document.getElementById("recent-sec-feed");
      if (!s.recent_security_events.length) {
        secFeed.innerHTML = `<div class="empty-state">No security events logged yet.</div>`;
      } else {
        secFeed.innerHTML = s.recent_security_events.map((e) => `
          <div class="feed-item">
            <div class="feed-top">
              <strong>${esc(e.event_type)}</strong>
              <span style="font-size:11px; color:#64748b;">${fmtTime(e.created_at)}</span>
            </div>
            <div class="feed-detail">${esc(e.detail)}</div>
          </div>
        `).join("");
      }
    } catch (err) {
      console.error(err);
    }
  }

  let debounce = null;
  connectWS("global", () => {
    clearTimeout(debounce);
    debounce = setTimeout(loadStats, 350);
  });

  loadStats();
})();
