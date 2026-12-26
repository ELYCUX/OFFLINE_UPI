(function () {
  const { api, esc, statusBadge, toast, connectWS } = window.OfflinePay;
  let outcomeChart = null;
  let latencyChart = null;

  function renderCharts(r) {
    const oCtx = document.getElementById("outcomeChart");
    if (oCtx && typeof Chart !== "undefined") {
      if (outcomeChart) outcomeChart.destroy();
      outcomeChart = new Chart(oCtx, {
        type: "doughnut",
        data: {
          labels: ["Settled (1x)", "Deduplicated", "Rejected / Error", "Lost Packet"],
          datasets: [{
            data: [r.successful_submissions, r.duplicate_submissions, r.rejected_submissions, r.lost_packets],
            backgroundColor: ["#10b981", "#22d3ee", "#f43f5e", "#f59e0b"],
            borderColor: "#0d1424",
            borderWidth: 3,
          }],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          cutout: "62%",
          plugins: { legend: { position: "bottom", labels: { color: "#94a3b8", boxWidth: 10 } } },
        },
      });
    }

    const lCtx = document.getElementById("latencyChart");
    if (lCtx && typeof Chart !== "undefined") {
      if (latencyChart) latencyChart.destroy();
      const lats = r.latencies || [];
      latencyChart = new Chart(lCtx, {
        type: "line",
        data: {
          labels: lats.map((_, i) => `#${i + 1}`),
          datasets: [{
            label: "Latency (ms)",
            data: lats,
            borderColor: "#22d3ee",
            backgroundColor: "rgba(34, 211, 238, 0.14)",
            fill: true,
            tension: 0.25,
            pointRadius: 2,
          }],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          plugins: { legend: { labels: { color: "#94a3b8" } } },
          scales: {
            x: { ticks: { color: "#64748b", maxTicksLimit: 10 }, grid: { color: "rgba(148,163,184,0.06)" } },
            y: { beginAtZero: true, ticks: { color: "#64748b" }, grid: { color: "rgba(148,163,184,0.08)" } },
          },
        },
      });
    }
  }

  function renderResult(r) {
    document.getElementById("exp-total").textContent = r.total_submissions;
    document.getElementById("exp-debits").textContent = r.actual_debits;
    document.getElementById("exp-credits").textContent = r.actual_credits;
    document.getElementById("exp-time").textContent = `${r.processing_time_ms} ms`;
    document.getElementById("exp-throughput").textContent = `${r.throughput_rps} req/s · p50 ${r.latency_p50_ms}ms · p95 ${r.latency_p95_ms}ms`;

    const st = document.getElementById("exp-status");
    st.className = r.exactly_once_verified ? "badge badge-success" : "badge badge-danger";
    st.textContent = r.exactly_once_verified ? "EXACTLY-ONCE VERIFIED" : "INVARIANT BROKEN";

    document.getElementById("exp-summary-line").textContent =
      `Request ${r.request_id}: ${r.successful_submissions} settled, ${r.duplicate_submissions} deduplicated, ${r.rejected_submissions} rejected, ${r.actual_debits} DB debit(s).`;

    const tbody = document.getElementById("exp-samples-body");
    tbody.innerHTML = (r.samples || []).map((s) => `
      <tr>
        <td class="mono">#${s.index + 1}</td>
        <td class="mono" style="font-size:12px; color:#94a3b8;">${esc(s.bridge)}</td>
        <td>${statusBadge(s.outcome)}</td>
        <td class="mono" style="font-size:12px;">${esc(s.transaction_ref || s.error || "—")}</td>
        <td class="mono">${s.latency_ms}</td>
      </tr>
    `).join("");

    renderCharts(r);
  }

  document.getElementById("exp-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const btn = document.getElementById("btn-exp-run");
    const st = document.getElementById("exp-status");
    btn.disabled = true;
    st.className = "badge badge-info";
    st.textContent = "RUNNING…";
    try {
      const res = await api("/api/experiments/concurrency", {
        method: "POST",
        body: JSON.stringify({
          num_bridges: Number(document.getElementById("exp-bridges").value) || 5,
          concurrent_submissions: Number(document.getElementById("exp-threads").value) || 10,
          amount_inr: document.getElementById("exp-amount").value || "50.00",
          latency_ms: Number(document.getElementById("exp-latency").value) || 0,
          packet_loss_pct: Number(document.getElementById("exp-loss").value) || 0,
        }),
      });
      renderResult(res);
      toast(`Completed: ${res.actual_debits} debit across ${res.total_submissions} concurrent submissions.`, "success");
    } catch (err) {
      st.className = "badge badge-danger";
      st.textContent = "ERROR";
      toast(err.message, "error");
    } finally {
      btn.disabled = false;
    }
  });

  document.getElementById("btn-exp-stop").addEventListener("click", async () => {
    await api("/api/experiments/stop", { method: "POST" });
    toast("Stop signal sent.", "info");
  });

  document.getElementById("btn-exp-reset").addEventListener("click", () => {
    ["exp-total", "exp-debits", "exp-credits", "exp-time"].forEach((id) => (document.getElementById(id).textContent = "—"));
    document.getElementById("exp-throughput").textContent = "—";
    document.getElementById("exp-status").className = "badge badge-info";
    document.getElementById("exp-status").textContent = "READY";
    document.getElementById("exp-samples-body").innerHTML = `<tr><td colspan="5" class="empty-state">Reset complete.</td></tr>`;
    if (outcomeChart) outcomeChart.destroy();
    if (latencyChart) latencyChart.destroy();
  });

  connectWS("experiments", (msg) => {
    if (msg.type === "EXPERIMENT_STARTED") {
      document.getElementById("exp-status").textContent = `RUNNING (${msg.payload.concurrent_submissions})`;
    }
  });
})();
