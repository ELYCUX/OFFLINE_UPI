(function () {
  const { api, esc, statusBadge, fmtTime, toast } = window.OfflinePay;
  const results = [];

  function renderResults() {
    const body = document.getElementById("lab-results-body");
    if (!results.length) {
      body.innerHTML = `<tr><td colspan="7" class="empty-state">No lab runs yet.</td></tr>`;
      return;
    }
    body.innerHTML = results.map((r) => `
      <tr>
        <td><strong>${esc(r.attack_type)}</strong></td>
        <td class="mono" style="font-size:11.5px; color:#94a3b8;">${esc(r.request_id || "—")}</td>
        <td style="font-size:12px; color:#cbd5e1; max-width:220px;">${esc(r.validation_performed)}</td>
        <td>${statusBadge(r.expected_result)}</td>
        <td>${r.passed ? `<span class="badge badge-success">${esc(r.actual_result)}</span>` : `<span class="badge badge-danger">${esc(r.actual_result)}</span>`}</td>
        <td style="font-size:12px; color:#94a3b8; max-width:280px;">${esc(r.detail)}</td>
        <td style="font-size:11.5px; color:#64748b;">${fmtTime(r.timestamp)}</td>
      </tr>
    `).join("");
  }

  async function runAttack(attackType, btn) {
    if (btn) btn.disabled = true;
    try {
      const res = await api("/api/security/run", {
        method: "POST",
        body: JSON.stringify({ attack_type: attackType, amount_inr: "10.00" }),
      });
      results.unshift(res);
      renderResults();
      toast(`${res.attack_type}: ${res.actual_result}`, res.passed ? "success" : "error");
      await loadSidePanels();
    } catch (err) {
      toast(err.message, "error");
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  async function loadSidePanels() {
    const [nonces, logs] = await Promise.all([
      api("/api/security/nonces?limit=25"),
      api("/api/logs?kind=security&limit=25"),
    ]);

    const nonceBody = document.getElementById("nonce-body");
    nonceBody.innerHTML = nonces.length
      ? nonces.map((n) => `
          <tr>
            <td class="mono" style="font-size:11px; max-width:120px; overflow:hidden; text-overflow:ellipsis;" title="${esc(n.nonce)}">${esc(n.nonce)}</td>
            <td class="mono" style="font-size:11px;">${esc(n.request_id)}</td>
            <td class="mono" style="font-size:11px; color:#94a3b8;">${esc(n.sender_device_code)}</td>
            <td style="font-size:11px; color:#64748b;">${fmtTime(n.consumed_at)}</td>
          </tr>
        `).join("")
      : `<tr><td colspan="4" class="empty-state">No nonces consumed yet.</td></tr>`;

    const secFeed = document.getElementById("sec-log-feed");
    secFeed.innerHTML = logs.length
      ? logs.map((e) => `
          <div class="feed-item">
            <div class="feed-top">
              <strong>${esc(e.event_type)}</strong>
              <span>${statusBadge(e.status)} <span style="font-size:11px; color:#64748b;">${fmtTime(e.timestamp)}</span></span>
            </div>
            <div class="feed-detail">${esc(e.detail)}</div>
          </div>
        `).join("")
      : `<div class="empty-state">No security logs yet.</div>`;
  }

  document.querySelectorAll("[data-attack]").forEach((btn) => {
    btn.addEventListener("click", () => runAttack(btn.dataset.attack, btn));
  });

  document.getElementById("btn-run-all-lab").addEventListener("click", async () => {
    const btn = document.getElementById("btn-run-all-lab");
    btn.disabled = true;
    const all = ["encrypt_decrypt", "tamper", "signature", "replay", "expired", "duplicate", "concurrent", "nonce"];
    for (const a of all) {
      await runAttack(a);
    }
    btn.disabled = false;
  });

  document.getElementById("btn-clear-lab").addEventListener("click", () => {
    results.length = 0;
    renderResults();
  });

  loadSidePanels();
})();
