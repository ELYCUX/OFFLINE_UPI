(function () {
  const { api, esc, statusBadge, fmtTime } = window.OfflinePay;
  let allTxs = [];

  function renderTxs() {
    const q = document.getElementById("tx-search").value.trim().toLowerCase();
    const st = document.getElementById("tx-filter").value;
    const filtered = allTxs.filter((t) => {
      if (st && t.status !== st) return false;
      if (!q) return true;
      return `${t.transaction_ref} ${t.request_id} ${t.sender_name} ${t.recipient_name} ${t.bridge_device_code || ""}`
        .toLowerCase()
        .includes(q);
    });
    const body = document.getElementById("tx-body");
    if (!filtered.length) {
      body.innerHTML = `<tr><td colspan="8" class="empty-state">No matching transactions.</td></tr>`;
      return;
    }
    body.innerHTML = filtered.map((t) => `
      <tr>
        <td class="mono" style="font-size:12px;">${esc(t.transaction_ref)}</td>
        <td class="mono" style="font-size:12px; color:#94a3b8;">${esc(t.request_id || "—")}</td>
        <td>${esc(t.sender_name || "—")} &rarr; ${esc(t.recipient_name || "—")}</td>
        <td class="mono">₹${esc(t.amount_inr)}</td>
        <td class="mono" style="font-size:12px; color:#94a3b8;">${esc(t.bridge_device_code || "—")}</td>
        <td class="mono" style="font-size:11px; color:#64748b; max-width:140px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;" title="${esc(t.idempotency_key)}">${esc(t.idempotency_key)}</td>
        <td>${statusBadge(t.status)}</td>
        <td style="font-size:12px; color:#64748b;">${fmtTime(t.processed_at)}</td>
      </tr>
    `).join("");
  }

  async function loadAll() {
    const [txs, ledger] = await Promise.all([api("/api/transactions?limit=200"), api("/api/ledger?limit=200")]);
    allTxs = txs;
    renderTxs();

    let debits = 0;
    let credits = 0;
    const ledgerBody = document.getElementById("ledger-body");
    if (!ledger.length) {
      ledgerBody.innerHTML = `<tr><td colspan="7" class="empty-state">No ledger entries yet.</td></tr>`;
    } else {
      ledgerBody.innerHTML = ledger.map((e) => {
        if (e.entry_type === "DEBIT") debits += e.amount_paise;
        else credits += e.amount_paise;
        const typeBadge = e.entry_type === "DEBIT"
          ? `<span class="badge badge-danger">DEBIT</span>`
          : `<span class="badge badge-success">CREDIT</span>`;
        return `
          <tr>
            <td class="mono" style="font-size:12px;">${esc(e.transaction_ref)}</td>
            <td>${esc(e.owner_name)} <span class="mono" style="font-size:11px; color:#64748b;">(${esc(e.account_number)})</span></td>
            <td>${typeBadge}</td>
            <td class="mono">₹${esc(e.amount_inr)}</td>
            <td class="mono" style="color:#7dd3fc;">₹${esc(e.balance_after_inr)}</td>
            <td style="color:#94a3b8; font-size:12px;">${esc(e.description)}</td>
            <td style="font-size:12px; color:#64748b;">${fmtTime(e.created_at)}</td>
          </tr>
        `;
      }).join("");
    }

    const chk = document.getElementById("ledger-balance-check");
    if (debits === credits) {
      chk.className = "badge badge-success";
      chk.textContent = `BALANCED: DEBIT ₹${(debits / 100).toFixed(2)} = CREDIT ₹${(credits / 100).toFixed(2)}`;
    } else {
      chk.className = "badge badge-danger";
      chk.textContent = `IMBALANCED: D=${debits} C=${credits}`;
    }
  }

  document.getElementById("tx-search").addEventListener("input", renderTxs);
  document.getElementById("tx-filter").addEventListener("change", renderTxs);
  document.getElementById("btn-tx-refresh").addEventListener("click", loadAll);
  loadAll();
})();
