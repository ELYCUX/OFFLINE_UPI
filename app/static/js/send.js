(function () {
  const { api, esc, statusBadge, fmtTime, toast } = window.OfflinePay;
  let accounts = [];
  let activeRequest = null;

  const ORDER = ["CREATED", "IN_MESH", "RECEIVED_BY_BRIDGE", "VALIDATING", "PROCESSING", "SUCCESS"];

  function setPipeline(status) {
    const badge = document.getElementById("live-status-badge");
    badge.innerHTML = statusBadge(status);
    const stages = document.querySelectorAll("#state-pipeline .stage");
    const upper = String(status || "").toUpperCase();
    const isErr = ["FAILED", "REJECTED", "EXPIRED"].includes(upper);
    const idx = ORDER.indexOf(upper);
    stages.forEach((el, i) => {
      el.classList.remove("done", "active", "error");
      if (isErr) {
        if (i === stages.length - 1) el.classList.add("error");
        else if (i <= 2) el.classList.add("done");
      } else if (upper === "SUCCESS") {
        el.classList.add("done");
      } else if (i < idx) {
        el.classList.add("done");
      } else if (i === idx) {
        el.classList.add("active");
      }
    });
  }

  async function loadAccounts() {
    accounts = await api("/api/accounts");
    const strip = document.getElementById("send-accounts");
    strip.innerHTML = accounts.map((a) => `
      <div class="account-tile">
        <div>
          <div class="account-name">${esc(a.owner_name)}</div>
          <div class="account-num">${esc(a.account_number)} · ${esc(a.device_code || "no-dev")}</div>
        </div>
        <div class="account-bal">₹${esc(a.balance_inr)}</div>
      </div>
    `).join("");

    const senderSel = document.getElementById("sender-select");
    const recSel = document.getElementById("recipient-select");
    const prevS = senderSel.value;
    const prevR = recSel.value;
    const opts = accounts.map((a) => `<option value="${a.id}">${esc(a.owner_name)} (₹${esc(a.balance_inr)})</option>`).join("");
    senderSel.innerHTML = opts;
    recSel.innerHTML = opts;
    if (prevS) senderSel.value = prevS;
    else if (accounts[0]) senderSel.value = accounts[0].id;
    if (prevR) recSel.value = prevR;
    else if (accounts[1]) recSel.value = accounts[1].id;
  }

  function showActiveRequest(pr) {
    activeRequest = pr;
    document.getElementById("active-request-meta").style.display = "block";
    document.getElementById("meta-req-id").textContent = pr.request_id;
    document.getElementById("meta-pkt-id").textContent = pr.packet_id;
    document.getElementById("meta-idem").textContent = pr.idempotency_key;
    document.getElementById("meta-exp").textContent = new Date(pr.expires_at).toLocaleString();
    document.getElementById("envelope-preview").textContent = JSON.stringify(pr.envelope, null, 2);
    document.getElementById("btn-inject").disabled = false;
    setPipeline(pr.status);
  }

  async function createRequest() {
    const senderId = Number(document.getElementById("sender-select").value);
    const recipientId = Number(document.getElementById("recipient-select").value);
    const amount = document.getElementById("amount-input").value;
    const note = document.getElementById("note-input").value;
    if (senderId === recipientId) {
      toast("Sender and recipient must be different accounts.", "error");
      return null;
    }
    const pr = await api("/api/payments/create", {
      method: "POST",
      body: JSON.stringify({
        sender_account_id: senderId,
        recipient_account_id: recipientId,
        amount_inr: amount,
        note,
      }),
    });
    showActiveRequest(pr);
    toast(`Created & encrypted ${pr.request_id}`, "success");
    await loadPayments();
    return pr;
  }

  async function injectActive() {
    if (!activeRequest) return;
    const ttl = Number(document.getElementById("ttl-input").value) || 5;
    const btn = document.getElementById("btn-inject");
    btn.disabled = true;
    setPipeline("IN_MESH");
    try {
      const res = await api(`/api/payments/${encodeURIComponent(activeRequest.request_id)}/inject`, {
        method: "POST",
        body: JSON.stringify({ ttl, packet_loss_pct: 0, hop_delay_ms: 40, auto_settle: true }),
      });
      showActiveRequest(res.payment);

      const summary = document.getElementById("relay-summary");
      summary.style.display = "block";
      const dupInfo = (res.duplicate_bridge_deliveries || []).length
        ? ` · Extra bridges deduplicated: ${res.duplicate_bridge_deliveries.map((d) => d.bridge).join(", ")}`
        : "";
      summary.innerHTML = `
        <div class="feed-top">
          <strong>${res.mesh.delivered ? "Delivered via " + esc(res.mesh.winning_bridge) : "No Bridge Reached"}</strong>
          ${statusBadge(res.payment.status)}
        </div>
        <div class="feed-detail">
          Path: <span class="mono">${esc((res.mesh.best_path || []).join(" → ") || "—")}</span><br/>
          Return receipt path: <span class="mono">${esc((res.mesh.return_path || []).join(" → ") || "—")}</span><br/>
          Duplicates suppressed in mesh: ${res.mesh.duplicate_suppressions}${esc(dupInfo)}
          ${res.settlement && res.settlement.transaction ? `<br/>Ledger Ref: <span class="mono" style="color:#6ee7b7;">${esc(res.settlement.transaction.transaction_ref)}</span>` : ""}
          ${res.payment.rejection_reason ? `<br/><span style="color:#fda4af;">Reason: ${esc(res.payment.rejection_reason)}</span>` : ""}
        </div>
      `;

      const hopEl = document.getElementById("hop-trace");
      if (!res.mesh.hops.length) {
        hopEl.innerHTML = `<div class="empty-state">No hops recorded (${esc(res.mesh.status)}).</div>`;
      } else {
        hopEl.innerHTML = res.mesh.hops.map((h) => `
          <div class="feed-item">
            <div class="feed-top">
              <span class="mono">Hop ${h.hop}: ${esc(h.from)} &rarr; ${esc(h.to)}</span>
              ${statusBadge(h.status)}
            </div>
            <div class="feed-detail">Remaining TTL: ${h.ttl}</div>
          </div>
        `).join("");
      }

      toast(`Payment ${res.payment.status}`, res.payment.status === "SUCCESS" ? "success" : "error");
      await loadAccounts();
      await loadPayments();
    } catch (err) {
      toast(err.message, "error");
    } finally {
      btn.disabled = false;
    }
  }

  async function loadPayments() {
    const rows = await api("/api/payments?limit=25");
    const tbody = document.getElementById("payments-history-body");
    if (!rows.length) {
      tbody.innerHTML = `<tr><td colspan="7" class="empty-state">No payment requests created yet.</td></tr>`;
      return;
    }
    tbody.innerHTML = rows.map((p) => `
      <tr style="cursor:pointer;" data-req="${esc(p.request_id)}">
        <td class="mono" style="font-size:12px;">${esc(p.request_id)}</td>
        <td>${esc(p.sender_name)} &rarr; ${esc(p.recipient_name)}</td>
        <td class="mono">₹${esc(p.amount_inr)}</td>
        <td class="mono" style="font-size:12px; color:#94a3b8;">${esc(p.sender_device_code)}</td>
        <td class="mono" style="font-size:12px; color:#94a3b8;">${esc(p.bridge_device_code || "—")}</td>
        <td>${statusBadge(p.status)}</td>
        <td style="font-size:12px; color:#64748b;">${fmtTime(p.expires_at)}</td>
      </tr>
    `).join("");

    tbody.querySelectorAll("tr[data-req]").forEach((tr) => {
      tr.addEventListener("click", () => {
        const pr = rows.find((x) => x.request_id === tr.dataset.req);
        if (pr) showActiveRequest(pr);
      });
    });
  }

  document.getElementById("send-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await createRequest();
    } catch (err) {
      toast(err.message, "error");
    }
  });

  document.getElementById("btn-inject").addEventListener("click", injectActive);
  document.getElementById("btn-quick").addEventListener("click", async () => {
    try {
      const pr = await createRequest();
      if (pr) await injectActive();
    } catch (err) {
      toast(err.message, "error");
    }
  });
  document.getElementById("btn-refresh-payments").addEventListener("click", loadPayments);

  loadAccounts();
  loadPayments();
})();
