/* Shared OfflinePay frontend utilities, API wrapper, and WebSocket hub */
window.OfflinePay = (function () {
  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function toast(message, kind = "info") {
    let container = document.getElementById("toast-container");
    if (!container) {
      container = document.createElement("div");
      container.id = "toast-container";
      container.className = "toast-container";
      document.body.appendChild(container);
    }
    const el = document.createElement("div");
    el.className = `toast ${kind}`;
    el.textContent = message;
    container.appendChild(el);
    setTimeout(() => {
      el.style.opacity = "0";
      el.style.transition = "opacity 0.25s ease";
      setTimeout(() => el.remove(), 260);
    }, 3600);
  }

  async function api(url, options = {}) {
    const opts = {
      headers: { "Content-Type": "application/json", ...(options.headers || {}) },
      ...options,
    };
    const res = await fetch(url, opts);
    let data = null;
    try {
      data = await res.json();
    } catch {
      data = null;
    }
    if (!res.ok) {
      const msg =
        (data && data.detail && (data.detail.message || data.detail)) ||
        `Request failed (${res.status})`;
      const err = new Error(typeof msg === "string" ? msg : JSON.stringify(msg));
      err.status = res.status;
      err.payload = data;
      throw err;
    }
    return data;
  }

  function statusBadge(status) {
    const s = String(status || "").toUpperCase();
    let cls = "badge-muted";
    if (["SUCCESS", "VERIFIED", "DEDUPLICATED", "OK", "DELIVERED", "ONLINE", "PASS"].includes(s)) cls = "badge-success";
    else if (["FAILED", "REJECTED", "EXPIRED", "ERROR", "HIGH", "LOST", "OFFLINE", "DROPPED"].includes(s)) cls = "badge-danger";
    else if (["IN_MESH", "RECEIVED_BY_BRIDGE", "VALIDATING", "PROCESSING", "BRIDGE_RECEIVED", "FORWARDED"].includes(s)) cls = "badge-info";
    else if (["CREATED", "MULTI_BRIDGE", "PARTITIONED", "WARNING"].includes(s)) cls = "badge-warning";
    return `<span class="badge ${cls}">${esc(s)}</span>`;
  }

  function fmtTime(iso) {
    if (!iso) return "—";
    try {
      return new Date(iso).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
    } catch {
      return iso;
    }
  }

  function connectWS(channel, onMessage) {
    const proto = location.protocol === "https:" ? "wss" : "ws";
    const ws = new WebSocket(`${proto}://${location.host}/ws/${channel}`);
    const dot = document.getElementById("ws-dot");
    const label = document.getElementById("ws-label");

    ws.addEventListener("open", () => {
      if (dot) dot.className = "dot online";
      if (label) label.textContent = "Live";
    });
    ws.addEventListener("message", (ev) => {
      try {
        const msg = JSON.parse(ev.data);
        if (onMessage) onMessage(msg);
      } catch { /* ignore */ }
    });
    ws.addEventListener("close", () => {
      if (dot) dot.className = "dot warn";
      if (label) label.textContent = "Reconnecting";
      setTimeout(() => connectWS(channel, onMessage), 3000);
    });
    return ws;
  }

  document.addEventListener("DOMContentLoaded", () => {
    const menuBtn = document.getElementById("menu-btn");
    const sidebar = document.getElementById("sidebar");
    if (menuBtn && sidebar) {
      menuBtn.addEventListener("click", () => sidebar.classList.toggle("open"));
    }
  });

  return { esc, toast, api, statusBadge, fmtTime, connectWS };
})();
