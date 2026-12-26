(function () {
  const { api, esc, statusBadge, fmtTime, toast, connectWS } = window.OfflinePay;
  let cy = null;
  let topology = null;
  let selectedNodeId = null;

  function nodeColor(n) {
    if (!n.is_online) return "#334155";
    if (n.has_internet) return "#8b5cf6";
    if (n.role === "user") return "#22d3ee";
    return "#3b82f6";
  }

  function renderCytoscape(topo) {
    const elements = [];
    for (const n of topo.nodes) {
      elements.push({
        data: {
          id: n.id,
          label: n.name + (n.has_internet ? " [BRIDGE]" : !n.is_online ? " [OFF]" : ""),
          color: nodeColor(n),
          border: n.has_internet && n.is_online ? "#c4b5fd" : n.is_online ? "#0f172a" : "#64748b",
          raw: n,
        },
        position: { x: n.position_x, y: n.position_y },
      });
    }
    for (const e of topo.edges) {
      elements.push({
        data: {
          id: e.id,
          source: e.source,
          target: e.target,
          lineColor: e.partitioned ? "#f43f5e" : e.active ? "#334155" : "#1e293b",
          lineStyle: e.partitioned ? "dashed" : "solid",
        },
      });
    }

    if (!cy) {
      cy = cytoscape({
        container: document.getElementById("cy"),
        elements,
        style: [
          {
            selector: "node",
            style: {
              "background-color": "data(color)",
              "border-color": "data(border)",
              "border-width": 3,
              label: "data(label)",
              color: "#e2e8f0",
              "font-size": 11,
              "font-family": "Inter, sans-serif",
              "text-valign": "bottom",
              "text-margin-y": 8,
              "text-outline-color": "#040812",
              "text-outline-width": 2,
              width: 38,
              height: 38,
            },
          },
          {
            selector: "node.pulse",
            style: {
              "background-color": "#10b981",
              "border-color": "#a7f3d0",
              "border-width": 5,
              width: 48,
              height: 48,
            },
          },
          {
            selector: "edge",
            style: {
              width: 2.2,
              "line-color": "data(lineColor)",
              "line-style": "data(lineStyle)",
              "curve-style": "bezier",
            },
          },
          {
            selector: "edge.active-hop",
            style: {
              width: 4,
              "line-color": "#22d3ee",
              "target-arrow-color": "#22d3ee",
            },
          },
          {
            selector: "edge.best-path",
            style: {
              width: 4.5,
              "line-color": "#10b981",
            },
          },
        ],
        layout: { name: "preset", fit: true, padding: 52 },
        minZoom: 0.45,
        maxZoom: 2.0,
      });

      cy.on("tap", "node", (evt) => {
        selectedNodeId = evt.target.id();
        renderInspector();
      });
    } else {
      cy.elements().remove();
      cy.add(elements);
      cy.fit(undefined, 52);
    }
  }

  function renderInspector() {
    const box = document.getElementById("node-inspector");
    if (!topology || !selectedNodeId) return;
    const n = topology.nodes.find((x) => x.id === selectedNodeId);
    if (!n) {
      box.innerHTML = `<div class="empty-state">Node not found.</div>`;
      return;
    }
    box.innerHTML = `
      <div class="feed-top" style="margin-bottom:8px;">
        <strong>${esc(n.name)}</strong>
        ${n.is_online ? statusBadge("ONLINE") : statusBadge("OFFLINE")}
      </div>
      <div class="mono" style="font-size:11.5px; color:#94a3b8; margin-bottom:10px;">${esc(n.device_code)} · key ${esc(n.key_id)}</div>
      <div class="grid grid-2" style="gap:8px; margin-bottom:12px;">
        <div class="feed-item"><div class="card-subtitle">Received</div><strong class="mono">${n.received_count}</strong></div>
        <div class="feed-item"><div class="card-subtitle">Forwarded</div><strong class="mono">${n.forwarded_count}</strong></div>
      </div>
      <div style="font-size:12px; color:#94a3b8; margin-bottom:12px;">
        Neighbors: <span class="mono">${esc(n.neighbors.join(", ") || "none")}</span>
      </div>
      <div class="btn-row">
        <button class="btn btn-sm" id="ins-toggle-online">${n.is_online ? "Disable Node" : "Enable Node"}</button>
        <button class="btn btn-sm btn-violet" id="ins-toggle-net">${n.has_internet ? "Remove Internet" : "Grant Internet"}</button>
        <button class="btn btn-sm btn-danger" id="ins-remove">Remove</button>
      </div>
    `;
    document.getElementById("ins-toggle-online").onclick = async () => {
      await api(`/api/mesh/nodes/${encodeURIComponent(n.device_code)}`, {
        method: "PATCH",
        body: JSON.stringify({ is_online: !n.is_online }),
      });
      await loadTopology();
    };
    document.getElementById("ins-toggle-net").onclick = async () => {
      await api(`/api/mesh/nodes/${encodeURIComponent(n.device_code)}`, {
        method: "PATCH",
        body: JSON.stringify({ has_internet: !n.has_internet }),
      });
      await loadTopology();
    };
    document.getElementById("ins-remove").onclick = async () => {
      await api(`/api/mesh/nodes/${encodeURIComponent(n.device_code)}`, { method: "DELETE" });
      selectedNodeId = null;
      box.innerHTML = `<div class="empty-state">Node removed.</div>`;
      await loadTopology();
    };
  }

  async function animateHops(hops, bestPath) {
    if (!cy) return;
    cy.edges().removeClass("active-hop best-path");
    cy.nodes().removeClass("pulse");

    for (const h of hops) {
      const edgeA = cy.getElementById(`${h.from}__${h.to}`);
      const edgeB = cy.getElementById(`${h.to}__${h.from}`);
      const edge = edgeA.length ? edgeA : edgeB;
      const toNode = cy.getElementById(h.to);
      if (edge.length) edge.addClass("active-hop");
      if (toNode.length) toNode.addClass("pulse");
      await new Promise((r) => setTimeout(r, 240));
      if (edge.length) edge.removeClass("active-hop");
      if (toNode.length) toNode.removeClass("pulse");
    }

    if (bestPath && bestPath.length > 1) {
      for (let i = 0; i < bestPath.length - 1; i++) {
        const a = bestPath[i];
        const b = bestPath[i + 1];
        const e1 = cy.getElementById(`${a}__${b}`);
        const e2 = cy.getElementById(`${b}__${a}`);
        const edge = e1.length ? e1 : e2;
        if (edge.length) edge.addClass("best-path");
      }
    }
  }

  async function loadTopology() {
    topology = await api("/api/mesh/nodes");
    renderCytoscape(topology);
    if (selectedNodeId) renderInspector();

    const pauseBtn = document.getElementById("btn-sim-pause");
    pauseBtn.textContent = topology.paused ? "Resume Mesh" : "Pause Mesh";
    const partBtn = document.getElementById("btn-sim-partition");
    partBtn.textContent = topology.partition_active ? "Heal Partition" : "Simulate Partition";

    const badge = document.getElementById("mesh-state-badge");
    if (topology.paused) badge.innerHTML = `<span class="badge badge-warning">PAUSED</span>`;
    else if (topology.partition_active) badge.innerHTML = `<span class="badge badge-danger">PARTITIONED</span>`;
    else badge.innerHTML = `<span class="badge badge-success">ACTIVE · ${topology.bridge_count} BRIDGES</span>`;

    const srcSel = document.getElementById("sim-source");
    const prev = srcSel.value;
    srcSel.innerHTML = topology.nodes.map((n) => `<option value="${esc(n.device_code)}">${esc(n.name)}</option>`).join("");
    if (prev && topology.nodes.some((n) => n.device_code === prev)) srcSel.value = prev;
  }

  async function loadMeshLogs() {
    const logs = await api("/api/logs?kind=mesh&limit=30");
    const feed = document.getElementById("mesh-events-feed");
    if (!logs.length) {
      feed.innerHTML = `<div class="empty-state">No mesh events yet. Click "Send Demo Packet" to run gossip propagation.</div>`;
      return;
    }
    feed.innerHTML = logs.map((l) => `
      <div class="feed-item">
        <div class="feed-top">
          <strong>${esc(l.event_type)}</strong>
          <span>${statusBadge(l.status)} <span style="font-size:11px; color:#64748b; margin-left:6px;">${fmtTime(l.timestamp)}</span></span>
        </div>
        <div class="feed-detail">${esc(l.detail)}</div>
      </div>
    `).join("");
  }

  document.getElementById("btn-sim-start").addEventListener("click", async () => {
    const btn = document.getElementById("btn-sim-start");
    btn.disabled = true;
    try {
      const res = await api("/api/mesh/simulate", {
        method: "POST",
        body: JSON.stringify({
          source_node: document.getElementById("sim-source").value,
          ttl: Number(document.getElementById("sim-ttl").value) || 5,
          packet_loss_pct: Number(document.getElementById("sim-loss").value) || 0,
          hop_delay_ms: 40,
          auto_settle: true,
        }),
      });
      await animateHops(res.mesh.hops || [], res.mesh.best_path || []);
      toast(
        res.mesh.delivered
          ? `Delivered via ${res.mesh.winning_bridge} (${res.mesh.best_path.length - 1} hops)`
          : `Not delivered: ${res.mesh.status}`,
        res.mesh.delivered ? "success" : "error"
      );
      await loadTopology();
      await loadMeshLogs();
    } catch (err) {
      toast(err.message, "error");
    } finally {
      btn.disabled = false;
    }
  });

  document.getElementById("btn-sim-pause").addEventListener("click", async () => {
    await api(`/api/mesh/pause?paused=${!topology.paused}`, { method: "POST" });
    await loadTopology();
    await loadMeshLogs();
  });

  document.getElementById("btn-sim-partition").addEventListener("click", async () => {
    await api("/api/mesh/partition", {
      method: "POST",
      body: JSON.stringify({ partition_enabled: !topology.partition_active }),
    });
    await loadTopology();
    await loadMeshLogs();
  });

  document.getElementById("btn-sim-reset").addEventListener("click", async () => {
    await api("/api/mesh/reset", { method: "POST" });
    selectedNodeId = null;
    document.getElementById("node-inspector").innerHTML = `<div class="empty-state">Network reset to default 9-node topology.</div>`;
    toast("Mesh network reset", "success");
    await loadTopology();
    await loadMeshLogs();
  });

  document.getElementById("add-node-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const name = document.getElementById("new-node-name").value.trim();
    const rawNb = document.getElementById("new-node-neighbors").value.trim();
    const neighbors = rawNb ? rawNb.split(",").map((s) => s.trim()).filter(Boolean) : [];
    const hasInternet = document.getElementById("new-node-internet").checked;
    try {
      await api("/api/mesh/nodes", {
        method: "POST",
        body: JSON.stringify({ name, neighbors, has_internet: hasInternet, is_bridge: hasInternet }),
      });
      document.getElementById("add-node-form").reset();
      toast(`Added node "${name}"`, "success");
      await loadTopology();
      await loadMeshLogs();
    } catch (err) {
      toast(err.message, "error");
    }
  });

  document.getElementById("btn-refresh-mesh-logs").addEventListener("click", loadMeshLogs);

  let timer = null;
  connectWS("mesh", () => {
    clearTimeout(timer);
    timer = setTimeout(loadMeshLogs, 400);
  });

  loadTopology();
  loadMeshLogs();
})();
