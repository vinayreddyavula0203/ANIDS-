(() => {
  "use strict";

  let packetFilter = "all";
  let lastPackets = [];
  let mlChipsRendered = false;
  let toastTimer = null;

  const $ = (id) => document.getElementById(id);

  function escapeHtml(str) {
    if (str === null || str === undefined) return "";
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function formatUptime(sec) {
    const h = String(Math.floor(sec / 3600)).padStart(2, "0");
    const m = String(Math.floor((sec % 3600) / 60)).padStart(2, "0");
    const s = String(sec % 60).padStart(2, "0");
    return `${h}:${m}:${s}`;
  }

  function showToast(msg, isError = false) {
    const el = $("toast");
    el.textContent = msg;
    el.className = isError ? "toast error" : "toast";
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.add("hidden"), 4200);
  }

  function severityClass(sev) {
    if (sev === "CRITICAL") return "pill-critical";
    if (sev === "HIGH") return "pill-high";
    return "pill-medium";
  }

  function drawThroughputChart(history) {
    const canvas = $("throughputChart");
    const ctx = canvas.getContext("2d");
    const dpr = window.devicePixelRatio || 1;
    const width = canvas.clientWidth || 400;
    const height = canvas.clientHeight || 200;
    canvas.width = width * dpr;
    canvas.height = height * dpr;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, width, height);

    const padL = 42, padR = 14, padT = 14, padB = 26;
    const chartW = width - padL - padR;
    const chartH = height - padT - padB;

    // Grid lines
    ctx.strokeStyle = "rgba(42, 62, 99, 0.5)";
    ctx.lineWidth = 1;
    const steps = 4;
    const ppsVals = history.map((d) => d.pps);
    const maxVal = Math.max(20, ...ppsVals) * 1.15;

    ctx.font = "11px ui-monospace, monospace";
    ctx.fillStyle = "#7c94bc";
    for (let i = 0; i <= steps; i++) {
      const y = padT + (chartH / steps) * i;
      ctx.beginPath();
      ctx.moveTo(padL, y);
      ctx.lineTo(width - padR, y);
      ctx.stroke();
      const label = Math.round(maxVal * (1 - i / steps));
      ctx.fillText(String(label), 6, y + 4);
    }

    if (!history.length) {
      ctx.fillStyle = "#6b82aa";
      ctx.fillText("Collecting live telemetry...", padL + 16, padT + chartH / 2);
      return;
    }

    const stepX = history.length > 1 ? chartW / (history.length - 1) : chartW;

    // Area fill
    ctx.beginPath();
    history.forEach((pt, idx) => {
      const x = padL + idx * stepX;
      const y = padT + chartH - (pt.pps / maxVal) * chartH;
      if (idx === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });
    ctx.lineTo(padL + (history.length - 1) * stepX, padT + chartH);
    ctx.lineTo(padL, padT + chartH);
    ctx.closePath();
    const grad = ctx.createLinearGradient(0, padT, 0, padT + chartH);
    grad.addColorStop(0, "rgba(34, 211, 238, 0.32)");
    grad.addColorStop(1, "rgba(34, 211, 238, 0.0)");
    ctx.fillStyle = grad;
    ctx.fill();

    // Line stroke
    ctx.beginPath();
    history.forEach((pt, idx) => {
      const x = padL + idx * stepX;
      const y = padT + chartH - (pt.pps / maxVal) * chartH;
      if (idx === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });
    ctx.strokeStyle = "#22d3ee";
    ctx.lineWidth = 2;
    ctx.stroke();

    // Last point dot
    const last = history[history.length - 1];
    const lx = padL + (history.length - 1) * stepX;
    const ly = padT + chartH - (last.pps / maxVal) * chartH;
    ctx.beginPath();
    ctx.arc(lx, ly, 3.5, 0, Math.PI * 2);
    ctx.fillStyle = "#22d3ee";
    ctx.fill();

    // Time labels (start, mid, end)
    ctx.fillStyle = "#7c94bc";
    ctx.fillText(history[0].time, padL, height - 7);
    if (history.length > 2) {
      const endLabel = last.time;
      ctx.fillText(endLabel, width - padR - ctx.measureText(endLabel).width, height - 7);
    }

    $("throughputMeta").textContent = `${last.pps} pps • ${last.kbps} kbps`;
  }

  function drawAttackChart(distribution) {
    const canvas = $("attackChart");
    const ctx = canvas.getContext("2d");
    const dpr = window.devicePixelRatio || 1;
    const width = canvas.clientWidth || 400;
    const height = canvas.clientHeight || 200;
    canvas.width = width * dpr;
    canvas.height = height * dpr;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, width, height);

    const entries = Object.entries(distribution || {});
    if (!entries.length) return;

    const palette = {
      "SYN Flood": "#ef4444",
      "Port Scan": "#f59e0b",
      "Credential Brute-Force": "#fb923c",
      "SQL Injection": "#ec4899",
      "Web Exploit / XSS": "#22d3ee",
      "ICMP Flood": "#eab308",
      "Zero-Day / Exfil": "#a78bfa",
    };

    const maxVal = Math.max(1, ...entries.map(([, v]) => v));
    const padL = 138, padR = 36, padT = 10, rowH = (height - padT * 2) / entries.length;

    ctx.font = "11px Segoe UI, system-ui, sans-serif";
    entries.forEach(([label, count], idx) => {
      const y = padT + idx * rowH;
      const barH = Math.min(16, rowH - 8);
      const barY = y + (rowH - barH) / 2;
      const maxBarW = Math.max(10, width - padL - padR);
      const barW = count > 0 ? Math.max(6, (count / maxVal) * maxBarW) : 0;

      ctx.fillStyle = "#b5c6e3";
      ctx.fillText(label, 4, barY + barH - 3);

      // Track
      ctx.fillStyle = "rgba(29, 43, 69, 0.7)";
      ctx.fillRect(padL, barY, maxBarW, barH);

      // Fill
      ctx.fillStyle = palette[label] || "#22d3ee";
      ctx.fillRect(padL, barY, barW, barH);

      // Value
      ctx.fillStyle = "#e6eefc";
      ctx.font = "11px ui-monospace, monospace";
      ctx.fillText(String(count), padL + maxBarW + 8, barY + barH - 3);
      ctx.font = "11px Segoe UI, system-ui, sans-serif";
    });
  }

  function renderAlerts(alerts) {
    const tbody = $("alertsBody");
    if (!alerts || !alerts.length) {
      tbody.innerHTML = '<tr><td colspan="6" class="empty">No threats detected yet. Launch an attack above to test autonomous defense.</td></tr>';
      return;
    }

    const rows = alerts.slice().reverse().map((a) => {
      const engCls = a.engine === "ANOMALY_ML" ? "pill-ml" : "pill-sig";
      return `
        <tr>
          <td class="mono muted">${escapeHtml(a.timestamp)}</td>
          <td class="mono">${escapeHtml(a.src_ip)} &rarr; ${escapeHtml(a.dst_ip)}</td>
          <td>
            <strong>${escapeHtml(a.attack_type)}</strong>
            <div style="margin-top:3px;">
              <span class="pill ${engCls}">${escapeHtml(a.engine)}</span>
              <span class="muted mono" style="font-size:0.65rem;margin-left:5px;">${escapeHtml(a.payload_snippet)}</span>
            </div>
          </td>
          <td><span class="pill ${severityClass(a.severity)}">${escapeHtml(a.severity)}</span></td>
          <td class="mono">${escapeHtml(a.confidence)}%</td>
          <td class="mono muted" style="font-size:0.67rem;">${escapeHtml(a.nist_category)}</td>
        </tr>
      `;
    });
    tbody.innerHTML = rows.join("");
  }

  function renderQuarantines(items) {
    const tbody = $("quarantineBody");
    if (!items || !items.length) {
      tbody.innerHTML = '<tr><td colspan="5" class="empty">Perimeter clear — no quarantined IPs.</td></tr>';
      return;
    }

    tbody.innerHTML = items.map((q) => {
      const ttl = q.ttl_remaining_seconds === "PERMANENT" ? "PERM" : `${q.ttl_remaining_seconds}s`;
      return `
        <tr>
          <td class="mono red" style="font-weight:700;">${escapeHtml(q.ip)}</td>
          <td>
            <div>${escapeHtml(q.reason)}</div>
            <div class="cmd-line">${escapeHtml(q.firewall_command)}</div>
          </td>
          <td class="mono muted">${escapeHtml(ttl)}</td>
          <td class="mono amber">${escapeHtml(q.packets_dropped)}</td>
          <td><button class="btn-mini" data-unblock="${escapeHtml(q.ip)}">Unblock</button></td>
        </tr>
      `;
    }).join("");

    tbody.querySelectorAll("[data-unblock]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const ip = btn.getAttribute("data-unblock");
        const res = await fetch("/api/mitigate/unblock", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ ip }),
        });
        const data = await res.json();
        showToast(data.ok ? `Unblocked ${ip} from quarantine.` : `Could not unblock ${ip}.`, !data.ok);
        refreshTelemetry();
      });
    });
  }

  function renderPackets(packets) {
    lastPackets = packets || [];
    const tbody = $("packetsBody");
    let filtered = lastPackets.slice().reverse();
    if (packetFilter === "blocked") filtered = filtered.filter((p) => p.is_blocked);
    if (packetFilter === "allowed") filtered = filtered.filter((p) => !p.is_blocked);

    if (!filtered.length) {
      tbody.innerHTML = '<tr><td colspan="7" class="empty">No matching packets in current window.</td></tr>';
      return;
    }

    tbody.innerHTML = filtered.map((p) => {
      const rowCls = p.is_blocked ? "row-blocked" : "";
      const verdict = p.is_blocked
        ? `<span class="pill pill-drop">${escapeHtml(p.threat_tag || "BLOCKED")}</span>`
        : `<span class="pill pill-ok">ALLOWED</span>`;
      return `
        <tr class="${rowCls}">
          <td class="mono muted">${escapeHtml(p.timestamp)}</td>
          <td class="mono">${escapeHtml(p.src_ip)}:${escapeHtml(p.src_port)}</td>
          <td class="mono">${escapeHtml(p.dst_ip)}:${escapeHtml(p.dst_port)}</td>
          <td class="mono">${escapeHtml(p.protocol)}${p.flags ? ` [${escapeHtml(p.flags)}]` : ""}</td>
          <td class="mono muted">${escapeHtml(p.length)}</td>
          <td>${verdict}</td>
          <td class="payload-cell" title="${escapeHtml(p.payload_sample)}">${escapeHtml(p.payload_sample || "-")}</td>
        </tr>
      `;
    }).join("");
  }

  function renderMlStats(ml) {
    if (!ml) return;
    $("mlArch").textContent = "IsoForest + Softmax";
    $("mlAcc").textContent = ml.test_accuracy_pct !== undefined ? `${ml.test_accuracy_pct}%` : "--%";
    $("mlSamples").textContent = ml.training_samples ?? "--";
    $("mlTrees").textContent = ml.iso_trees ?? "--";
    $("mlThresh").textContent = ml.iso_threshold ?? "--";
    $("mlTrainTime").textContent = ml.train_time_ms !== undefined ? `${ml.train_time_ms} ms` : "-- ms";
    if (!mlChipsRendered && Array.isArray(ml.features)) {
      $("featureChips").innerHTML = ml.features.map((f) => `<span class="chip">${escapeHtml(f)}</span>`).join("");
      mlChipsRendered = true;
    }
  }

  async function refreshTelemetry() {
    try {
      const res = await fetch("/api/telemetry");
      if (!res.ok) return;
      const data = await res.json();
      const m = data.metrics;

      $("kpiInspected").textContent = m.total_inspected.toLocaleString();
      $("kpiThreats").textContent = m.threats_neutralized.toLocaleString();
      $("kpiDropped").textContent = m.packets_dropped.toLocaleString();
      $("kpiQuarantined").textContent = m.active_quarantined_ips.toLocaleString();
      $("kpiFlows").textContent = m.active_flows.toLocaleString();
      $("kpiLatency").textContent = `${m.avg_detection_latency_ms.toFixed(2)} ms`;
      $("uptimePill").textContent = `UPTIME ${formatUptime(data.uptime_seconds)}`;

      const hits = data.pipeline_stage_hits || {};
      $("cnt-capture").textContent = `${m.total_inspected.toLocaleString()} pkts`;
      $("cnt-perimeter").textContent = `${m.packets_dropped.toLocaleString()} dropped`;
      $("cnt-flow").textContent = `${m.active_flows.toLocaleString()} active`;
      $("cnt-hybrid").textContent = `${(hits.ml_anomaly_engine || 0).toLocaleString()} ML evals`;
      $("cnt-mitigate").textContent = `${(hits.autonomous_mitigation || 0).toLocaleString()} actions`;

      const cap = data.capture || {};
      const capPill = $("capturePill");
      capPill.textContent = `MODE: ${cap.mode || "SIMULATION"}`;
      capPill.classList.toggle("live", cap.mode === "LIVE_PCAP");
      $("btnToggleCapture").textContent = cap.capturing ? "Stop Capture" : "Live Capture";
      $("btnToggleSim").textContent = data.simulator_running ? "Pause Stream" : "Resume Stream";

      drawThroughputChart(data.throughput_history || []);
      drawAttackChart(data.attack_distribution || {});
      renderMlStats(data.ml_model);
      renderAlerts(data.recent_alerts);
      renderQuarantines(data.active_mitigations);
      renderPackets(data.recent_packets);
    } catch (err) {
      // ignore transient network errors during poll
    }
  }

  // Bind Attack Injector buttons
  document.querySelectorAll(".attack-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const type = btn.getAttribute("data-attack");
      const ip = $("customAttackerIp").value.trim();
      try {
        const res = await fetch(`/api/attack/${type}`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(ip ? { attacker_ip: ip } : {}),
        });
        const data = await res.json();
        if (data.ok) {
          showToast(`Injected ${data.injected} from ${data.attacker_ip} — watch autonomous defense!`);
          setTimeout(refreshTelemetry, 250);
          setTimeout(refreshTelemetry, 800);
        } else {
          showToast(data.detail || "Failed to inject attack.", true);
        }
      } catch (e) {
        showToast("Error contacting backend API.", true);
      }
    });
  });

  // Packet filters
  document.querySelectorAll(".filter-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".filter-btn").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      packetFilter = btn.getAttribute("data-filter");
      renderPackets(lastPackets);
    });
  });

  // Manual IP Block form
  $("manualBlockForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const ip = $("blockIpInput").value.trim();
    if (!ip) return;
    const res = await fetch("/api/mitigate/block", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ip, reason: "Manual SOC Admin Quarantine" }),
    });
    const data = await res.json();
    if (data.ok) {
      $("blockIpInput").value = "";
      showToast(`Manually quarantined ${ip}.`);
      refreshTelemetry();
    } else {
      showToast("Failed to quarantine IP.", true);
    }
  });

  // Simulator toggle
  $("btnToggleSim").addEventListener("click", async () => {
    const res = await fetch("/api/simulator/toggle", { method: "POST" });
    const data = await res.json();
    showToast(data.simulator_running ? "Background traffic resumed." : "Background traffic paused.");
    refreshTelemetry();
  });

  // Live Scapy capture toggle
  $("btnToggleCapture").addEventListener("click", async () => {
    const res = await fetch("/api/capture/toggle", { method: "POST" });
    const data = await res.json();
    if (!data.ok) {
      showToast(data.error || "Live capture unavailable (Npcap/Admin required).", true);
    } else {
      showToast(data.mode === "LIVE_PCAP" ? "Live Scapy capture started." : "Switched to simulation mode.");
    }
    refreshTelemetry();
  });

  // Reset demo
  $("btnReset").addEventListener("click", async () => {
    await fetch("/api/reset", { method: "POST" });
    showToast("Demo telemetry, alerts, and quarantine table reset.");
    refreshTelemetry();
  });

  // Redraw charts on resize
  window.addEventListener("resize", () => refreshTelemetry());

  // Initial load + 1s polling
  refreshTelemetry();
  setInterval(refreshTelemetry, 1000);
})();
