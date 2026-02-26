const $ = (id) => document.getElementById(id);

const state = {
  lastJson: null,
};

function setRunning(running) {
  const dot = $("runDot");
  const btn = $("btnRun");
  if (running) {
    dot.classList.add("running");
    btn.disabled = true;
    btn.style.opacity = "0.75";
  } else {
    dot.classList.remove("running");
    btn.disabled = false;
    btn.style.opacity = "1";
  }
}

function badgeClass(status) {
  const s = (status || "").toUpperCase();
  if (s === "OK") return "ok";
  if (s === "WARN") return "warn";
  return "fail";
}

function fmtMs(v) {
  if (v === null || v === undefined) return "n/a";
  const n = Number(v);
  if (!Number.isFinite(n)) return "n/a";
  return `${n.toFixed(1)}ms`;
}

function fmtPct(v) {
  if (v === null || v === undefined) return "n/a";
  const n = Number(v);
  if (!Number.isFinite(n)) return "n/a";
  return `${n.toFixed(0)}%`;
}

function tile(title, status, body) {
  const div = document.createElement("div");
  div.className = "tile";
  div.innerHTML = `
    <div class="tile-h">
      <div class="tile-title">${title}</div>
      <div class="badge ${badgeClass(status)}">${(status || "FAIL").toUpperCase()}</div>
    </div>
    <div class="tile-body">${body || ""}</div>
  `;
  return div;
}

function detailsBlock(title, status, text) {
  const d = document.createElement("details");
  d.innerHTML = `
    <summary>
      <div class="sum-left">
        <div class="sum-title">${title}</div>
      </div>
      <div class="badge ${badgeClass(status)}">${(status || "FAIL").toUpperCase()}</div>
    </summary>
    <pre></pre>
  `;
  d.querySelector("pre").textContent = text || "";
  return d;
}

function buildQuery() {
  const params = new URLSearchParams();
  const host = $("host").value.trim();
  const ports = $("ports").value.trim();
  if (host) params.set("host", host);
  if (ports) params.set("ports", ports);

  if ($("ping").checked) params.set("ping", "1");
  if ($("dns").checked) params.set("dns", "1");

  const wantScan = $("scan").checked || $("scan_default").checked;
  if (wantScan) params.set("scan", "1");

  if ($("http").checked) params.set("http", "1");
  if ($("https").checked) params.set("https", "1");

  const conc = $("concurrency").value.trim();
  if (conc) params.set("concurrency", conc);

  return params;
}

function render(payload) {
  state.lastJson = payload;

  const overall = payload?.overall_severity;
  const overallLabel = overall === 0 ? "OK" : overall === 1 ? "WARN" : overall === 2 ? "FAIL" : "UNKNOWN";
  $("meta").textContent = payload?.platform
    ? `platform=${payload.platform} · overall=${overallLabel}`
    : `overall=${overallLabel}`;

  const tests = payload?.tests || {};
  const summary = $("summary");
  const details = $("details");
  summary.innerHTML = "";
  details.innerHTML = "";

  // Ping summary
  if (tests.ping) {
    const sev = tests.ping.severity;
    const status = sev === 0 ? "OK" : sev === 1 ? "WARN" : "FAIL";
    const avg = tests.ping.latency?.avg_ms;
    const loss = tests.ping.packet_loss_pct;
    const body = `avg: ${fmtMs(avg)}\nloss: ${fmtPct(loss)}`;
    summary.appendChild(tile("Ping", status, body));
    details.appendChild(detailsBlock("Ping (raw)", status, JSON.stringify(tests.ping, null, 2)));
  }

  // DNS summary
  if (tests.dns) {
    const sev = tests.dns.severity;
    const status = sev === 0 ? "OK" : sev === 1 ? "WARN" : "FAIL";
    summary.appendChild(tile("DNS", status, status === "OK" ? "resolution succeeded" : "resolution failed"));
    details.appendChild(detailsBlock("DNS (raw)", status, JSON.stringify(tests.dns, null, 2)));
  }

  // TCP scan summary
  if (tests.tcp_scan) {
    const sev = tests.tcp_scan.severity;
    const status = sev === 0 ? "OK" : sev === 1 ? "WARN" : "FAIL";
    const open = tests.tcp_scan.open_ports?.length || 0;
    const checked = tests.tcp_scan.checked || 0;
    const body = `open: ${open}/${checked}\nscan: ${fmtMs(tests.tcp_scan.duration_ms)}`;
    summary.appendChild(tile("TCP scan", status, body));
    details.appendChild(detailsBlock("TCP scan (raw)", status, JSON.stringify(tests.tcp_scan, null, 2)));
  }

  // HTTP / HTTPS
  if (tests.http) {
    const sev = tests.http.severity;
    const status = sev === 0 ? "OK" : sev === 1 ? "WARN" : "FAIL";
    const body = `status: ${tests.http.status_code || "n/a"}\n${fmtMs(tests.http.duration_ms)}`;
    summary.appendChild(tile("HTTP", status, body));
    details.appendChild(detailsBlock("HTTP (raw)", status, JSON.stringify(tests.http, null, 2)));
  }
  if (tests.https) {
    const sev = tests.https.severity;
    const status = sev === 0 ? "OK" : sev === 1 ? "WARN" : "FAIL";
    const body = `status: ${tests.https.status_code || "n/a"}\n${fmtMs(tests.https.duration_ms)}`;
    summary.appendChild(tile("HTTPS/TLS", status, body));
    details.appendChild(detailsBlock("HTTPS (raw)", status, JSON.stringify(tests.https, null, 2)));
  }

  if (summary.children.length === 0) {
    summary.appendChild(tile("No results yet", "WARN", "Select checks and click Run."));
  }
}

async function run() {
  setRunning(true);
  try {
    const params = buildQuery();
    const res = await fetch(`/api/diagnose?${params.toString()}`);
    const json = await res.json();
    render(json);
  } catch (e) {
    render({
      platform: "unknown",
      checks: {
        error: { ok: false, output: String(e) },
      },
    });
  } finally {
    setRunning(false);
  }
}

async function copyJson() {
  const text = state.lastJson ? JSON.stringify(state.lastJson, null, 2) : "";
  if (!text) return;
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    // ignore
  }
}

function init() {
  $("btnRun").addEventListener("click", run);
  $("btnCopyJson").addEventListener("click", copyJson);
  $("btnPresetHost").addEventListener("click", () => {
    $("host").value = "8.8.8.8";
  });

  // Default values
  $("host").value = "8.8.8.8";
  render({ platform: "", tests: {}, overall_severity: 0 });
}

init();

