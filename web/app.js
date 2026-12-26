(() => {
  const BOOT = window.__WAI_BOOT__ || {};
  let latestReport = null;
  let watchTimer = null;

  const $ = (id) => document.getElementById(id);
  const setStatus = (msg) => { $("statusLine").textContent = msg; };

  function authHeaders() {
    const h = { "Content-Type": "application/json" };
    if (BOOT.csrf_token) h["X-WAI-CSRF"] = BOOT.csrf_token;
    return h;
  }

  // Real Browser WebRTC ICE/STUN Candidate Collector
  async function collectWebRTC(timeoutMs = 2600) {
    const result = {
      webrtc_ips: [],
      webrtc_srflx_ips: [],
      webrtc_host_ips: [],
      webrtc_supported: typeof RTCPeerConnection !== "undefined",
      webrtc_blocked_or_mdns_only: false,
    };
    if (!result.webrtc_supported) return result;

    const allSet = new Set();
    const srflxSet = new Set();
    const hostSet = new Set();
    let sawMdns = false;

    try {
      const pc = new RTCPeerConnection({
        iceServers: [
          { urls: "stun:stun.cloudflare.com:3478" },
          { urls: "stun:stun.l.google.com:19302" },
        ],
      });
      pc.createDataChannel("wai");

      await new Promise((resolve) => {
        const timer = setTimeout(() => { try { pc.close(); } catch {} resolve(); }, timeoutMs);
        pc.onicecandidate = (ev) => {
          if (!ev.candidate || !ev.candidate.candidate) {
            clearTimeout(timer);
            try { pc.close(); } catch {}
            resolve();
            return;
          }
          const line = ev.candidate.candidate;
          if (line.includes(".local")) sawMdns = true;
          const ipMatch = line.match(/([0-9]{1,3}(?:\.[0-9]{1,3}){3}|[a-fA-F0-9:]{6,})/);
          if (ipMatch) {
            const ip = ipMatch[1];
            allSet.add(ip);
            if (line.includes(" typ srflx ")) srflxSet.add(ip);
            if (line.includes(" typ host ")) hostSet.add(ip);
          }
        };
        pc.createOffer().then((o) => pc.setLocalDescription(o)).catch(() => { clearTimeout(timer); resolve(); });
      });
    } catch {
      result.webrtc_blocked_or_mdns_only = true;
    }

    result.webrtc_ips = [...allSet];
    result.webrtc_srflx_ips = [...srflxSet];
    result.webrtc_host_ips = [...hostSet];
    if (result.webrtc_srflx_ips.length === 0 && (sawMdns || result.webrtc_ips.length === 0)) {
      result.webrtc_blocked_or_mdns_only = true;
    }
    return result;
  }

  async function triggerSelfHostedDNS(dnsDomain) {
    if (!dnsDomain) return null;
    const token = Math.random().toString(36).slice(2, 12);
    const fetches = [];
    for (let i = 1; i <= 4; i++) {
      // Trigger DNS resolution via image/fetch (expected NXDOMAIN, we only want the recursive DNS lookup)
      fetches.push(fetch(`https://${i}.${token}.${dnsDomain}/ping`, { mode: "no-cors" }).catch(() => {}));
    }
    await Promise.race([Promise.all(fetches), new Promise((r) => setTimeout(r, 1500))]);
    return token;
  }

  function detectDeviceType() {
    const ua = navigator.userAgent || "";
    if (/iPhone|iPad|iPod/i.test(ua)) return "iOS";
    if (/Android/i.test(ua)) return "Android";
    if (/Mac/i.test(ua)) return "macOS";
    if (/Win/i.test(ua)) return "Windows";
    if (/Linux/i.test(ua)) return "Linux";
    return "Desktop";
  }

  function getWebGLRenderer() {
    try {
      const canvas = document.createElement("canvas");
      const gl = canvas.getContext("webgl") || canvas.getContext("experimental-webgl");
      if (!gl) return null;
      const ext = gl.getExtension("WEBGL_debug_renderer_info");
      return ext ? gl.getParameter(ext.UNMASKED_RENDERER_WEBGL) : gl.getParameter(gl.RENDERER);
    } catch {
      return null;
    }
  }

  function loadSessionBaseline() {
    try {
      const raw = sessionStorage.getItem("wai_session_baseline");
      return raw ? JSON.parse(raw) : null;
    } catch {
      return null;
    }
  }

  function saveSessionBaseline(b) {
    try { sessionStorage.setItem("wai_session_baseline", JSON.stringify(b)); } catch {}
  }

  async function collectBrowserSignals() {
    const [webrtc, dnsToken] = await Promise.all([
      collectWebRTC(),
      triggerSelfHostedDNS(BOOT.dns_domain),
    ]);
    let clientV4 = null;
    let clientV6 = null;
    if (BOOT.ipv4_echo_url) {
      try { const r = await fetch(BOOT.ipv4_echo_url); clientV4 = (await r.json()).ip || null; } catch {}
    }
    if (BOOT.ipv6_echo_url) {
      try { const r = await fetch(BOOT.ipv6_echo_url); clientV6 = (await r.json()).ip || null; } catch {}
    }
    return {
      ...webrtc,
      timezone: Intl.DateTimeFormat().resolvedOptions().timeZone || null,
      utc_offset_minutes: -new Date().getTimezoneOffset(),
      languages: Array.from(navigator.languages || []),
      user_agent: navigator.userAgent,
      platform: navigator.platform,
      device_type: detectDeviceType(),
      webgl_renderer: getWebGLRenderer(),
      screen_resolution: `${screen.width}x${screen.height}`,
      hardware_concurrency: navigator.hardwareConcurrency || null,
      client_ipv4_echo: clientV4,
      client_ipv6_echo: clientV6,
      dns_probe_token: dnsToken,
    };
  }

  function verdictCss(v) {
    if (v === "Verified") return "v-verified";
    if (v === "Consistent") return "v-consistent";
    if (v === "VPN/Proxy Suspected") return "v-vpn";
    if (v === "Inconsistent") return "v-inconsistent";
    if (v === "Potential Leak") return "v-leak";
    return "v-insufficient";
  }

  function tagCss(v) {
    if (v === "Verified" || v === "Consistent") return "tag-ok";
    if (v === "Potential Leak") return "tag-leak";
    if (v === "Inconsistent") return "tag-warn";
    if (v === "VPN/Proxy Suspected") return "tag-vpn";
    return "";
  }

  function findingBorderClass(v) {
    if (v === "Verified") return "st-Verified";
    if (v === "Consistent") return "st-Consistent";
    if (v === "VPN/Proxy Suspected") return "st-VPN";
    if (v === "Inconsistent") return "st-Inconsistent";
    if (v === "Potential Leak") return "st-Leak";
    return "";
  }

  function esc(s) {
    return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }

  function renderReport(rep) {
    latestReport = rep;
    $("btnExport").disabled = false;

    const vb = $("verdictBox");
    vb.style.display = "flex";
    vb.className = `verdict-banner ${verdictCss(rep.overall_verdict)}`;
    $("verdictTitle").textContent = `${rep.overall_verdict} — ${rep.machine_label} (${rep.device_type || "Desktop"})`;
    $("verdictSummary").textContent = rep.summary;
    $("verdictConf").textContent = `Confidence: ${rep.overall_confidence}`;
    $("verdictHash").textContent = `ID: ${rep.report_id} | SHA-256: ${(rep.evidence_sha256 || "").slice(0, 16)}...`;

    // Strict 0-100% Native Authenticity Score
    const score = typeof rep.authenticity_score === "number" ? rep.authenticity_score : 0;
    const scoreColor = score >= 95 ? "#10b981" : (score >= 75 ? "#38bdf8" : (score >= 45 ? "#f59e0b" : "#f43f5e"));
    $("scoreNum").textContent = `${score}%`;
    $("scoreNum").style.color = scoreColor;
    $("scoreGrade").textContent = rep.score_grade || "—";
    $("scoreGrade").style.color = scoreColor;
    $("scoreRing").style.borderColor = scoreColor;

    // Dedicated List of ALL Detected Problems & Remediation Hints
    const problems = rep.score_breakdown || [];
    $("problemsCard").style.display = "block";
    if (!problems.length) {
      $("problemsHeading").textContent = "Detected Problems (0) — 100% Native Country Authenticity";
      $("problemsList").innerHTML = `<div style="color:#6ee7b7; font-size:13.5px; font-weight:600;">Zero security, leak, or fingerprint problems detected. This connection is indistinguishable from a normal residential machine in the target country.</div>`;
    } else {
      $("problemsHeading").textContent = `Detected Security & Anonymity Problems (${problems.length})`;
      $("problemsList").innerHTML = problems.map((p) => `
        <div class="problem-item sev-${esc(p.severity || "warning")}">
          <div style="display:flex; justify-content:space-between; gap:8px; align-items:center;">
            <strong style="font-size:13.5px; color:#f8fafc;">${esc(p.reason)}</strong>
            <span class="tag ${p.severity === "critical" ? "tag-leak" : (p.severity === "warning" ? "tag-warn" : "")}">${esc(p.points)} pts • ${esc((p.severity || "").toUpperCase())}</span>
          </div>
          ${p.fix_hint ? `<div class="problem-fix"><strong>How to fix:</strong> ${esc(p.fix_hint)}</div>` : ""}
        </div>
      `).join("");
    }

    $("kpiGrid").style.display = "grid";
    const i4 = rep.ipv4_intel || {};
    $("kIpv4").textContent = rep.primary_ipv4 || "None";
    $("kIpv4Sub").textContent = [i4.country_code, i4.city, i4.timezone].filter(Boolean).join(" • ") || "—";

    $("kAsn").textContent = i4.asn || "Unknown";
    $("kAsnSub").textContent = `${i4.asn_holder || "—"} (${i4.network_type || "Unknown"})`;

    $("kProxy").textContent = rep.proxy_ipv4 ? `${rep.direct_ipv4 || "?"} vs ${rep.proxy_ipv4}` : (rep.direct_ipv4 || "Direct Only");
    $("kProxySub").textContent = rep.proxy_ipv4 && rep.direct_ipv4 && rep.proxy_ipv4 !== rep.direct_ipv4
      ? "MISMATCH: Proxy-only setup!"
      : (rep.proxy_ipv4 ? "Direct & Proxy aligned" : "No Windows system proxy");

    $("kUdp").textContent = rep.udp_public_ip || "Blocked / N/A";
    $("kUdpSub").textContent = rep.udp_public_ip
      ? (rep.udp_public_ip === rep.primary_ipv4 ? "Matches HTTPS IPv4" : "LEAK: Differs from HTTPS IP!")
      : "UDP STUN blocked or not run";

    $("kIpv6").textContent = rep.primary_ipv6 || "None (Safe)";
    $("kIpv6Sub").textContent = rep.ipv6_intel ? `${rep.ipv6_intel.country_code || "?"} • ${rep.ipv6_intel.asn || "?"}` : "No public IPv6 route";

    const br = rep.browser_signals;
    $("kWebrtc").textContent = br
      ? (br.webrtc_srflx_ips.length ? br.webrtc_srflx_ips.join(", ") : "Masked / Blocked")
      : "CLI / Agent Scan";
    $("kWebrtcSub").textContent = br ? `Browser TZ: ${br.timezone || "?"}` : "Run in browser for WebRTC";

    // Findings
    const fl = $("findingsList");
    fl.innerHTML = (rep.findings || []).map((f) => `
      <div class="finding ${findingBorderClass(f.status)}">
        <div class="f-head">
          <div class="f-title">${esc(f.title)}</div>
          <div>
            <span class="tag ${tagCss(f.status)}">${esc(f.status)}</span>
            <span class="tag">${esc(f.confidence)}</span>
          </div>
        </div>
        <div style="font-size:13px; color:#e2e8f0;">${esc(f.summary)}</div>
        ${f.evidence && f.evidence.length ? `<ul class="ev-list">${f.evidence.map((e) => `<li>${esc(e)}</li>`).join("")}</ul>` : ""}
      </div>
    `).join("") + (rep.limitations && rep.limitations.length ? `
      <div style="margin-top:10px; font-size:12px; color:var(--muted);">
        <strong>Scope &amp; Limitations:</strong> ${rep.limitations.map(esc).join(" | ")}
      </div>` : "");

    // Observations table
    const ob = $("obsBody");
    ob.innerHTML = (rep.ip_observations || []).map((o) => `
      <tr>
        <td class="mono">${esc(o.provider)}</td>
        <td class="mono">${esc(o.path_type)}</td>
        <td class="mono">${o.error ? `<span style="color:#fda4af">${esc(o.error)}</span>` : esc(o.ip || "—")}</td>
        <td>${esc([o.country_code, o.colo ? `PoP:${o.colo}` : null].filter(Boolean).join(" / ") || "—")}</td>
        <td class="mono">${esc([o.asn, o.org].filter(Boolean).join(" ") || "—")}</td>
        <td class="mono">${o.rtt_ms != null ? `${o.rtt_ms}ms` : "—"}</td>
      </tr>
    `).join("") || `<tr><td colspan="6">No observations</td></tr>`;

    // OS & DNS box
    const os = rep.os_snapshot;
    const dns = rep.dns_report;
    let osHtml = "";
    if (os && os.collected) {
      osHtml += `<div><strong>OS:</strong> ${esc(os.os_name)} (${esc(os.hostname)})</div>`;
      osHtml += `<div><strong>VPN Adapters UP:</strong> ${os.active_vpn_adapters.length ? esc(os.active_vpn_adapters.join(", ")) : "None detected"}</div>`;
      osHtml += `<div><strong>System Proxy:</strong> ${os.system_proxy_enabled ? esc(os.system_proxy_server || "Enabled") : "Disabled"}</div>`;
      osHtml += `<div><strong>OS DNS Servers:</strong> <span class="mono">${esc((os.dns_servers || []).join(", ") || "None")}</span></div>`;
      if (os.default_ipv4_routes && os.default_ipv4_routes.length) {
        osHtml += `<div style="margin-top:6px;"><strong>Default IPv4 Routes:</strong><ul class="ev-list">${os.default_ipv4_routes.slice(0, 4).map((r) => `<li>${esc(r.destination_prefix)} -> ${esc(r.next_hop)} via ${esc(r.interface_alias)} (metric ${r.route_metric})</li>`).join("")}</ul></div>`;
      }
    } else {
      osHtml += `<div style="color:var(--muted);">No OS snapshot (remote browser scan). Use <code>python agent.py --server ...</code> on any PC for full OS + UDP inspection.</div>`;
    }
    if (dns && dns.tested) {
      osHtml += `<div style="margin-top:10px;"><strong>DNS Resolvers (${esc(dns.method)}):</strong><ul class="ev-list">${(dns.resolvers || []).map((r) => `<li>[${esc(r.source)}] ${esc(r.ip)} (${esc(r.country_code || "?")} / ${esc(r.asn || "?")} / ${esc(r.org || "n/a")})</li>`).join("")}</ul></div>`;
    }
    $("osBox").innerHTML = osHtml;

    $("rawJson").textContent = JSON.stringify(rep, null, 2);
  }

  async function refreshHistory() {
    try {
      const r = await fetch("/api/reports?limit=20");
      const data = await r.json();
      const body = $("historyBody");
      const rows = data.reports || [];
      if (!rows.length) {
        body.innerHTML = `<tr><td colspan="4" style="color:var(--muted);">No scans yet.</td></tr>`;
        return;
      }
      body.innerHTML = rows.map((row) => `
        <tr class="clickable" data-id="${esc(row.report_id)}">
          <td>${esc(row.machine_label)}<div style="font-size:10px;color:var(--muted)">${esc(row.mode)}</div></td>
          <td><span class="tag ${tagCss(row.overall_verdict)}">${esc(row.overall_verdict)}</span></td>
          <td class="mono">${esc(row.primary_ipv4 || "—")}</td>
          <td class="mono" style="color:var(--muted)">${esc((row.created_at || "").slice(11, 19))}</td>
        </tr>
      `).join("");
      body.querySelectorAll("tr.clickable").forEach((tr) => {
        tr.addEventListener("click", async () => {
          const repRes = await fetch(`/api/reports/${tr.dataset.id}`);
          if (repRes.ok) renderReport(await repRes.json());
        });
      });
    } catch {}
  }

  async function refreshBaselineBadge() {
    try {
      let b = loadSessionBaseline();
      if (!b && BOOT.mode === "local") {
        const r = await fetch("/api/baseline");
        const data = await r.json();
        b = data.baseline;
      }
      if (b && b.ipv4) {
        $("baselinePill").textContent = `BASELINE: ${b.ipv4} (${b.asn || "?"} / ${b.country_code || "?"})`;
        $("baselinePill").style.color = "#6ee7b7";
        if ($("btnClearBaseline")) $("btnClearBaseline").style.display = "inline-block";
      } else {
        $("baselinePill").textContent = "BASELINE: None";
        $("baselinePill").style.color = "#94a3b8";
        if ($("btnClearBaseline")) $("btnClearBaseline").style.display = "none";
      }
    } catch {}
  }

  async function runScan() {
    $("btnScan").disabled = true;
    setStatus("Running strict audit: WebRTC + WebGL + OS routing + multi-provider IPv4/IPv6 + raw UDP STUN + DNS leak oracle...");
    try {
      const browser = await collectBrowserSignals();
      const claimed = {
        expected_country: $("inCountry").value.trim() || null,
        expected_provider: $("inProvider").value.trim() || null,
        expected_asn: $("inAsn").value.trim() || null,
        expected_ip: $("inIp").value.trim() || null,
      };
      const hasClaim = Object.values(claimed).some(Boolean);
      const sessionBaseline = loadSessionBaseline();
      const payload = {
        machine_label: $("inLabel").value.trim() || null,
        claimed_vpn: hasClaim ? claimed : null,
        browser,
        baseline_override: sessionBaseline || null,
      };
      const res = await fetch("/api/scan", {
        method: "POST",
        headers: authHeaders(),
        body: JSON.stringify(payload),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}: ${await res.text()}`);
      const rep = await res.json();
      renderReport(rep);
      refreshHistory();
      setStatus(`Strict Audit complete: ${rep.authenticity_score}% (${rep.score_grade}) | ${rep.primary_ipv4 || "no IPv4"} at ${new Date().toLocaleTimeString()}.`);
    } catch (e) {
      setStatus(`Scan error: ${e.message}`);
    } finally {
      $("btnScan").disabled = false;
    }
  }

  $("btnScan").addEventListener("click", runScan);

  $("btnBaseline").addEventListener("click", async () => {
    setStatus("Capturing direct ISP baseline in memory...");
    try {
      if (BOOT.mode === "local") {
        const res = await fetch("/api/baseline", { method: "POST", headers: authHeaders() });
        if (!res.ok) throw new Error(await res.text());
        const data = await res.json();
        saveSessionBaseline(data.baseline);
        await refreshBaselineBadge();
        setStatus(`Baseline saved: ${data.baseline.ipv4} (${data.baseline.asn || "?"}). Connect VPN and run Audit.`);
      } else {
        const browser = await collectBrowserSignals();
        const res = await fetch("/api/scan", {
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify({ machine_label: $("inLabel").value.trim() || detectDeviceType(), browser }),
        });
        if (!res.ok) throw new Error(await res.text());
        const rep = await res.json();
        const b = {
          saved_at: rep.created_at,
          ipv4: rep.primary_ipv4,
          ipv6: rep.primary_ipv6,
          asn: rep.ipv4_intel ? rep.ipv4_intel.asn : null,
          org: rep.ipv4_intel ? rep.ipv4_intel.asn_holder : null,
          country_code: rep.ipv4_intel ? rep.ipv4_intel.country_code : null,
          dns_servers: [],
        };
        saveSessionBaseline(b);
        renderReport(rep);
        await refreshBaselineBadge();
        setStatus(`Baseline saved (${b.ipv4}). Connect VPN and run Audit.`);
      }
    } catch (e) {
      setStatus(`Baseline capture failed: ${e.message}`);
    }
  });

  if ($("btnClearBaseline")) {
    $("btnClearBaseline").addEventListener("click", async () => {
      try { sessionStorage.removeItem("wai_session_baseline"); } catch {}
      if (BOOT.mode === "local") {
        await fetch("/api/baseline", { method: "DELETE", headers: authHeaders() }).catch(() => {});
      }
      await refreshBaselineBadge();
      setStatus("Saved baseline cleared.");
    });
  }

  $("btnWatch").addEventListener("click", () => {
    if (watchTimer) {
      clearInterval(watchTimer);
      watchTimer = null;
      $("btnWatch").textContent = "Watchdog: OFF";
      setStatus("Continuous Watchdog stopped.");
    } else {
      $("btnWatch").textContent = "Watchdog: ON (60s)";
      runScan();
      watchTimer = setInterval(runScan, 60000);
      setStatus("Continuous Watchdog active — re-verifying every 60 seconds.");
    }
  });

  $("btnSelfTest").addEventListener("click", async () => {
    setStatus("Running built-in verifier self-test across 8 synthetic ground-truth scenarios...");
    const res = await fetch("/api/self-test");
    const data = await res.json();
    $("selfTestCard").style.display = "block";
    $("selfTestBody").innerHTML = `
      <div style="margin-bottom:8px; color:${data.all_passed ? "#6ee7b7" : "#fda4af"}; font-weight:700;">
        ${data.all_passed ? "ALL PASSED" : "FAILED"}: ${data.passed}/${data.total} synthetic scenarios
      </div>
      ${data.cases.map((c) => `<div>${c.passed ? "[PASS]" : "[FAIL]"} ${esc(c.case)} -> ${esc(c.observed)}</div>`).join("")}
    `;
    setStatus(`Self-test finished: ${data.passed}/${data.total} passed.`);
  });

  $("btnExport").addEventListener("click", () => {
    if (!latestReport) return;
    const blob = new Blob([JSON.stringify(latestReport, null, 2)], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `wai_report_${latestReport.machine_label}_${latestReport.report_id}.json`;
    a.click();
  });

  // Populate copyable Windows / Linux 1-line remote agent commands
  const origin = window.location.origin;
  if ($("cmdWin")) {
    $("cmdWin").value = `irm "${origin}/api/download/agent" -OutFile "$env:TEMP\\wai_agent.py"; python "$env:TEMP\\wai_agent.py" --server "${origin}"`;
    $("copyWin").addEventListener("click", () => {
      navigator.clipboard?.writeText($("cmdWin").value);
      setStatus("Copied Windows PowerShell 1-liner to clipboard.");
    });
  }
  if ($("cmdLin")) {
    $("cmdLin").value = `curl -fsSL "${origin}/api/download/agent" -o /tmp/wai_agent.py && python3 /tmp/wai_agent.py --server "${origin}"`;
    $("copyLin").addEventListener("click", () => {
      navigator.clipboard?.writeText($("cmdLin").value);
      setStatus("Copied Linux Bash 1-liner to clipboard.");
    });
  }

  // Live auto-refresh feed so remote Windows/Linux agent runs appear automatically in dashboard
  let liveFeedTimer = setInterval(() => {
    if (!document.hidden) refreshHistory();
  }, 5000);
  if ($("btnLiveFeed")) {
    $("btnLiveFeed").addEventListener("click", () => {
      if (liveFeedTimer) {
        clearInterval(liveFeedTimer);
        liveFeedTimer = null;
        $("btnLiveFeed").textContent = "Live Feed: OFF";
      } else {
        refreshHistory();
        liveFeedTimer = setInterval(() => { if (!document.hidden) refreshHistory(); }, 5000);
        $("btnLiveFeed").textContent = "Live Feed: ON";
      }
    });
  }

  // Register PWA service worker for Android / iOS installability
  if ("serviceWorker" in navigator) {
    navigator.serviceWorker.register("/sw.js").catch(() => {});
  }

  // Boot UI
  $("modePill").textContent = `${(BOOT.mode || "local").toUpperCase()} v${BOOT.version || "1.0"}`;
  if (BOOT.hostname) $("inLabel").value = BOOT.hostname;
  else $("inLabel").value = detectDeviceType();
  refreshBaselineBadge();
  refreshHistory();
})();
