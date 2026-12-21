(function () {
    let currentAdviceFilter = "all";
    let currentSeverityFilter = "ALL";
    let showAllFixItems = false;

    function escapeHtml(str) {
        return String(str || "")
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;");
    }

    function toggleAuthBox() {
        const mode = document.getElementById("scan_mode");
        const authBox = document.getElementById("authBox");
        if (!mode || !authBox) return;
        authBox.style.display = (mode.value === "auth" || mode.value === "all") ? "block" : "none";
    }

    function groupFindingsCompact(findings) {
        const map = new Map();
        (findings || []).forEach((f) => {
            const target = String((f && f.target) || "").trim();
            const ev = String((f && f.evidence) || "");
            const portMatch = ev.match(/:(\d{1,5})\/tcp/i);
            const port = portMatch ? portMatch[1] : "";
            const groupKey = port ? `${target}:${port}` : `${target}|${f.plugin}|${f.title}`;

            if (!map.has(groupKey)) {
                map.set(groupKey, {
                    target: target || "-",
                    endpoint: port ? `${target}:${port}` : (target || "-"),
                    port,
                    severity: f.severity || "Info",
                    plugin: f.plugin || "unknown",
                    auth_mode: f.auth_mode || "Non-Auth",
                    titles: [f.title || "Finding"],
                    evidences: [f.evidence || ""],
                    remediations: [f.remediation || ""],
                    raw: [f]
                });
            } else {
                const g = map.get(groupKey);
                const rankOrder = { High: 3, Medium: 2, Low: 1, Info: 0 };
                if ((rankOrder[f.severity] || 0) > (rankOrder[g.severity] || 0)) g.severity = f.severity;
                if (f.title && g.titles.indexOf(f.title) === -1) g.titles.push(f.title);
                if (f.evidence && g.evidences.indexOf(f.evidence) === -1) g.evidences.push(f.evidence);
                if (f.remediation && g.remediations.indexOf(f.remediation) === -1) g.remediations.push(f.remediation);
                g.raw.push(f);
            }
        });
        return Array.from(map.values());
    }

    function renderCompactFindingsTable(findings) {
        const tbody = document.getElementById("findingsTableBody");
        if (!tbody) return;
        const theadRow = tbody.closest("table")?.querySelector("thead tr");
        if (theadRow && !theadRow.querySelector("th[data-col='exception']")) {
            const th = document.createElement("th");
            th.setAttribute("data-col", "exception");
            th.textContent = "Exception";
            theadRow.appendChild(th);
        }

        const grouped = groupFindingsCompact(findings);
        const q = (document.getElementById("findingSearchInput")?.value || "").trim().toLowerCase();

        const filtered = grouped.filter((g) => {
            const sevOk = currentSeverityFilter === "ALL" || String(g.severity).toUpperCase() === currentSeverityFilter;
            const hay = (g.endpoint + " " + g.plugin + " " + g.titles.join(" ") + " " + g.evidences.join(" ")).toLowerCase();
            return sevOk && (!q || hay.indexOf(q) !== -1);
        });

        if (!filtered.length) {
            tbody.innerHTML = '<tr><td colspan="6" class="empty-note">No matching findings.</td></tr>';
            return;
        }

        tbody.innerHTML = filtered.map((g, idx) => {
            const sevLower = String(g.severity || "info").toLowerCase();
            const primaryTitle = g.titles[0];
            const extraBadge = g.raw.length > 1 ? `<span class="count-chip">+${g.raw.length - 1} checks</span>` : "";
            const detailId = `fdetail-${idx}`;
            return `
                <tr class="finding-row" data-target-detail="${detailId}">
                    <td><span class="sev ${escapeHtml(sevLower)}">${escapeHtml(g.severity)}</span></td>
                    <td><strong>${escapeHtml(primaryTitle)}</strong>${extraBadge}</td>
                    <td class="mono">${escapeHtml(g.endpoint)}</td>
                    <td class="mono">${escapeHtml(g.plugin)}</td>
                    <td><span class="tag ${g.auth_mode === "Auth" ? "auth-tag" : ""}">${escapeHtml(g.auth_mode)}</span></td>
                    <td>
                        <button type="button" class="mini-btn accept-risk-btn"
                            data-target="${escapeHtml(g.target)}"
                            data-plugin="${escapeHtml(g.plugin)}"
                            data-title="${escapeHtml(primaryTitle)}">Accept Risk</button>
                    </td>
                </tr>
                <tr class="finding-detail-row" id="${detailId}">
                    <td colspan="6">
                        <div class="finding-detail-box">
                            <div class="evidence-box mono">${escapeHtml(g.evidences.join("\n"))}</div>
                            <div class="remediation"><strong>Remediation:</strong> ${escapeHtml(g.remediations.filter(Boolean).join(" | "))}</div>
                        </div>
                    </td>
                </tr>
            `;
        }).join("");

        tbody.querySelectorAll(".finding-row").forEach((row) => {
            row.addEventListener("click", () => {
                const detail = document.getElementById(row.getAttribute("data-target-detail"));
                if (detail) detail.classList.toggle("open");
            });
        });

        tbody.querySelectorAll(".accept-risk-btn").forEach((btn) => {
            btn.addEventListener("click", async (e) => {
                e.stopPropagation();
                const reason = window.prompt("Reason for accepting this risk (e.g. Lab testing only):", "Accepted lab exception");
                if (reason === null) return;
                const res = await fetch("/api/risk-exceptions", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({
                        target: btn.getAttribute("data-target") || "",
                        plugin: btn.getAttribute("data-plugin") || "",
                        title: btn.getAttribute("data-title") || "",
                        reason: reason.trim() || "Accepted lab exception",
                        owner: "SOC-Lab"
                    })
                });
                if (res.ok) window.location.reload();
            });
        });
    }

    function renderSeverityDonutChart(containerId, sevCounts, totalCount) {
        const container = document.getElementById(containerId);
        if (!container) return;

        const order = [
            { key: "High", color: "#ef4444" },
            { key: "Medium", color: "#f59e0b" },
            { key: "Low", color: "#22c55e" },
            { key: "Info", color: "#64748b" }
        ];

        const radius = 44;
        const circumference = 2 * Math.PI * radius;
        const safeTotal = Math.max(totalCount, 0);
        let offset = 0;

        const arcs = order.map((item) => {
            const val = sevCounts[item.key] || 0;
            if (!safeTotal || !val) return "";
            const len = (val / safeTotal) * circumference;
            const seg = `<circle cx="60" cy="60" r="${radius}" fill="none" stroke="${item.color}" stroke-width="14" stroke-dasharray="${len.toFixed(2)} ${circumference.toFixed(2)}" stroke-dashoffset="${(-offset).toFixed(2)}" transform="rotate(-90 60 60)" />`;
            offset += len;
            return seg;
        }).join("");

        const legendHtml = order.map((item) => {
            const val = sevCounts[item.key] || 0;
            const pct = safeTotal ? Math.round((val / safeTotal) * 100) : 0;
            return `
                <div class="donut-legend-row">
                    <span class="donut-legend-label">
                        <span class="donut-dot" style="background:${item.color};"></span>
                        <span>${item.key}</span>
                    </span>
                    <span class="mono donut-legend-val">${val} <small>(${pct}%)</small></span>
                </div>
            `;
        }).join("");

        container.innerHTML = `
            <div class="donut-layout">
                <svg class="donut-svg" viewBox="0 0 120 120" aria-label="Severity Donut Chart">
                    <circle cx="60" cy="60" r="${radius}" fill="none" stroke="#1e293b" stroke-width="14" />
                    ${arcs}
                    <text x="60" y="56" text-anchor="middle" fill="#f1f5f9" font-size="18" font-weight="800">${safeTotal}</text>
                    <text x="60" y="72" text-anchor="middle" fill="#94a3b8" font-size="9.5" font-weight="700">FINDINGS</text>
                </svg>
                <div class="donut-legend">${legendHtml}</div>
            </div>
        `;
    }

    function renderBarChart(containerId, entries, colorMap, fallbackColor) {
        const container = document.getElementById(containerId);
        if (!container) return;
        if (!entries.length) {
            container.innerHTML = '<div class="empty-note">No data available.</div>';
            return;
        }
        const total = entries.reduce((sum, [, c]) => sum + c, 0) || 1;
        const maxVal = Math.max.apply(null, entries.map((p) => p[1]).concat([1]));
        const palette = ["#3b82f6", "#06b6d4", "#14b8a6", "#818cf8", "#f97316", "#eab308"];

        container.innerHTML = entries.map(([label, count], idx) => {
            const pct = Math.round((count / maxVal) * 100);
            const share = Math.round((count / total) * 100);
            const color = (colorMap && colorMap[label]) ? colorMap[label] : (fallbackColor || palette[idx % palette.length]);
            return `
                <div class="bar-row">
                    <div class="bar-meta">
                        <span class="mono">${escapeHtml(label)}</span>
                        <span class="mono">${count} <small>(${share}%)</small></span>
                    </div>
                    <div class="bar-track"><div class="bar-fill" style="width:${pct}%;background:${color};"></div></div>
                </div>
            `;
        }).join("");
    }

    function renderScoringFormulaNote() {
        const sevContainer = document.getElementById("severityChartContainer");
        if (!sevContainer || document.getElementById("scoringFormulaNote")) return;
        const note = document.createElement("div");
        note.id = "scoringFormulaNote";
        note.className = "formula-note";
        note.innerHTML = "<strong>Scoring:</strong> High +30 · Medium +15 · Low +5 · Info +2 (max 100) — Grade A: 0 | B: 1–25 | C: 26–60 | D: 61–100";
        sevContainer.parentElement.appendChild(note);
    }

    function getPriorityInfo(item) {
        const sev = String((item && item.severity) || "Info").toLowerCase();
        const authMode = String((item && item.auth_mode) || "").toLowerCase();
        const combined = (String((item && item.title) || "") + " " + String((item && item.evidence) || "")).toUpperCase();

        const negativeMarkers = [
            "NO COMMON DATABASE PORTS EXPOSED",
            "NO DATABASE PORTS",
            "NOT EXPOSED",
            "NO VULNERABILITIES",
            "0 OPEN",
            "CLOSED"
        ];
        if (sev === "info" || negativeMarkers.some((m) => combined.includes(m))) {
            return { rank: 3, label: "P3", badgeClass: "p-badge-p3" };
        }

        const p1Tokens = [
            "OUTDATED", "VULNERABLE", "EXPLOIT",
            "IS REACHABLE", "PORT 21", "PORT 23", "PORT 445",
            ":21/TCP", ":23/TCP", ":445/TCP", ":3306/TCP", ":5432/TCP"
        ];
        if (sev === "high" || p1Tokens.some((t) => combined.includes(t))) {
            return { rank: 1, label: "P1", badgeClass: "p-badge-p1" };
        }

        const p2Tokens = ["INACTIVE", "FAILED", "MISSING", "UNENCRYPTED", "NO AUTH", "WEAK", "WEAKNESSES"];
        if ((authMode === "auth" && (sev === "medium" || sev === "low") && p2Tokens.some((t) => combined.includes(t))) || (sev === "medium" && p2Tokens.some((t) => combined.includes(t)))) {
            return { rank: 2, label: "P2", badgeClass: "p-badge-p2" };
        }

        return { rank: 3, label: "P3", badgeClass: "p-badge-p3" };
    }

    function getServiceQuickNote(item) {
        const text = ((item?.title || "") + " " + (item?.evidence || "")).toLowerCase();
        const map = {
            "21": "FTP (cleartext) — switch to SFTP/FTPS and restrict via firewall.",
            "22": "SSH — verify root login and password auth via Auth scan.",
            "23": "Telnet (unencrypted) — disable and migrate to SSH.",
            "25": "SMTP (mail) — verify open relay and limit to TLS/internal.",
            "53": "DNS — restrict recursion and external exposure.",
            "80": "HTTP — enforce HTTPS redirect and security headers.",
            "445": "SMB — disable SMBv1 and restrict share access.",
            "3306": "MySQL/MariaDB — verify bind-address and firewall rules.",
            "5432": "PostgreSQL — verify listen_addresses and pg_hba.conf."
        };
        for (const port of Object.keys(map)) {
            if (text.includes(":" + port + "/tcp") || text.includes("port " + port)) return map[port];
        }
        return null;
    }

    function extractCommandSnippet(remediationText) {
        const m = String(remediationText || "").match(
            /(sudo\s+[^\n;|]+|systemctl\s+(?:enable|disable|restart|start|stop)\s+[^\n;|]+|ufw\s+(?:enable|disable|allow|deny|limit|status)[^\n;|]*|apt(?:-get)?\s+(?:install|update|upgrade)[^\n;|]+)/i
        );
        return m ? m[1].trim() : "";
    }

    function renderPluginStatus(findings, pluginCounts) {
        const card = document.getElementById("pluginStatusCard");
        const box = document.getElementById("pluginStatusBody");
        if (!card || !box) return;
        let selected = [];
        try { selected = JSON.parse(card.getAttribute("data-selected-plugins") || "[]"); } catch (_) { }
        if (!selected.length) selected = Object.keys(pluginCounts || {});
        const mode = String(card.getAttribute("data-scan-mode") || "NON-AUTH").replace(/"/g, "").toUpperCase();
        const authOnly = ["ssh_audit", "auth_log_audit", "password_policy", "pkg_advisory", "system_health", "ufw_audit", "auth_config", "ports_audit", "sys_health_audit"];

        const reported = [], skipped = [], zero = [];
        selected.forEach((p) => {
            const c = (pluginCounts && pluginCounts[p]) || 0;
            if (c > 0) reported.push(`${p} (${c})`);
            else if (mode === "NON-AUTH" && authOnly.includes(p)) skipped.push(`${p} (NON-AUTH)`);
            else zero.push(`${p} (0)`);
        });

        const pills = [];
        reported.forEach((x) => pills.push(`<span class="status-chip chip-ok">Reported: ${escapeHtml(x)}</span>`));
        zero.forEach((x) => pills.push(`<span class="status-chip chip-warn">Zero: ${escapeHtml(x)}</span>`));
        skipped.forEach((x) => pills.push(`<span class="status-chip chip-muted">Skipped: ${escapeHtml(x)}</span>`));
        box.innerHTML = `<div class="status-chip-row">${pills.join("") || '<span class="empty-note">No plugin data.</span>'}</div>`;
    }

    function renderSvgRiskTrend(historyRows) {
        const svg = document.getElementById("v2RiskTrendSvg");
        const meta = document.getElementById("v2TrendMeta");
        if (!svg) return;
        const rows = Array.isArray(historyRows) ? historyRows.slice(0, 10).reverse() : [];
        if (!rows.length) {
            svg.innerHTML = '<text x="210" y="80" text-anchor="middle" fill="#94a3b8" font-size="12">No scan history yet</text>';
            return;
        }
        const scores = rows.map((r) => Number(r.risk_score ?? 0));
        const maxVal = Math.max(10, ...scores, 100);
        const w = 420, h = 150, padL = 34, padR = 16, padT = 16, padB = 26;
        const plotW = w - padL - padR, plotH = h - padT - padB;
        const pts = scores.map((v, i) => [
            padL + (rows.length === 1 ? plotW / 2 : (i / (rows.length - 1)) * plotW),
            padT + plotH - (Math.min(v, maxVal) / maxVal) * plotH,
            v,
            rows[i].id || (i + 1)
        ]);
        const polyline = pts.map((p) => `${p[0].toFixed(1)},${p[1].toFixed(1)}`).join(" ");
        const area = `${padL},${padT + plotH} ` + polyline + ` ${pts[pts.length - 1][0].toFixed(1)},${padT + plotH}`;
        const circles = pts.map((p) => `<circle cx="${p[0].toFixed(1)}" cy="${p[1].toFixed(1)}" r="4" fill="#38bdf8" stroke="#0f172a" stroke-width="1.5"><title>Scan #${p[3]}: ${p[2]}/100</title></circle>`).join("");
        const labels = pts.map((p) => `<text x="${p[0].toFixed(1)}" y="${h - 7}" text-anchor="middle" fill="#94a3b8" font-size="10">#${p[3]}</text>`).join("");
        svg.innerHTML = `
            <line x1="${padL}" y1="${padT + plotH}" x2="${w - padR}" y2="${padT + plotH}" stroke="rgba(148,163,184,0.25)" />
            <text x="8" y="${padT + 6}" fill="#94a3b8" font-size="10">100</text>
            <text x="14" y="${padT + plotH}" fill="#94a3b8" font-size="10">0</text>
            <polygon points="${area}" fill="rgba(56,189,248,0.16)" />
            <polyline fill="none" stroke="#38bdf8" stroke-width="2.5" points="${polyline}" />
            ${circles}${labels}
        `;
        if (meta) meta.textContent = `Last ${rows.length} scans`;
    }

    function renderSvgSeverity(findings) {
        const svg = document.getElementById("v2SeveritySvg");
        const meta = document.getElementById("v2SeverityMeta");
        if (!svg) return;
        const counts = { High: 0, Medium: 0, Low: 0, Info: 0 };
        (findings || []).forEach((f) => {
            const s = String(f?.severity || "Info").toLowerCase();
            if (s === "high") counts.High++;
            else if (s === "medium") counts.Medium++;
            else if (s === "low") counts.Low++;
            else counts.Info++;
        });
        const colors = { High: "#ef4444", Medium: "#f59e0b", Low: "#22c55e", Info: "#64748b" };
        const keys = Object.keys(counts);
        const maxC = Math.max(1, ...Object.values(counts));
        svg.innerHTML = keys.map((k, i) => {
            const val = counts[k];
            const barW = 48, gap = 18, x = 18 + i * (barW + gap);
            const bh = Math.round((val / maxC) * 92), y = 114 - bh;
            return `
                <rect x="${x}" y="${y}" width="${barW}" height="${bh}" rx="5" fill="${colors[k]}" opacity="0.92" />
                <text x="${x + barW / 2}" y="${Math.max(14, y - 5)}" text-anchor="middle" fill="#f1f5f9" font-size="11" font-weight="700">${val}</text>
                <text x="${x + barW / 2}" y="134" text-anchor="middle" fill="#94a3b8" font-size="10">${k}</text>
            `;
        }).join("");
        if (meta) meta.textContent = `${(findings || []).length} findings`;
    }

    function buildVisualDashboard() {
        let findings = [];
        try { findings = JSON.parse(document.getElementById("findingsDataJson")?.textContent || "[]"); } catch (_) { }

        const sevCounts = { High: 0, Medium: 0, Low: 0, Info: 0 };
        const pluginCounts = {};
        const fixItems = [], okItems = [];

        findings.forEach((f) => {
            const s = String(f?.severity || "Info").toLowerCase();
            const key = s === "high" ? "High" : s === "medium" ? "Medium" : s === "low" ? "Low" : "Info";
            sevCounts[key]++;
            const p = f?.plugin || "unknown";
            pluginCounts[p] = (pluginCounts[p] || 0) + 1;
            const pr = getPriorityInfo(f);
            if (pr.rank <= 2) fixItems.push(f);
            else okItems.push(f);
        });
        fixItems.sort((a, b) => getPriorityInfo(a).rank - getPriorityInfo(b).rank);

        const summaryStrip = document.getElementById("visualSummaryStrip");
        if (summaryStrip) {
            summaryStrip.innerHTML = `
                <div class="summary-pill pill-fix"><strong>${fixItems.length}</strong> Actionable (P1/P2)</div>
                <div class="summary-pill pill-ok"><strong>${okItems.length}</strong> Baseline / Monitor</div>
                <div class="summary-pill pill-plugins"><strong>${Object.keys(pluginCounts).length}</strong> Active Plugins</div>
            `;
        }

        renderPluginStatus(findings, pluginCounts);
        renderSeverityDonutChart("severityChartContainer", sevCounts, findings.length);
        renderScoringFormulaNote();
        renderBarChart("pluginChartContainer", Object.entries(pluginCounts), null, null);

        const fixList = document.getElementById("fixListContainer");
        const okList = document.getElementById("noFixListContainer");

        if (fixList) {
            if (!fixItems.length) {
                fixList.innerHTML = '<li class="compact-advice-item advice-note-muted">No confirmed P1/P2 attackable items in current scan.</li>';
            } else {
                const visible = showAllFixItems ? fixItems : fixItems.slice(0, 5);
                let html = visible.map((it) => {
                    const pr = getPriorityInfo(it);
                    const svc = getServiceQuickNote(it);
                    const cmd = extractCommandSnippet(it.remediation);
                    const sevLower = String(it.severity || "medium").toLowerCase();
                    return `
                        <li class="compact-advice-item prio-${escapeHtml(pr.label.toLowerCase())}">
                            <div class="compact-advice-top">
                                <span class="advice-title-wrap">
                                    <span class="prio-chip ${pr.badgeClass}">${pr.label}</span>
                                    <span class="sev ${escapeHtml(sevLower)}">${escapeHtml(it.severity || "Medium")}</span>
                                    <strong>${escapeHtml(it.title)}</strong>
                                </span>
                                <span class="mono advice-note-muted">${escapeHtml(it.target || "")}</span>
                            </div>
                            ${svc ? `<div class="advice-note-svc">${escapeHtml(svc)}</div>` : ""}
                            <div class="advice-note-rem">${escapeHtml(it.remediation || "")}</div>
                            ${cmd ? `<div class="cmd-highlight-box"><code class="cmd-code-text mono">${escapeHtml(cmd)}</code><button type="button" class="btn-copy-cmd" data-cmd="${escapeHtml(cmd)}">Copy</button></div>` : ""}
                        </li>
                    `;
                }).join("");
                if (fixItems.length > 5) {
                    html += `<button type="button" class="btn-show-more" id="toggleMoreFixBtn">${showAllFixItems ? "Show Top 5" : `Show All (${fixItems.length})`}</button>`;
                }
                fixList.innerHTML = html;
                const moreBtn = document.getElementById("toggleMoreFixBtn");
                if (moreBtn) {
                    moreBtn.addEventListener("click", () => {
                        showAllFixItems = !showAllFixItems;
                        buildVisualDashboard();
                    });
                }
            }
        }

        if (okList) {
            okList.innerHTML = okItems.length
                ? okItems.map((it) => {
                    const svc = getServiceQuickNote(it);
                    const sevLower = String(it.severity || "info").toLowerCase();
                    return `
                        <li class="compact-advice-item prio-p3">
                            <div class="compact-advice-top">
                                <span class="advice-title-wrap">
                                    <span class="sev ${escapeHtml(sevLower)}">${escapeHtml(it.severity || "Info")}</span>
                                    <strong>${escapeHtml(it.title)}</strong>
                                </span>
                                <span class="mono advice-note-muted">${escapeHtml(it.target || "")}</span>
                            </div>
                            ${svc ? `<span class="advice-note-svc">${escapeHtml(svc)}</span>` : `<span class="advice-note-ok">Baseline / No confirmed exploit</span>`}
                        </li>
                    `;
                }).join("")
                : '<li class="compact-advice-item advice-note-muted">No baseline items.</li>';
        }

        fixList?.querySelectorAll(".btn-copy-cmd").forEach((btn) => {
            btn.addEventListener("click", () => {
                const cmd = btn.getAttribute("data-cmd") || "";
                navigator.clipboard?.writeText(cmd).catch(() => { });
                btn.textContent = "Copied";
                btn.classList.add("copied");
                setTimeout(() => { btn.textContent = "Copy"; btn.classList.remove("copied"); }, 1400);
            });
        });
    }

    function setAdviceFilter(mode) {
        currentAdviceFilter = mode || "all";
        const fixBox = document.querySelector(".advice-box.fix-box");
        const okBox = document.querySelector(".advice-box.ok-box");
        const grid = document.querySelector(".advice-grid");
        document.querySelectorAll("[data-advice-filter]").forEach((btn) => {
            btn.classList.toggle("active", btn.getAttribute("data-advice-filter") === currentAdviceFilter);
        });
        if (fixBox) fixBox.style.display = currentAdviceFilter === "ok" ? "none" : "block";
        if (okBox) okBox.style.display = currentAdviceFilter === "fix" ? "none" : "block";
        if (grid) grid.style.gridTemplateColumns = currentAdviceFilter === "all" ? "" : "1fr";
    }

    function initPluginLevelTabs() {
        const tabs = document.querySelectorAll(".level-tab-btn");
        const items = document.querySelectorAll("[data-plugin-item]");
        const groups = document.querySelectorAll(".plugin-group");
        if (!tabs.length || !items.length) return;
        tabs.forEach((tab) => {
            tab.addEventListener("click", () => {
                tabs.forEach((t) => t.classList.remove("active"));
                tab.classList.add("active");
                const lvl = (tab.getAttribute("data-level") || "ALL").toUpperCase();
                items.forEach((el) => {
                    el.style.display = (lvl === "ALL" || (el.getAttribute("data-level") || "").toUpperCase() === lvl) ? "" : "none";
                });
                groups.forEach((g) => {
                    const anyVis = Array.from(g.querySelectorAll("[data-plugin-item]")).some((el) => el.style.display !== "none");
                    g.style.display = anyVis ? "" : "none";
                });
            });
        });
    }

    document.addEventListener("DOMContentLoaded", () => {
        toggleAuthBox();
        initPluginLevelTabs();

        let findings = [];
        try { findings = JSON.parse(document.getElementById("findingsDataJson")?.textContent || "[]"); } catch (_) { }

        renderCompactFindingsTable(findings);
        renderSvgSeverity(findings);

        const historyRows = Array.from(document.querySelectorAll(".history-row")).map((row, i) => {
            const txt = row.textContent || "";
            const idM = txt.match(/#(\d+)/);
            const gM = txt.match(/Grade\s+([A-D])/i);
            const map = { A: 0, B: 10, C: 40, D: 75 };
            return { id: idM ? Number(idM[1]) : i + 1, risk_score: gM ? (map[gM[1].toUpperCase()] ?? 10) : 10 };
        });
        renderSvgRiskTrend(historyRows);

        document.getElementById("scan_mode")?.addEventListener("change", toggleAuthBox);
        document.getElementById("selectAllPluginsBtn")?.addEventListener("click", () => {
            document.querySelectorAll('input[name="plugins"]').forEach((cb) => { cb.checked = true; });
        });
        document.getElementById("clearPluginsBtn")?.addEventListener("click", () => {
            document.querySelectorAll('input[name="plugins"]').forEach((cb) => { cb.checked = false; });
        });
        document.getElementById("findingSearchInput")?.addEventListener("input", () => renderCompactFindingsTable(findings));

        document.querySelectorAll("[data-sev-filter]").forEach((btn) => {
            btn.addEventListener("click", () => {
                currentSeverityFilter = (btn.getAttribute("data-sev-filter") || "ALL").toUpperCase();
                document.querySelectorAll("[data-sev-filter]").forEach((b) => b.classList.toggle("active", b === btn));
                renderCompactFindingsTable(findings);
            });
        });

        document.getElementById("openVisualBtn")?.addEventListener("click", () => {
            const t0 = performance.now();
            buildVisualDashboard();
            setAdviceFilter(currentAdviceFilter);
            const meta = document.getElementById("scanMetaInfo");
            if (meta) meta.textContent = `Viewed: ${((performance.now() - t0) / 1000).toFixed(2)}s`;
            document.getElementById("rawFindingsView").style.display = "none";
            const vis = document.getElementById("visualDashboardView");
            vis.style.display = "block";
            vis.scrollIntoView({ behavior: "smooth", block: "start" });
        });

        document.getElementById("closeVisualBtn")?.addEventListener("click", () => {
            document.getElementById("visualDashboardView").style.display = "none";
            const raw = document.getElementById("rawFindingsView");
            raw.style.display = "block";
            raw.scrollIntoView({ behavior: "smooth", block: "start" });
        });

        document.querySelectorAll("[data-advice-filter]").forEach((btn) => {
            btn.addEventListener("click", () => setAdviceFilter(btn.getAttribute("data-advice-filter")));
        });
    });
})();