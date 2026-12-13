(function () {
    let currentAdviceFilter = "all";

    function escapeHtml(str) {
        return String(str || "")
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;");
    }

    function linkifyEvidenceBoxes() {
        document.querySelectorAll(".evidence-box").forEach((box) => {
            box.innerHTML = box.innerHTML.replace(
                /(https?:\/\/[^\s<|]+)/g,
                '<a href="$1" target="_blank" rel="noopener noreferrer" class="evidence-link">$1</a>'
            );
        });
    }

    function toggleAuthBox() {
        const mode = document.getElementById("scan_mode");
        const authBox = document.getElementById("authBox");
        if (!mode || !authBox) return;
        authBox.style.display = (mode.value === "auth" || mode.value === "all") ? "block" : "none";
    }

    function renderBarChart(containerId, entries, colorMap, fallbackColor) {
        const container = document.getElementById(containerId);
        if (!container) return;

        if (!entries.length) {
            container.innerHTML = '<div class="empty-note">No data available.</div>';
            return;
        }

        const maxVal = Math.max.apply(
            null,
            entries.map((pair) => pair[1]).concat([1])
        );

        container.innerHTML = entries.map((pair) => {
            const label = pair[0];
            const count = pair[1];
            const pct = Math.round((count / maxVal) * 100);
            const color = (colorMap && colorMap[label]) ? colorMap[label] : (fallbackColor || "#38bdf8");

            return (
                '<div class="bar-row">' +
                '<div class="bar-meta">' +
                '<span>' + escapeHtml(label) + '</span>' +
                '<span class="mono">' + count + '</span>' +
                '</div>' +
                '<div class="bar-track">' +
                '<div class="bar-fill" style="width: ' + pct + '%; background: ' + color + ';"></div>' +
                '</div>' +
                '</div>'
            );
        }).join("");
    }

    function needsFix(item) {
        const sev = String((item && item.severity) || "").toLowerCase();
        const title = String((item && item.title) || "").toUpperCase();
        const evidence = String((item && item.evidence) || "").toUpperCase();

        if (sev === "high" || sev === "medium") return true;
        if (
            title.indexOf("OUTDATED") !== -1 ||
            title.indexOf("INACTIVE") !== -1 ||
            title.indexOf("FAILED") !== -1 ||
            title.indexOf("MISSING") !== -1
        ) {
            return true;
        }
        if (
            evidence.indexOf("OUTDATED") !== -1 ||
            evidence.indexOf("INACTIVE") !== -1 ||
            evidence.indexOf("WEAKNESSES") !== -1
        ) {
            return true;
        }
        return false;
    }

    function getMyanmarNote(it) {
        const text = (String((it && it.title) || "") + " " + String((it && it.evidence) || "")).toLowerCase();
        if (text.indexOf("password") !== -1 || text.indexOf("login.defs") !== -1) {
            return "Password သက်တမ်းနဲ့ အရှည်စည်းကမ်း အားနည်းနေလို့ ခိုင်မာအောင် ပြင်သင့်သည်။";
        }
        if (text.indexOf("failed ssh") !== -1 || text.indexOf("authentication attempts") !== -1) {
            return "SSH ဝင်ရောက်မှု မှားယွင်းကြိုးစားမှု များနေလို့ log စစ်ပြီး ကာကွယ်မှု တိုးမြှင့်သင့်သည်။";
        }
        if (text.indexOf("ufw") !== -1 && text.indexOf("inactive") !== -1) {
            return "System/disk ကောင်းပေမဲ့ UFW firewall ပိတ်ထားလို့ စစ်ဆေးပြီး ဖွင့်/ပြင်သင့်သည်။";
        }
        if (text.indexOf("missing http security headers") !== -1) {
            return "Web server မှာ security header တွေ လိုနေလို့ ထည့်သွင်းပြင်ဆင်သင့်သည်။";
        }
        if (text.indexOf("outdated") !== -1) {
            return "Software/package ဟောင်းနေလို့ update တင်ပြီး ပြင်သင့်သည်။";
        }
        return "လုံခြုံရေး သို့မဟုတ် configuration အရ စစ်ဆေးပြီး လိုအပ်သလို ပြင်ဆင်သင့်သည်။";
    }

    function getServiceQuickNote(item) {
        const portVal = item && item.port ? String(item.port).trim() : "";
        const text = String(
            ((item && item.title) || "") + " " +
            ((item && item.plugin) || "") + " " +
            ((item && item.detail) || "")
        ).toLowerCase();

        const serviceMap = {
            "21": "FTP (File Transfer) Cleartext ဖြစ်နိုင်လို့ anonymous login / weak password ရှိမရှိ စစ်ပါ (SFTP/FTPS သုံးပါ)။",
            "22": "SSH (Secure Shell) Remote login ဝန်ဆောင်မှု ဖြစ်ပြီး root login ပိတ်ထားမှု၊ key auth နဲ့ brute-force ရှိမရှိ စစ်ပါ။",
            "23": "Telnet Unencrypted remote access ဖြစ်လို့ လုံခြုံမှုအားနည်းသည်။ ပိတ်ထားပြီး SSH သို့ ပြောင်းသုံးသင့်သည်။",
            "80": "HTTP (Web) Web server/banner ဖြစ်ပြီး exposed admin/directory တွေနဲ့ login လုံခြုံရေး စစ်ပါ။",
            "139": "NetBIOS / SMB File/printer sharing ဝန်ဆောင်မှု ဖြစ်ပြီး open share နဲ့ version vulnerability စစ်ပါ။",
            "443": "HTTPS (Secure Web) TLS/SSL encrypted web ဖြစ်ပြီး certificate နဲ့ security headers တွေကို စစ်ပါ။",
            "445": "SMB Windows/Samba share ဝန်ဆောင်မှု ဖြစ်ပြီး SMBv1 / null session / share permission တွေ စစ်ပါ။",
            "3306": "MySQL Database Database port ဖြစ်ပြီး network ထဲမှာ open ဖြစ်နေရင် access control နဲ့ config စစ်ပါ။"
        };

        if (portVal && serviceMap[portVal]) {
            return serviceMap[portVal];
        }

        if (text.includes("21") || text.includes("ftp")) return serviceMap["21"];
        if (text.includes("22") || text.includes("ssh")) return serviceMap["22"];
        if (text.includes("23") || text.includes("telnet")) return serviceMap["23"];
        if (text.includes("445") || text.includes("smb") || text.includes("samba")) return serviceMap["445"];
        if (text.includes("139") || text.includes("netbios")) return serviceMap["139"];
        if (text.includes("443") || text.includes("https")) return serviceMap["443"];
        if (text.includes("80") || text.includes("http")) return serviceMap["80"];
        if (text.includes("3306") || text.includes("mysql")) return serviceMap["3306"];

        return null;
    }

    function renderPluginStatus(findings, pluginCounts) {
        const card = document.getElementById("pluginStatusCard");
        const box = document.getElementById("pluginStatusBody");
        if (!card || !box) return;

        let selectedPlugins = [];
        try {
            selectedPlugins = JSON.parse(card.getAttribute("data-selected-plugins") || "[]");
            if (!Array.isArray(selectedPlugins)) selectedPlugins = [];
        } catch (e) {
            selectedPlugins = [];
        }

        if (selectedPlugins.length === 0 && pluginCounts) {
            selectedPlugins = Object.keys(pluginCounts);
        }

        let scanMode = "NON-AUTH";
        try {
            const parsedMode = JSON.parse(card.getAttribute("data-scan-mode") || '"NON-AUTH"');
            scanMode = String(parsedMode || "NON-AUTH").toUpperCase();
        } catch (e) {
            scanMode = String(card.getAttribute("data-scan-mode") || "NON-AUTH").toUpperCase();
        }

        const authOnlyPlugins = ["ssh_audit", "auth_log_audit", "password_policy", "pkg_advisory", "system_health"];
        const skippedList = [];
        const zeroOrFailedList = [];

        selectedPlugins.forEach((pName) => {
            const count = (pluginCounts && pluginCounts[pName]) || 0;
            const isAuthPlugin = authOnlyPlugins.indexOf(pName) !== -1;

            if (scanMode === "NON-AUTH" && isAuthPlugin && count === 0) {
                skippedList.push(pName + " (NON-AUTH mode ဖြစ်လို့ ကျော်ထား/မစစ်ရသေး)");
            } else if (count === 0) {
                zeroOrFailedList.push(pName + " (Finding မထွက် - 0 findings / check skip or fail)");
            }
        });

        let html = "";

        if (zeroOrFailedList.length > 0) {
            html += "<div class='advice-note-warn'><strong>Unconfirmed / Zero-Finding / Possible Failed Plugins:</strong><ul>";
            zeroOrFailedList.forEach((item) => {
                html += "<li><span class='mono'>" + escapeHtml(item) + "</span></li>";
            });
            html += "</ul></div>";
        }

        if (skippedList.length > 0) {
            html += "<div class='advice-note-muted'><strong>Skipped Plugins:</strong><ul>";
            skippedList.forEach((item) => {
                html += "<li><span class='mono'>" + escapeHtml(item) + "</span></li>";
            });
            html += "</ul></div>";
        }

        if (zeroOrFailedList.length === 0 && skippedList.length === 0) {
            html += "<div class='advice-note-ok'>Active plugins completed with findings (" + selectedPlugins.length + " plugin(s) reported).</div>";
        }

        box.innerHTML = html;
    }

    function buildVisualDashboard() {
        let findings = [];
        try {
            const rawEl = document.getElementById("findingsDataJson");
            findings = rawEl ? JSON.parse(rawEl.textContent || "[]") : [];
        } catch (e) {
            findings = [];
        }

        const sevCounts = { High: 0, Medium: 0, Low: 0, Info: 0 };
        const pluginCounts = {};
        const fixItems = [];
        const okItems = [];

        findings.forEach((item) => {
            const sevRaw = String((item && item.severity) || "Info").toLowerCase();
            const sevKey = sevRaw === "high" ? "High"
                : sevRaw === "medium" ? "Medium"
                    : sevRaw === "low" ? "Low" : "Info";
            sevCounts[sevKey] = (sevCounts[sevKey] || 0) + 1;

            const pName = (item && item.plugin) || "unknown";
            pluginCounts[pName] = (pluginCounts[pName] || 0) + 1;

            if (needsFix(item)) {
                fixItems.push(item);
            } else {
                okItems.push(item);
            }
        });

        renderPluginStatus(findings, pluginCounts);

        renderBarChart(
            "severityChartContainer",
            Object.entries(sevCounts),
            {
                High: "#ef4444",
                Medium: "#f59e0b",
                Low: "#38bdf8",
                Info: "#64748b"
            },
            "#38bdf8"
        );

        renderBarChart(
            "pluginChartContainer",
            Object.entries(pluginCounts),
            null,
            "#22d3ee"
        );

        const fixList = document.getElementById("fixListContainer");
        const okList = document.getElementById("noFixListContainer");

        if (fixList) {
            if (fixItems.length) {
                fixList.innerHTML = fixItems.map((it) => {
                    const serviceNote = getServiceQuickNote(it);
                    const serviceHtml = serviceNote
                        ? '<br/><span class="advice-note-svc">ဝန်ဆောင်မှု (Service): ' + escapeHtml(serviceNote) + '</span>'
                        : "";

                    return (
                        '<li class="advice-item">' +
                        '<strong>' + escapeHtml(it.title) + '</strong><br/>' +
                        '<span class="advice-note-warn">အဓိပ္ပာယ်: ' + escapeHtml(getMyanmarNote(it)) + '</span>' +
                        serviceHtml + '<br/>' +
                        '<span class="advice-note-rem">လုပ်ဆောင်ရန်: ' + escapeHtml(it.remediation || "Review and apply recommended configuration/update.") + '</span>' +
                        '</li>'
                    );
                }).join("");
            } else {
                fixList.innerHTML = '<li class="advice-item advice-note-muted">အခုလောလောဆယ် ချက်ချင်းပြင်ရန် လိုအပ်သော High/Medium ပြဿနာ မတွေ့ရှိပါ။</li>';
            }
        }

        if (okList) {
            if (okItems.length) {
                okList.innerHTML = okItems.map((it) => {
                    return (
                        '<li class="advice-item">' +
                        '<strong>' + escapeHtml(it.title) + '</strong><br/>' +
                        '<span class="advice-note-ok">လက်ရှိ အခြေအနေ အဆင်ပြေနေသေးသည် (ပြင်ရန် မလိုသေးပါ)။</span>' +
                        '</li>'
                    );
                }).join("");
            } else {
                okList.innerHTML = '<li class="advice-item advice-note-muted">ပြင်ရန် မလိုသေးသော အချက် သီးသန့် မရှိပါ။</li>';
            }
        }
    }

    function setAdviceFilter(mode) {
        currentAdviceFilter = mode || "all";

        const fixBox = document.querySelector(".advice-box.fix-box");
        const okBox = document.querySelector(".advice-box.ok-box");
        const grid = document.querySelector(".advice-grid");

        document.querySelectorAll("[data-advice-filter]").forEach((btn) => {
            btn.classList.toggle("active", btn.getAttribute("data-advice-filter") === currentAdviceFilter);
        });

        if (currentAdviceFilter === "all") {
            if (fixBox) fixBox.style.display = "block";
            if (okBox) okBox.style.display = "block";
            if (grid) grid.style.gridTemplateColumns = "";
        } else if (currentAdviceFilter === "fix") {
            if (fixBox) fixBox.style.display = "block";
            if (okBox) okBox.style.display = "none";
            if (grid) grid.style.gridTemplateColumns = "1fr";
        } else if (currentAdviceFilter === "ok") {
            if (fixBox) fixBox.style.display = "none";
            if (okBox) okBox.style.display = "block";
            if (grid) grid.style.gridTemplateColumns = "1fr";
        }
    }

    function updateScanMeta(elapsedMs) {
        const metaEl = document.getElementById("scanMetaInfo");
        if (!metaEl) return;
        const now = new Date();
        const pad = (n) => String(n).padStart(2, "0");
        const ts = now.getFullYear() + "-" + pad(now.getMonth() + 1) + "-" + pad(now.getDate()) +
            " " + pad(now.getHours()) + ":" + pad(now.getMinutes()) + ":" + pad(now.getSeconds());
        const sec = ((elapsedMs || 0) / 1000).toFixed(2);
        metaEl.textContent = "Viewed: " + ts + " (" + sec + "s)";
    }

    function openVisualDashboard() {
        const t0 = performance.now();
        buildVisualDashboard();
        updateScanMeta(performance.now() - t0);
        setAdviceFilter(currentAdviceFilter);
        const rawView = document.getElementById("rawFindingsView");
        const visView = document.getElementById("visualDashboardView");
        if (rawView) rawView.style.display = "none";
        if (visView) {
            visView.style.display = "block";
            visView.scrollIntoView({ behavior: "smooth", block: "start" });
        }
    }

    function closeVisualDashboard() {
        const rawView = document.getElementById("rawFindingsView");
        const visView = document.getElementById("visualDashboardView");
        if (visView) visView.style.display = "none";
        if (rawView) {
            rawView.style.display = "block";
            rawView.scrollIntoView({ behavior: "smooth", block: "start" });
        }
    }

    function initPluginLevelTabs() {
        const tabs = document.querySelectorAll(".level-tab-btn");
        const items = document.querySelectorAll("[data-plugin-item]");
        const groups = document.querySelectorAll(".plugin-group");
        if (!tabs.length || !items.length) return;

        function filterByLevel(selectedLevel) {
            items.forEach((item) => {
                const itemLevel = (item.getAttribute("data-level") || "").toUpperCase();
                const show = selectedLevel === "ALL" || itemLevel === selectedLevel;
                item.style.display = show ? "" : "none";
            });

            groups.forEach((group) => {
                const groupItems = group.querySelectorAll("[data-plugin-item]");
                const anyVisible = Array.from(groupItems).some((el) => el.style.display !== "none");
                group.style.display = anyVisible ? "" : "none";
            });
        }

        tabs.forEach((tab) => {
            tab.addEventListener("click", () => {
                tabs.forEach((t) => t.classList.remove("active"));
                tab.classList.add("active");
                const level = (tab.getAttribute("data-level") || "ALL").toUpperCase();
                filterByLevel(level);
            });
        });
    }

    document.addEventListener("DOMContentLoaded", () => {
        linkifyEvidenceBoxes();
        toggleAuthBox();
        initPluginLevelTabs();

        const modeSelect = document.getElementById("scan_mode");
        if (modeSelect) {
            modeSelect.addEventListener("change", toggleAuthBox);
        }

        const openBtn = document.getElementById("openVisualBtn");
        if (openBtn) {
            openBtn.addEventListener("click", openVisualDashboard);
        }

        const closeBtn = document.getElementById("closeVisualBtn");
        if (closeBtn) {
            closeBtn.addEventListener("click", closeVisualDashboard);
        }

        document.querySelectorAll("[data-advice-filter]").forEach((btn) => {
            btn.addEventListener("click", () => {
                setAdviceFilter(btn.getAttribute("data-advice-filter"));
            });
        });
    });
})();