let activeEventSource = null;

// Every value shown on the page comes from remote hosts (nmap banners,
// certificate fields, WHOIS data): always escape before using innerHTML.
function esc(value) {
    return String(value ?? "")
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");
}

function errorHtml(message) {
    return `<span class="data-value status-danger">${esc(message)}</span>`;
}

// fetch wrapper: parses JSON and turns API errors into exceptions.
async function postJSON(url, payload) {
    const res = await fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload)
    });
    let data = {};
    try { data = await res.json(); } catch (_) { /* non-JSON error page */ }
    if (!res.ok) throw new Error(data.error || `Request failed (${res.status})`);
    return data;
}

function normalizeTarget(value) {
    if (!value) return "";
    return value
        .trim()
        .replace(/^https?:\/\//i, "")
        .replace(/^www\./i, "")
        .replace(/\/.*$/, "")
        .replace(/:\d+$/, "")
        .toLowerCase();
}

function isValidTarget(target) {
    const label = "[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?";
    const domainRegex = new RegExp(`^(?:${label}\\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$`, "i");
    const ipRegex = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
    return domainRegex.test(target) || ipRegex.test(target);
}

function createSkeletonCard(title, idPrefix, iconName) {
    return `
        <div class="card-enterprise" id="${idPrefix}">
            <div class="card-header">
                <div class="card-title-group">
                    <div class="card-icon">
                        <i data-lucide="${iconName}"></i>
                    </div>
                    <div>
                        <h3>${title}</h3>
                        <span class="card-subtitle">Live Intelligence</span>
                    </div>
                </div>
            </div>
            <div id="${idPrefix}-body" class="card-body">
                <div class="skeleton-line"></div>
                <div class="skeleton-line short"></div>
            </div>
        </div>
    `;
}

// ======================================================
// SSE PROGRESS & SIMULATED PROGRESS
// ======================================================

function initRealProgress(target, elementId) {
    const el = document.getElementById(elementId);
    el.innerHTML = `
        <div class="progress-wrapper">
            <div class="progress-container">
                <div id="progress-bar-${elementId}" class="progress-bar"></div>
            </div>
            <div class="progress-meta">
                <span class="progress-text" id="progress-text-${elementId}">Initializing scan...</span>
                <span class="progress-percent" id="progress-percent-${elementId}">0%</span>
            </div>
        </div>
    `;

    const bar = document.getElementById(`progress-bar-${elementId}`);
    const text = document.getElementById(`progress-text-${elementId}`);
    const percentText = document.getElementById(`progress-percent-${elementId}`);

    let currentPercent = 0;
    let fakeProgressInterval = null;

    const updateUI = (val) => {
        currentPercent = val;
        if (bar) bar.style.width = `${currentPercent}%`;
        if (percentText) percentText.innerText = `${currentPercent.toFixed(1)}%`;
    };

    fakeProgressInterval = setInterval(() => {
        if (currentPercent < 92) {
            const increment = Math.random() * 1.5;
            const nextVal = Math.min(currentPercent + increment, 92);
            updateUI(nextVal);
            if (text) text.innerText = "Deep scanning infrastructure...";
        } else {
            clearInterval(fakeProgressInterval);
        }
    }, 600);

    const eventSource = new EventSource(`/api/scan-stream?target=${encodeURIComponent(target)}`);

    eventSource.onerror = () => {
        clearInterval(fakeProgressInterval);
        eventSource.close();
    };

    eventSource.addEventListener("scan-error", (event) => {
        clearInterval(fakeProgressInterval);
        eventSource.close();
        el.innerHTML = errorHtml(event.data || "Scan failed");
    });

    eventSource.addEventListener("progress", (event) => {
        const realPercent = parseFloat(event.data);
        if (isNaN(realPercent)) return;
        if (realPercent > currentPercent) {
            updateUI(Math.min(realPercent, 99));
        }
    });

    eventSource.addEventListener("done", () => {
        clearInterval(fakeProgressInterval);
        updateUI(100);
        if (text) text.innerText = "Scan completed";
        eventSource.close();
    });

    eventSource.cleanup = () => {
        clearInterval(fakeProgressInterval);
        eventSource.close();
    };

    return eventSource;
}

// ======================================================
// LOOKUP
// ======================================================

async function lookup() {
    const input = document.getElementById("target");
    let target = normalizeTarget(input.value.trim());
    const resultsDiv = document.getElementById("results");

    if (!target) return;

    if (activeEventSource) {
        if (activeEventSource.cleanup) activeEventSource.cleanup();
        else activeEventSource.close();
    }

    input.value = target;

    if (!isValidTarget(target)) {
        resultsDiv.innerHTML = `
            <div class="card-enterprise">
                <div class="card-body">
                    <span class="data-value status-danger">Invalid domain or IP</span>
                </div>
            </div>
        `;
        return;
    }

    resultsDiv.innerHTML = `
        ${createSkeletonCard("WHOIS Registry", "whois-card", "file-text")}
        ${createSkeletonCard("Location", "loc-card", "map-pin")}
        ${createSkeletonCard("Exposed Ports", "ports-card", "cpu")}
        ${createSkeletonCard("DNS Records", "dns-card", "globe")}
        ${createSkeletonCard("MX Records", "mx-card", "mail")}
        ${createSkeletonCard("SSL Certificate", "ssl-card", "shield-check")}
    `;

    if (typeof lucide !== "undefined") lucide.createIcons();

    activeEventSource = initRealProgress(target, "ports-card-body");
    const portsContainer = document.getElementById("ports-card-body");
    let portsRendered = false;

    activeEventSource.addEventListener("port", (event) => {
        const port = JSON.parse(event.data);
        if (!portsRendered) portsRendered = true;

        if (!/^\d+$/.test(String(port.port))) return;
        const portId = `port-${port.port}`;
        if (!document.getElementById(portId)) {
            const portHtml = `
                <div class="port-item" id="${portId}">
                    <div class="port-info">
                        <span class="port-number">PORT ${esc(port.port)}</span>
                        <span class="port-desc">${esc(port.service || "Unknown service")}</span>
                        ${port.version ? `<span class="port-version">${esc(port.version)}</span>` : ""}
                    </div>
                    <span class="badge-open">${esc(String(port.status || "").toUpperCase())}</span>
                </div>
            `;
            portsContainer.insertAdjacentHTML('beforeend', portHtml);
            if (typeof lucide !== "undefined") lucide.createIcons();
        }
    });

    activeEventSource.addEventListener("result", (event) => {
        const data = JSON.parse(event.data);
        if (!data.length && !portsRendered) {
            portsContainer.insertAdjacentHTML('beforeend', `<span class="data-value">No exposed ports detected</span>`);
        }
    });

    // ======================================================
    // WHOIS - AJUSTADO PARA SEPARAR ORG E AS
    // ======================================================
    postJSON("/api/whois", { target })
    .then(data => {
        const whoisBody = document.getElementById("whois-card-body");
        if (whoisBody) {
            // Extrai apenas o AS (ex: AS28604) do campo 'as' que vem da API
            let asNumber = "N/A";
            if (data.as) {
                const match = data.as.match(/AS\d+/i);
                asNumber = match ? match[0] : data.as;
            }

            whoisBody.innerHTML = `
                <div class="data-row">
                    <span class="data-label">Organization</span>
                    <span class="data-value">${esc(data.owner || "Unknown")}</span>
                </div>
                <div class="data-row">
                    <span class="data-label">AS Number</span>
                    <span class="data-value">${esc(asNumber)}</span>
                </div>
                <div class="data-row">
                    <span class="data-label">Country</span>
                    <span class="data-value">${esc(data.country || "Unknown")}</span>
                </div>
            `;
        }
        const locBody = document.getElementById("loc-card-body");
        if (locBody) {
            locBody.innerHTML = `
                <div class="data-row">
                    <span class="data-label">City</span>
                    <span class="data-value">${esc(data.city || "Unknown")}</span>
                </div>
                <div class="data-row">
                    <span class="data-label">Region</span>
                    <span class="data-value">${esc(data.region || "Unknown")}</span>
                </div>
            `;
        }
    })
    .catch(err => {
        ["whois-card-body", "loc-card-body"].forEach(id => {
            const el = document.getElementById(id);
            if (el) el.innerHTML = errorHtml(err.message);
        });
    });

    postJSON("/api/dns", { target })
    .then(data => {
        const dnsBody = document.getElementById("dns-card-body");
        if (dnsBody) {
            dnsBody.innerHTML = (data.ips || []).map(ip => `
                <div class="data-row">
                    <span class="data-label">A Record</span>
                    <span class="data-value">${esc(ip)}</span>
                </div>
            `).join("") || '<span class="data-value">None</span>';
        }
        const mxBody = document.getElementById("mx-card-body");
        if (mxBody) {
            mxBody.innerHTML = (data.mx || []).map(mx => `
                <div class="data-row">
                    <span class="data-label">MX</span>
                    <span class="data-value">${esc(mx)}</span>
                </div>
            `).join("") || '<span class="data-value">None</span>';
        }
    })
    .catch(err => {
        ["dns-card-body", "mx-card-body"].forEach(id => {
            const el = document.getElementById(id);
            if (el) el.innerHTML = errorHtml(err.message);
        });
    });

    postJSON("/api/ssl", { target })
    .then(data => {
        const container = document.getElementById("ssl-card-body");
        if (!container) return;
        if (!data.active) {
            container.innerHTML = `<span class="data-value status-danger">SSL not detected</span>`;
            return;
        }
        container.innerHTML = `
            <div class="data-row">
                <span class="data-label">Issuer</span>
                <span class="data-value">${esc(data.issuer || "Unknown")}</span>
            </div>
            <div class="data-row">
                <span class="data-label">Expiration</span>
                <span class="data-value${data.days_left < 15 ? " status-danger" : ""}">${esc(data.days_left)} days</span>
            </div>
            <div class="data-row">
                <span class="data-label">Trusted</span>
                <span class="data-value${data.valid ? "" : " status-danger"}">${data.valid ? "Yes" : "No (self-signed, expired or name mismatch)"}</span>
            </div>
        `;
    })
    .catch(err => {
        const el = document.getElementById("ssl-card-body");
        if (el) el.innerHTML = errorHtml(err.message);
    });
}

// No inline scripts or handlers in the HTML: the CSP blocks them.
if (typeof lucide !== "undefined") lucide.createIcons();

document.getElementById("analyze").addEventListener("click", lookup);

document.getElementById("target").addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
        lookup();
    }
});
