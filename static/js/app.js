let activeEventSource = null;
let currentTarget = "";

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
                    <i data-lucide="${iconName}"></i>
                    <h3>${title}</h3>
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

    resetDeep();
    if (activeEventSource) {
        if (activeEventSource.cleanup) activeEventSource.cleanup();
        else activeEventSource.close();
    }

    input.value = target;
    currentTarget = target;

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
        ${portsCard()}
        ${createSkeletonCard("WHOIS Registry", "whois-card", "file-text")}
        ${createSkeletonCard("Location", "loc-card", "map-pin")}
        ${createSkeletonCard("HTTP Security", "http-card", "shield")}
        ${createSkeletonCard("DNS Records", "dns-card", "globe")}
        ${createSkeletonCard("Email", "mx-card", "mail")}
        ${createSkeletonCard("SSL Certificate", "ssl-card", "shield-check")}
    `;

    if (typeof lucide !== "undefined") lucide.createIcons();

    activeEventSource = initRealProgress(target, "ports-progress");
    const portsGrid = document.getElementById("ports-grid");
    const session = deep;

    activeEventSource.addEventListener("port", (event) => {
        const port = JSON.parse(event.data);
        if (!/^\d+$/.test(String(port.port)) || document.getElementById(`port-${port.port}`)) return;
        const next = [...portsGrid.children].find(el => Number(el.dataset.port) > Number(port.port));
        if (next) next.insertAdjacentHTML("beforebegin", portTile(port));
        else portsGrid.insertAdjacentHTML("beforeend", portTile(port));
        if (typeof lucide !== "undefined") lucide.createIcons();
        updatePortCount();
    });

    let edgeName = "";
    activeEventSource.addEventListener("edge", (event) => { edgeName = event.data; });

    activeEventSource.addEventListener("unconfirmed", (event) => {
        const list = JSON.parse(event.data);
        if (!list.length) return;
        const why = edgeName
            ? `${edgeName} accepts connections on these ports for every site, but nothing answered behind them.`
            : "These ports accept the connection and close it without answering, usually a firewall or proxy.";
        document.getElementById("ports-ignored").innerHTML = `
            <details class="port-ignored">
                <summary>${list.length} port${list.length > 1 ? "s" : ""} ignored: no live service</summary>
                <p>${esc(why)}</p>
                <p class="port-version">${esc(list.join(", "))}</p>
            </details>
        `;
    });

    // The server runs one scan per visitor at a time, so analyses requested
    // meanwhile wait in the queue.
    const scanEnded = (completed) => {
        if (session !== deep) return;
        if (completed) {
            document.getElementById("ports-progress").hidden = true;
            if (!portsGrid.children.length) {
                portsGrid.innerHTML = `<p class="ports-empty">No online services detected on the ports checked.</p>`;
            }
        }
        deep.ready = true;
        deep.failed = !completed;
        pumpDeep();
    };
    activeEventSource.addEventListener("done", () => scanEnded(true));
    activeEventSource.addEventListener("scan-error", () => scanEnded(false));
    activeEventSource.addEventListener("error", () => {
        if (session !== deep || deep.ready) return;
        document.getElementById("ports-progress").innerHTML = errorHtml("Connection lost, run the scan again");
        scanEnded(false);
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

    loadHTTP(target);

    postJSON("/api/dns", { target })
    .then(data => {
        const dnsBody = document.getElementById("dns-card-body");
        if (dnsBody) {
            dnsBody.innerHTML = (data.ips || []).map(ip => `
                <div class="data-row">
                    <span class="data-label">${ip.includes(":") ? "AAAA" : "A"} Record</span>
                    <span class="data-value">${esc(ip)}</span>
                </div>
            `).join("") || '<span class="data-value">None</span>';
            dnsBody.insertAdjacentHTML("beforeend", (data.ns || []).map(ns => row("NS", ns)).join(""));
        }
        const mxBody = document.getElementById("mx-card-body");
        if (mxBody) {
            mxBody.innerHTML = (data.mx || []).map(mx => `
                <div class="data-row">
                    <span class="data-label">MX</span>
                    <span class="data-value">${esc(mx)}</span>
                </div>
            `).join("") || row("MX", "None");
            if (/[a-z]/.test(target)) {
                const policy = /;\s*p=(\w+)/i.exec(data.dmarc || "");
                mxBody.insertAdjacentHTML("beforeend",
                    checkRow("SPF", Boolean(data.spf), data.spf ? "Present" : "Missing") +
                    checkRow("DMARC", Boolean(data.dmarc), data.dmarc ? `Policy: ${policy ? policy[1] : "unknown"}` : "Missing"));
            }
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
                <span class="data-label">Protocol</span>
                <span class="data-value">${esc(data.tls || "Unknown")}</span>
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

// ======================================================
// SHARED ROWS
// ======================================================

function row(label, value) {
    return `
        <div class="data-row">
            <span class="data-label">${esc(label)}</span>
            <span class="data-value">${esc(value)}</span>
        </div>
    `;
}

function checkRow(label, ok, text) {
    return `
        <div class="data-row">
            <span class="data-label">${esc(label)}</span>
            <span class="pill ${ok ? "pill-ok" : "pill-bad"}">${esc(text)}</span>
        </div>
    `;
}

function headerRows(headers) {
    return (headers || []).map(h => checkRow(h.name, h.present, h.present ? "Present" : "Missing")).join("");
}

// ======================================================
// HTTP SECURITY
// ======================================================

function loadHTTP(target) {
    postJSON("/api/http", { target })
    .then(data => {
        const el = document.getElementById("http-card-body");
        if (!el) return;
        if (!data.active) {
            el.innerHTML = `<span class="data-value">No web server answered</span>`;
            return;
        }
        el.innerHTML =
            row("Status", data.status) +
            (data.title ? row("Title", data.title) : "") +
            (data.server ? row("Server", data.server) : "") +
            (data.cdn ? row("Proxy", data.cdn) : "") +
            checkRow("HTTPS", data.https, data.https ? "Yes" : "No") +
            (data.https && data.http_open ? checkRow("HTTP to HTTPS", data.https_redirect, data.https_redirect ? "Redirects" : "No redirect") : "") +
            headerRows(data.headers);
    })
    .catch(err => {
        const el = document.getElementById("http-card-body");
        if (el) el.innerHTML = errorHtml(err.message);
    });
}

// ======================================================
// DEEP ANALYSIS
// ======================================================

// One session per scanned target. Reports are kept so switching between
// ports is instant, and requests run one at a time in the order asked.
function newDeepSession() {
    return { ready: false, failed: false, queue: [], running: null, source: null, step: "", selected: null, results: new Map() };
}

let deep = newDeepSession();

function resetDeep() {
    if (deep.source) deep.source.close();
    deep = newDeepSession();
}

function portsCard() {
    return `
        <div class="card-enterprise card-wide ports-card" id="ports-card">
            <div class="card-header ports-header">
                <div class="card-title-group">
                    <i data-lucide="radar"></i>
                    <h3>Exposed Ports</h3>
                    <span class="ports-count" id="ports-count" role="status">Scanning...</span>
                </div>
                <button type="button" class="btn-deep" id="deep-all" hidden>
                    <i data-lucide="layers"></i> Analyze all
                </button>
            </div>
            <div class="card-body">
                <div id="ports-progress"></div>
                <div id="ports-grid" class="ports-grid"></div>
                <div id="deep-panel" class="deep-panel" hidden></div>
                <div id="ports-ignored"></div>
            </div>
        </div>
    `;
}

function portTile(p) {
    return `
        <div class="port-tile" id="port-${esc(p.port)}" data-port="${esc(p.port)}">
            <div class="port-top">
                <span class="port-big">${esc(p.port)}</span>
                <span class="port-live"><span class="status-dot"></span>Online</span>
            </div>
            <div class="port-main">
            <span class="port-service">${esc(p.service || "Unknown service")}</span>
            ${p.version ? `<span class="port-version">${esc(p.version)}</span>` : ""}
            ${p.note ? `<span class="port-note">${esc(p.note)}</span>` : ""}
            ${p.risk ? `<span class="port-note">${esc(p.risk)}</span>` : ""}
            </div>
            <div class="port-result"></div>
            <button type="button" class="btn-port" data-port="${esc(p.port)}" aria-controls="deep-panel">
                <i data-lucide="scan-search"></i><span>Deep analysis</span>
            </button>
        </div>
    `;
}

function updatePortCount() {
    const el = document.getElementById("ports-count");
    if (!el) return;
    const n = document.querySelectorAll(".port-tile").length;
    const found = `${n} service${n === 1 ? "" : "s"} online`;
    el.textContent = deep.failed && !n ? "Scan failed" : deep.ready ? found : (n ? `${found}, still scanning...` : "Scanning...");
    // The server accepts 10 analyses per minute.
    document.getElementById("deep-all").hidden = !(deep.ready && n > 1 && n <= 10 && deep.results.size < n);
}

function severityPills(findings) {
    const pills = SEVERITIES
        .map(s => [s, findings.filter(f => f.severity === s).length])
        .filter(([, n]) => n)
        .map(([s, n]) => `<span class="pill sev-${s}">${n} ${s}</span>`).join("");
    return pills || `<span class="pill pill-ok">Nothing to fix</span>`;
}

function paintTiles() {
    document.querySelectorAll(".port-tile").forEach(tile => {
        const port = tile.dataset.port;
        const result = deep.results.get(port);
        const running = deep.running === port;
        const label = running ? "Analyzing..."
            : deep.queue.includes(port) ? (deep.ready ? "Queued" : "Starts after the scan")
            : result ? (result.error ? "Try again" : "View report")
            : "Deep analysis";
        tile.classList.toggle("is-selected", deep.selected === port);
        tile.classList.toggle("is-running", running);
        tile.classList.toggle("is-done", Boolean(result && !result.error));
        tile.querySelector(".btn-port span").textContent = label;
        tile.querySelector(".port-result").innerHTML = result && !result.error ? severityPills(result.report.findings) : "";
    });
    updatePortCount();
}

function paintPanel() {
    const panel = document.getElementById("deep-panel");
    const port = deep.selected;
    if (!panel || !port) return;
    const result = deep.results.get(port);
    let html;
    if (result) {
        html = result.error ? errorHtml(result.error) : renderDeep(result.report);
    } else {
        const step = deep.running === port ? deep.step
            : deep.ready ? "Waiting for the previous analysis..." : "Waiting for the port scan to finish...";
        html = `
            <p class="deep-step" role="status">${esc(step)}</p>
            <div class="skeleton-line"></div>
            <div class="skeleton-line short"></div>
        `;
    }
    panel.hidden = false;
    panel.innerHTML = `<h3 class="deep-title">Port ${esc(port)}</h3>${html}`;
}

function selectPort(port) {
    deep.selected = port;
    const result = deep.results.get(port);
    if (result?.error) deep.results.delete(port); // retry
    enqueueDeep([port]);
    paintPanel();
    document.getElementById("deep-panel").scrollIntoView({ behavior: "smooth", block: "nearest" });
}

function analyzeAll() {
    const ports = [...document.querySelectorAll(".port-tile")].map(t => t.dataset.port);
    if (!deep.selected) deep.selected = ports[0];
    enqueueDeep(ports);
    paintPanel();
}

function enqueueDeep(ports) {
    ports.forEach(p => {
        if (!deep.results.has(p) && deep.running !== p && !deep.queue.includes(p)) deep.queue.push(p);
    });
    pumpDeep();
}

function pumpDeep() {
    if (deep.ready && !deep.running && deep.queue.length) {
        deep.running = deep.queue.shift();
        deep.step = "Starting...";
        runDeep(deep, deep.running, 0);
    }
    paintTiles();
}

function runDeep(session, port, attempt) {
    const source = new EventSource(`/api/deep-scan?target=${encodeURIComponent(currentTarget)}&port=${encodeURIComponent(port)}`);
    session.source = source;
    let finished = false;
    const finish = (result) => {
        if (finished) return;
        finished = true;
        source.close();
        if (session !== deep) return; // another target was scanned meanwhile
        // The previous scan may take a moment to be released on the server.
        if (result.error && result.error.includes("already running") && attempt < 5) {
            setTimeout(() => { if (session === deep) runDeep(session, port, attempt + 1); }, 600);
            return;
        }
        session.results.set(port, result);
        session.running = null;
        session.source = null;
        if (session.selected === port) paintPanel();
        pumpDeep();
    };

    source.addEventListener("step", (e) => {
        if (session !== deep) return;
        session.step = e.data;
        const el = session.selected === port && document.querySelector("#deep-panel .deep-step");
        if (el) el.textContent = e.data;
    });
    source.addEventListener("report", (e) => finish({ report: JSON.parse(e.data) }));
    source.addEventListener("scan-error", (e) => finish({ error: e.data || "Analysis failed" }));
    source.onerror = () => finish({ error: "Connection lost, try again" });
}

const SEVERITIES = ["critical", "high", "medium", "low"];
let deepReport = null;

function renderDeep(r) {
    deepReport = r;
    const overview = [
        row("Service", r.service || "Unknown"),
        r.banner ? row("Version", r.banner) : "",
        r.greeting ? row("Greeting", r.greeting) : "",
        r.status ? row("HTTP status", r.status) : "",
        r.redirect ? row("Redirects to", r.redirect) : "",
        r.title ? row("Title", r.title) : ""
    ].join("");

    const tls = (r.tls || []).map(v => {
        // Modern versions should be on, legacy ones off.
        const ok = v.legacy ? !v.enabled : v.enabled;
        const optional = v.name === "TLS 1.2" && !v.enabled;
        return checkRow(v.name, ok || optional, v.enabled ? (v.legacy ? "Enabled (insecure)" : "Enabled") : "Disabled");
    }).join("");

    const sections = [`<section><h4>Service</h4>${overview}</section>`];
    if (r.checks?.length) {
        sections.push(`<section><h4>Login and encryption</h4>${r.checks.map(c => checkRow(c.name, c.ok, c.text)).join("")}</section>`);
    }
    if (r.cert) {
        const names = r.cert.names || [];
        sections.push(`<section><h4>Certificate</h4>${
            checkRow("Trusted", r.cert.trusted, r.cert.trusted ? "Yes" : "No") +
            (r.cert.problem ? row("Problem", r.cert.problem) : "") +
            row("Issuer", r.cert.issuer) +
            row("Expires", `${r.cert.not_after} (${r.cert.days_left} days)`) +
            row("Key", r.cert.key) +
            (names.length ? row("Covers", names.join(", ")) : "")
        }</section>`);
    }
    if (tls) sections.push(`<section><h4>TLS versions</h4>${tls}</section>`);
    if (r.headers) sections.push(`<section><h4>Security headers</h4>${headerRows(r.headers)}</section>`);

    return `
        ${renderFindings(r.findings)}
        ${r.edge ? `<p class="deep-note">This port is behind Cloudflare: TLS results describe the edge, and the server software is only visible if the site discloses it.</p>` : ""}
        <div class="deep-grid">${sections.join("")}</div>
        <h4>Software and known vulnerabilities</h4>
        ${r.products.length
            ? r.products.map(renderProduct).join("")
            : `<p class="deep-note">No exact software version is disclosed, so CVEs cannot be checked. This does not mean there are none.</p>`}
    `;
}

function renderFindings(findings) {
    if (!findings.length) {
        return `<p class="deep-ok">Nothing to fix was found in these checks.</p>`;
    }
    return `
        <div class="findings-head">
            <h4>What to fix</h4>
            <div class="deep-counts">${severityPills(findings)}</div>
            <button type="button" class="btn-deep" id="copy-report">Copy report</button>
        </div>
        <ul class="findings">${findings.map(f => `
            <li class="finding">
                <span class="pill sev-${SEVERITIES.includes(f.severity) ? f.severity : "low"}">${esc(f.severity)}</span>
                <div>
                    <strong>${esc(f.title)}</strong>
                    ${f.confirmed ? "" : `<span class="pill" title="Inferred from the disclosed version, not tested">By version</span>`}
                    <p>${esc(f.detail)}</p>
                    <p class="finding-fix">${esc(f.fix)}</p>
                </div>
            </li>`).join("")}
        </ul>
    `;
}

function productName(p) {
    return `${p.name.replace(/\\/g, "").replace(/_/g, " ")} ${p.version}`;
}

function renderProduct(p) {
    const life = p.life
        ? `<span class="pill ${p.life.eol ? "sev-high" : "pill-ok"}">${p.life.eol ? "End of life" : "Supported"}</span>` +
          (p.life.latest && p.life.latest !== p.version ? `<span class="pill">Latest in branch: ${esc(p.life.latest)}</span>` : "")
        : "";
    const counts = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
        .filter(s => p.counts[s])
        .map(s => `<span class="pill sev-${s.toLowerCase()}">${p.counts[s]} ${s.toLowerCase()}</span>`).join("");
    const head = `
        <h5>${esc(productName(p))}${p.client ? ` <span class="pill">Browser library</span>` : ""}</h5>
        <div class="deep-counts">${life}${counts}</div>
    `;
    if (p.error) return `<div class="deep-product">${head}${errorHtml(p.error)}</div>`;
    if (!p.total) {
        return `<div class="deep-product">${head}<p class="deep-note">No CVE in NVD lists this version.</p></div>`;
    }
    const top = p.cves.slice(0, 5), rest = p.cves.slice(5);
    return `
        <div class="deep-product">
            ${head}
            <p class="deep-note">Potential matches by version, not confirmed by exploitation.${p.distro
                ? " This is probably a Linux distribution package: fixes are often backported without changing the version, so check the distro advisory." : ""}</p>
            <ul class="cve-list">${top.map(renderCVE).join("")}</ul>
            ${rest.length ? `
                <details class="cve-more">
                    <summary>Show ${rest.length} more</summary>
                    <ul class="cve-list">${rest.map(renderCVE).join("")}</ul>
                    ${p.total > p.cves.length ? `<p class="deep-note">Showing ${p.cves.length} of ${p.total}.</p>` : ""}
                </details>` : ""}
        </div>
    `;
}

function reportText(r) {
    const lines = [`# ${currentTarget} port ${r.port}`, "", `Service: ${r.service} ${r.banner}`.trim(), ""];
    r.findings.forEach(f => lines.push(
        `- [${f.severity.toUpperCase()}] ${f.title}${f.confirmed ? "" : " (by version, not tested)"}`, `  ${f.detail}`, `  Fix: ${f.fix}`));
    r.products.filter(p => p.total).forEach(p => {
        lines.push("", `## ${productName(p)}: ${p.total} CVEs`);
        p.cves.forEach(c => lines.push(
            `- ${c.id} ${c.score || ""} ${c.severity}${c.kev ? " (exploited in the wild)" : ""}${c.fixed_in ? `, fixed in ${c.fixed_in}` : ""}`));
    });
    return lines.join("\n");
}

async function copyReport(btn) {
    try {
        await navigator.clipboard.writeText(reportText(deepReport));
        btn.textContent = "Copied";
    } catch (_) {
        btn.textContent = "Copy failed";
    }
    setTimeout(() => { btn.textContent = "Copy report"; }, 2000);
}

function renderCVE(c) {
    const sev = /^[A-Z]+$/.test(c.severity) ? c.severity.toLowerCase() : "unknown";
    return `
        <li class="cve-item">
            <div class="cve-head">
                <a href="https://nvd.nist.gov/vuln/detail/${encodeURIComponent(c.id)}" target="_blank" rel="noopener noreferrer">${esc(c.id)}</a>
                <span class="pill sev-${sev}">${c.score ? `${esc(c.score.toFixed(1))} ` : ""}${esc(sev)}</span>
                ${c.kev ? `<span class="pill sev-critical" title="CISA Known Exploited Vulnerabilities">Exploited in the wild</span>` : ""}
                ${c.epss ? `<span class="pill" title="Probability of exploitation in the next 30 days">EPSS ${c.epss > 0.999 ? "&gt;99.9" : esc((c.epss * 100).toFixed(1))}%</span>` : ""}
                ${c.fixed_in ? `<span class="pill pill-ok">Fixed in ${esc(c.fixed_in)}</span>` : ""}
                ${c.conditional ? `<span class="pill" title="Only affects some platforms or configurations">Conditional</span>` : ""}
                <span class="cve-date">${esc(c.published)}</span>
            </div>
            <p>${esc(c.summary)}</p>
        </li>
    `;
}

document.getElementById("results").addEventListener("click", (e) => {
    const btn = e.target.closest("button");
    if (!btn) return;
    if (btn.id === "copy-report") copyReport(btn);
    else if (btn.id === "deep-all") analyzeAll();
    else if (btn.classList.contains("btn-port")) selectPort(btn.dataset.port);
});

// No inline scripts or handlers in the HTML: the CSP blocks them.
if (typeof lucide !== "undefined") lucide.createIcons();

document.getElementById("analyze").addEventListener("click", lookup);

document.getElementById("target").addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
        lookup();
    }
});
