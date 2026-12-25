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

const { tr } = I18n;

// Attribute and translated text for one of our own strings. Values that come
// from the target are never translated.
function tt(text) {
    return `data-i18n="${esc(text)}">${esc(tr(text))}`;
}

function tip(text) {
    return `data-i18n-title="${esc(text)}" title="${esc(tr(text))}"`;
}

function setText(el, text) {
    el.dataset.i18n = text;
    el.textContent = tr(text);
}

function icon(name) {
    return `<svg class="icon" aria-hidden="true"><use href="/static/icons.svg#${name}"/></svg>`;
}

function errorHtml(message) {
    return `<span class="data-value status-danger" ${tt(message)}</span>`;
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
                    ${icon(iconName)}
                    <h3 ${tt(title)}</h3>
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
                <span class="progress-text" id="progress-text-${elementId}" ${tt("Initializing scan...")}</span>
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
            if (text) setText(text, "Scanning ports...");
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
        if (text) setText(text, "Scan completed");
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

    if (!target) {
        input.focus();
        return;
    }

    resetDeep();
    if (activeEventSource) {
        if (activeEventSource.cleanup) activeEventSource.cleanup();
        else activeEventSource.close();
    }

    input.value = target;
    showResults();
    currentTarget = target;

    if (!isValidTarget(target)) {
        resultsDiv.innerHTML = `
            <div class="card-enterprise">
                <div class="card-body">
                    ${errorHtml("Invalid domain or IP")}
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


    activeEventSource = initRealProgress(target, "ports-progress");
    const portsGrid = document.getElementById("ports-grid");
    const session = deep;

    activeEventSource.addEventListener("port", (event) => {
        const port = JSON.parse(event.data);
        if (!/^\d+$/.test(String(port.port)) || document.getElementById(`port-${port.port}`)) return;
        const next = [...portsGrid.children].find(el => Number(el.dataset.port) > Number(port.port));
        if (next) next.insertAdjacentHTML("beforebegin", portTile(port));
        else portsGrid.insertAdjacentHTML("beforeend", portTile(port));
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
                <summary ${tt(`${list.length} port${list.length > 1 ? "s" : ""} ignored: no live service`)}</summary>
                <p ${tt(why)}</p>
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
                portsGrid.innerHTML = `<p class="ports-empty" ${tt("No online services detected on the ports checked.")}</p>`;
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

            whoisBody.innerHTML =
                valueOr("Organization", data.owner) + row("AS Number", asNumber) + valueOr("Country", data.country);
        }
        const locBody = document.getElementById("loc-card-body");
        if (locBody) {
            locBody.innerHTML = valueOr("City", data.city) + valueOr("Region", data.region);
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
            dnsBody.innerHTML = (data.ips || []).map(ip => row(ip.includes(":") ? "AAAA Record" : "A Record", ip)).join("")
                || ownRow("A Record", "None");
            dnsBody.insertAdjacentHTML("beforeend", (data.ns || []).map(ns => row("NS", ns)).join(""));
        }
        const mxBody = document.getElementById("mx-card-body");
        if (mxBody) {
            mxBody.innerHTML = (data.mx || []).map(mx => row("MX", mx)).join("") || ownRow("MX", "None");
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
            container.innerHTML = errorHtml("SSL not detected");
            return;
        }
        container.innerHTML =
            valueOr("Issuer", data.issuer) +
            (data.days_left < 15 ? checkRow("Expiration", false, `${data.days_left} days`) : ownRow("Expiration", `${data.days_left} days`)) +
            valueOr("Protocol", data.tls) +
            checkRow("Trusted", data.valid, data.valid ? "Yes" : "No (self-signed, expired or name mismatch)");
    })
    .catch(err => {
        const el = document.getElementById("ssl-card-body");
        if (el) el.innerHTML = errorHtml(err.message);
    });
}

// ======================================================
// SHARED ROWS
// ======================================================

function dataRow(label, valueHtml) {
    return `
        <div class="data-row">
            <span class="data-label" ${tt(label)}</span>
            ${valueHtml}
        </div>
    `;
}

// Value reported by the target or a lookup service.
function row(label, value) {
    return dataRow(label, `<span class="data-value">${esc(value)}</span>`);
}

// Value written by us, translated.
function ownRow(label, text) {
    return dataRow(label, `<span class="data-value" ${tt(text)}</span>`);
}

function valueOr(label, value) {
    return value ? row(label, value) : ownRow(label, "Unknown");
}

function checkRow(label, ok, text) {
    return dataRow(label, `<span class="pill ${ok ? "pill-ok" : "pill-bad"}" ${tt(text)}</span>`);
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
            el.innerHTML = `<span class="data-value" ${tt("No web server answered")}</span>`;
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
                    ${icon("radar")}
                    <h3 ${tt("Exposed Ports")}</h3>
                    <span class="ports-count" id="ports-count" role="status" ${tt("Scanning...")}</span>
                </div>
                <div class="ports-tools">
                    <button type="button" class="btn-deep" id="deep-all" hidden>
                        ${icon("layers")} <span ${tt("Analyze all")}</span>
                    </button>
                </div>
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
            <span class="port-big">${esc(p.port)}</span>
            <div class="port-main">
            ${p.service ? `<span class="port-service">${esc(p.service)}</span>` : `<span class="port-service" ${tt("Unknown service")}</span>`}
            ${p.version ? `<span class="port-version">${esc(p.version)}</span>` : ""}
            ${p.note ? `<span class="port-note" ${tt(p.note)}</span>` : ""}
            ${p.risk ? `<span class="port-note" ${tt(p.risk)}</span>` : ""}
            </div>
            <div class="port-result"></div>
            <button type="button" class="btn-port" data-port="${esc(p.port)}" aria-controls="deep-panel" aria-expanded="false">
                ${icon("scan-search")}<span ${tt("Deep analysis")}</span>
            </button>
        </div>
    `;
}

function updatePortCount() {
    const el = document.getElementById("ports-count");
    if (!el) return;
    const n = document.querySelectorAll(".port-tile").length;
    const found = `${n} service${n === 1 ? "" : "s"} online`;
    setText(el, deep.failed && !n ? "Scan failed" : deep.ready ? found : (n ? `${found}, still scanning...` : "Scanning..."));
    // The server accepts 10 analyses per minute.
    document.getElementById("deep-all").hidden = !(deep.ready && n > 1 && n <= 10 && deep.results.size < n);
}

function severityPills(findings) {
    const pills = SEVERITIES
        .map(s => [s, findings.filter(f => f.severity === s).length])
        .filter(([, n]) => n)
        .map(([s, n]) => `<span class="pill sev-${s}" ${tt(`${n} ${s}`)}</span>`).join("");
    return pills || `<span class="pill pill-ok" ${tt("Nothing to fix")}</span>`;
}

function paintTiles() {
    document.querySelectorAll(".port-tile").forEach(tile => {
        const port = tile.dataset.port;
        const result = deep.results.get(port);
        const running = deep.running === port;
        const done = Boolean(result && !result.error);
        const selected = deep.selected === port;
        const label = running ? "Analyzing..."
            : deep.queue.includes(port) ? (deep.ready ? "Queued" : "Starts after the scan")
            : result ? (result.error ? "Try again" : selected ? "Close report" : "View report")
            : "Deep analysis";
        tile.classList.toggle("is-selected", selected);
        tile.classList.toggle("is-running", running);
        tile.classList.toggle("is-done", done);
        // The port number takes the color of the worst finding.
        if (done) tile.dataset.worst = SEVERITIES.find(s => result.report.findings.some(f => f.severity === s)) || "none";
        else delete tile.dataset.worst;
        const btn = tile.querySelector(".btn-port");
        btn.setAttribute("aria-expanded", String(selected));
        btn.querySelector("use").setAttribute("href", `/static/icons.svg#${done ? "chevron-down" : "scan-search"}`);
        setText(btn.querySelector("span"), label);
        tile.querySelector(".port-result").innerHTML = done ? severityPills(result.report.findings) : "";
    });
    updatePortCount();
}

function paintPanel() {
    const panel = document.getElementById("deep-panel");
    const port = deep.selected;
    if (!panel) return;
    panel.hidden = !port;
    if (!port) return;
    // The report opens right below its port.
    const tile = document.getElementById(`port-${port}`);
    if (tile.nextElementSibling !== panel) tile.after(panel);
    const result = deep.results.get(port);
    let html;
    if (result) {
        html = result.error ? errorHtml(result.error) : renderDeep(result.report);
    } else {
        const step = deep.running === port ? deep.step
            : deep.ready ? "Waiting for the previous analysis..." : "Waiting for the port scan to finish...";
        html = `
            <p class="deep-step" role="status" ${tt(step)}</p>
            <div class="skeleton-line"></div>
            <div class="skeleton-line short"></div>
        `;
    }
    panel.innerHTML = html;
}

function selectPort(port) {
    const result = deep.results.get(port);
    if (deep.selected === port && result && !result.error) {
        deep.selected = null; // second click closes the report
        paintTiles();
        paintPanel();
        return;
    }
    deep.selected = port;
    if (result?.error) deep.results.delete(port); // retry
    enqueueDeep([port]);
    paintPanel();
    document.getElementById(`port-${port}`).scrollIntoView({ block: "start" });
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
        if (el) setText(el, e.data);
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
        valueOr("Service", r.service),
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

    const sections = [`<section><h4 ${tt("Service")}</h4>${overview}</section>`];
    if (r.checks?.length) {
        sections.push(`<section><h4 ${tt("Login and encryption")}</h4>${r.checks.map(c => checkRow(c.name, c.ok, c.text)).join("")}</section>`);
    }
    if (r.cert) {
        const names = r.cert.names || [];
        sections.push(`<section><h4 ${tt("Certificate")}</h4>${
            checkRow("Trusted", r.cert.trusted, r.cert.trusted ? "Yes" : "No") +
            (r.cert.problem ? ownRow("Problem", r.cert.problem) : "") +
            row("Issuer", r.cert.issuer) +
            ownRow("Expires", `${r.cert.not_after} (${r.cert.days_left} days)`) +
            row("Key", r.cert.key) +
            (names.length ? row("Covers", names.join(", ")) : "")
        }</section>`);
    }
    if (tls) sections.push(`<section><h4 ${tt("TLS versions")}</h4>${tls}</section>`);
    if (r.headers) sections.push(`<section><h4 ${tt("Security headers")}</h4>${headerRows(r.headers)}</section>`);

    return `
        <header class="print-head">
            <p>GFONSECA <b>Security</b></p>
            <h2>${esc(currentTarget)}</h2>
            <p><b ${tt(`Port ${r.port}`)}</b> <span>${esc(`${r.service} ${r.banner}`.trim())}</span></p>
            <p id="print-date"></p>
        </header>
        ${renderFindings(r.findings)}
        ${r.edge ? `<p class="deep-note" ${tt("This port is behind Cloudflare: TLS results describe the edge, and the server software is only visible if the site discloses it.")}</p>` : ""}
        <div class="deep-grid${sections.length > 3 ? " deep-grid--many" : ""}">${sections.join("")}</div>
        <h4 class="software-title" ${tt("Software and known vulnerabilities")}</h4>
        ${r.products.length
            ? r.products.map(renderProduct).join("")
            : `<p class="deep-note" ${tt("No exact software version is disclosed, so CVEs cannot be checked. This does not mean there are none.")}</p>`}
        <div class="report-end">
            <button type="button" class="btn-deep" id="export-pdf">${icon("file-text")} <span ${tt("Export report as PDF")}</span></button>
        </div>
    `;
}

function renderFindings(findings) {
    const head = `
        <div class="findings-head">
            <h4 ${tt(findings.length ? "What to fix" : "Nothing to fix was found in these checks.")}</h4>
            <button type="button" class="btn-deep" id="copy-report" ${tt("Copy report")}</button>
        </div>`;
    if (!findings.length) return head;
    return `
        ${head}
        <ul class="findings">${findings.map(f => `
            <li class="finding">
                <span class="pill sev-${SEVERITIES.includes(f.severity) ? f.severity : "low"}" ${tt(f.severity)}</span>
                <div>
                    <strong ${tt(f.title)}</strong>
                    ${f.confirmed ? "" : `<span class="pill" ${tip("Inferred from the disclosed version, not tested")} ${tt("By version")}</span>`}
                    <p ${tt(f.detail)}</p>
                </div>
                <div class="finding-fix"><b ${tt("Fix")}</b><p ${tt(f.fix)}</p></div>
            </li>`).join("")}
        </ul>
    `;
}

function productName(p) {
    return `${p.name.replace(/\\/g, "").replace(/_/g, " ")} ${p.version}`;
}

function renderProduct(p) {
    const life = p.life
        ? `<span class="pill ${p.life.eol ? "sev-high" : "pill-ok"}" ${tt(p.life.eol ? "End of life" : "Supported")}</span>` +
          (p.life.latest && p.life.latest !== p.version ? `<span class="pill" ${tt(`Latest in branch: ${p.life.latest}`)}</span>` : "")
        : "";
    const counts = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
        .filter(s => p.counts[s])
        .map(s => `<span class="pill sev-${s.toLowerCase()}" ${tt(`${p.counts[s]} ${s.toLowerCase()}`)}</span>`).join("");
    const head = `
        <div class="product-head">
            <h5>${esc(productName(p))}</h5>
            ${p.client ? `<span class="pill" ${tt("Browser library")}</span>` : ""}${life}
            <div class="deep-counts">${counts}</div>
        </div>
    `;
    if (p.error) return `<div class="deep-product">${head}${errorHtml(p.error)}</div>`;
    if (!p.total) {
        return `<div class="deep-product">${head}<p class="deep-note" ${tt("No CVE in NVD lists this version.")}</p></div>`;
    }
    const top = p.cves.slice(0, 5), rest = p.cves.slice(5);
    return `
        <div class="deep-product">
            ${head}
            <p class="deep-note" ${tt("Potential matches by version, not confirmed by exploitation." + (p.distro
                ? " This is probably a Linux distribution package: fixes are often backported without changing the version, so check the distro advisory." : ""))}</p>
            <ul class="cve-list">${top.map(renderCVE).join("")}</ul>
            ${rest.length ? `
                <details class="cve-more">
                    <summary ${tt(`Show ${rest.length} more`)}</summary>
                    <ul class="cve-list">${rest.map(renderCVE).join("")}</ul>
                </details>` : ""}
        </div>
    `;
}

function reportText(r) {
    const lines = [`# ${currentTarget}: ${tr(`Port ${r.port}`)}`, "", `${tr("Service")}: ${r.service} ${r.banner}`.trim(), ""];
    r.findings.forEach(f => lines.push(
        `- [${tr(f.severity).toUpperCase()}] ${tr(f.title)}${f.confirmed ? "" : ` (${tr("by version, not tested")})`}`,
        `  ${tr(f.detail)}`, `  ${tr("Fix")}: ${tr(f.fix)}`));
    r.products.filter(p => p.total).forEach(p => {
        lines.push("", `## ${productName(p)}: ${p.total} CVEs`);
        p.cves.forEach(c => lines.push(
            `- ${c.id} ${c.score || ""} ${tr(c.severity.toLowerCase())}${c.kev ? ` (${tr("exploited in the wild")})` : ""}${c.fixed_in ? `, ${tr(`Fixed in ${c.fixed_in}`).toLowerCase()}` : ""}`));
    });
    return lines.join("\n");
}

async function copyReport(btn) {
    try {
        await navigator.clipboard.writeText(reportText(deepReport));
        setText(btn, "Copied");
    } catch (_) {
        setText(btn, "Copy failed");
    }
    setTimeout(() => setText(btn, "Copy report"), 2000);
}

// The browser's own print dialog saves the PDF, with a layout from the print
// styles. The page is put back as it was when the dialog closes.
function exportPDF() {
    const root = document.documentElement;
    const { theme } = root.dataset;
    const { title } = document;
    const closed = [...document.querySelectorAll("#deep-panel details:not([open])")];

    document.getElementById("print-date").textContent =
        new Date().toLocaleString(root.lang, { dateStyle: "long", timeStyle: "short" });
    closed.forEach(d => { d.open = true; });
    root.dataset.theme = "light";
    document.body.dataset.print = "report";
    document.title = `security-${currentTarget}-${deepReport.port}`; // suggested file name

    window.addEventListener("afterprint", () => {
        closed.forEach(d => { d.open = false; });
        root.dataset.theme = theme;
        delete document.body.dataset.print;
        document.title = title;
    }, { once: true });
    window.print();
}

function cvssFacts(vector) {
    const m = {};
    vector.split("/").forEach(part => { const [k, v] = part.split(":"); m[k] = v; });
    const names = {
        AV: ["Attack vector", { N: "Network", A: "Adjacent", L: "Local", P: "Physical" }],
        PR: ["Privileges", { N: "None", L: "Low", H: "High" }],
        UI: ["User interaction", { N: "None", R: "Required" }],
    };
    return Object.entries(names)
        .filter(([k, [, map]]) => map[m[k]])
        .map(([k, [label, map]]) => `<span class="pill">${esc(tr(label))}: ${esc(tr(map[m[k]]))}</span>`)
        .join("");
}

function refLinks(label, urls) {
    if (!urls || !urls.length) return "";
    return `<p class="cve-refs"><span ${tt(label)}</span> ${urls
        .map((u, i) => `<a href="${esc(u)}" target="_blank" rel="noopener noreferrer nofollow">${i + 1}</a>`).join(" ")}</p>`;
}

// How reachable the flaw is and where published material
// lives. Built only from public databases, never by probing the target.
function cveExploit(c) {
    if (!c.vector && !c.exploits && !c.patches) return "";
    const q = encodeURIComponent(c.id);
    return `
        <details class="cve-deep">
            <summary ${tt("Exploitability")}</summary>
            ${c.vector ? `<div class="cve-facts">${cvssFacts(c.vector)}</div>` : ""}
            ${refLinks("Public exploit or PoC", c.exploits)}
            ${refLinks("Patch", c.patches)}
            <p class="cve-search">
                <a href="https://github.com/search?type=repositories&q=${q}" target="_blank" rel="noopener noreferrer nofollow" ${tt("Search PoCs on GitHub")}</a>
                <a href="https://www.exploit-db.com/search?cve=${q}" target="_blank" rel="noopener noreferrer nofollow" ${tt("Search Exploit-DB")}</a>
            </p>
        </details>
    `;
}

function renderCVE(c) {
    const sev = /^[A-Z]+$/.test(c.severity) ? c.severity.toLowerCase() : "unknown";
    return `
        <li class="cve-item">
            <div class="cve-score sev-${sev}"><b>${c.score ? c.score.toFixed(1) : "?"}</b><span ${tt(sev)}</span></div>
            <div class="cve-main">
            <div class="cve-head">
                <a href="https://nvd.nist.gov/vuln/detail/${encodeURIComponent(c.id)}" target="_blank" rel="noopener noreferrer">${esc(c.id)}</a>
                ${c.kev ? `<span class="pill sev-critical" ${tip("CISA Known Exploited Vulnerabilities")} ${tt("Exploited in the wild")}</span>` : ""}
                ${c.epss ? `<span class="pill" ${tip("Probability of exploitation in the next 30 days")}>EPSS ${c.epss > 0.999 ? "&gt;99.9" : esc((c.epss * 100).toFixed(1))}%</span>` : ""}
                ${c.fixed_in ? `<span class="pill pill-ok" ${tt(`Fixed in ${c.fixed_in}`)}</span>` : ""}
                ${c.conditional ? `<span class="pill" ${tip("Only affects some platforms or configurations")} ${tt("Conditional")}</span>` : ""}
                <span class="cve-date">${esc(c.published)}</span>
            </div>
            <p lang="en">${esc(c.summary)}</p>
            ${cveExploit(c)}
            </div>
        </li>
    `;
}

document.getElementById("results").addEventListener("click", (e) => {
    const btn = e.target.closest("button");
    if (!btn) return;
    if (btn.id === "copy-report") copyReport(btn);
    else if (btn.id === "export-pdf") exportPDF();
    else if (btn.id === "deep-all") analyzeAll();
    else if (btn.classList.contains("btn-port")) selectPort(btn.dataset.port);
});

// ======================================================
// HOME AND RESULTS
// ======================================================

// The first scan adds a history entry, so Back returns to the home page
// without losing the results.
function setMode(mode) {
    document.body.dataset.mode = mode;
}

function showResults() {
    if (document.body.dataset.mode === "results") return;
    setMode("results");
    history.pushState({ results: true }, "", location.pathname);
    window.scrollTo({ top: 0, behavior: "instant" });
}

window.addEventListener("popstate", () => {
    setMode(history.state?.results && currentTarget ? "results" : "home");
});

// No inline scripts or handlers in the HTML: the CSP blocks them.
document.getElementById("searchForm").addEventListener("submit", (e) => {
    e.preventDefault();
    lookup();
});

document.getElementById("closingBtn").addEventListener("click", (e) => {
    e.preventDefault();
    window.scrollTo({ top: 0 });
    document.getElementById("target").focus({ preventScroll: true });
});
