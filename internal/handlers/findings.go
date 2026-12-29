package handlers

import (
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Finding is one actionable conclusion of the deep analysis.
type Finding struct {
	Severity string `json:"severity"` // critical, high, medium, low
	Title    string `json:"title"`
	Detail   string `json:"detail"`
	Fix      string `json:"fix"`
	// Confirmed findings were observed directly; the others are inferred
	// from the version the service discloses.
	Confirmed bool `json:"confirmed"`
}

var severityRank = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3}

func sortFindings(f []Finding) {
	slices.SortStableFunc(f, func(a, b Finding) int { return severityRank[a.Severity] - severityRank[b.Severity] })
}

func observed(sev, title, detail, fix string) Finding {
	return Finding{Severity: sev, Title: title, Detail: detail, Fix: fix, Confirmed: true}
}

// ======================================================
// TLS
// ======================================================

func tlsFindings(versions []tlsVersion, weak []string, cert *certInfo, edge, isIP bool) []Finding {
	var out []Finding
	legacy := []string{}
	for _, v := range versions {
		if v.Legacy && v.Enabled {
			legacy = append(legacy, v.Name)
		}
	}
	if len(legacy) > 0 {
		fix := "Accept only TLS 1.2 and 1.3."
		if edge {
			fix = "In Cloudflare, set SSL/TLS > Edge Certificates > Minimum TLS Version to 1.2."
		}
		out = append(out, observed("medium", "Obsolete TLS versions enabled",
			strings.Join(legacy, " and ")+" were deprecated in 2021 (RFC 8996).", fix))
	}
	if len(weak) > 0 {
		out = append(out, observed("medium", "Weak TLS ciphers accepted",
			"The server agreed to use "+strings.Join(weak, ", ")+".", "Disable RC4 and 3DES cipher suites."))
	}
	if cert == nil {
		return out
	}
	switch {
	case cert.DaysLeft < 0:
		out = append(out, observed("critical", "Certificate expired", "It expired on "+cert.NotAfter+".", "Renew the certificate."))
	case !cert.Trusted:
		sev, fix := "high", "Install a certificate from a public CA that covers this hostname, with its full chain."
		if isIP {
			// Public CAs don't issue certs for bare IPs. Hitting an IP directly
			// typically reaches a reverse proxy's default/fallback cert; real
			// users visit the domain, which has a trusted certificate.
			sev = "low"
			fix = "Expected on IP targets: public CAs do not issue certificates for bare IPs. Scan the domain name, or restrict :443 to known upstreams (e.g. Cloudflare) so direct-IP probes are refused."
		}
		out = append(out, observed(sev, "Certificate not trusted", cert.Problem+".", fix))
	case cert.DaysLeft < 15:
		out = append(out, observed("high", fmt.Sprintf("Certificate expires in %d days", cert.DaysLeft), "It expires on "+cert.NotAfter+".", "Check why automatic renewal has not run."))
	}
	if cert.WeakKey {
		out = append(out, observed("high", "Weak certificate key", cert.Key+" is below the accepted minimum.", "Reissue with RSA 2048 or ECDSA P-256."))
	}
	return out
}

// ======================================================
// SSH
// ======================================================

func sshFindings(a *sshAlgorithms) []Finding {
	var out []Finding
	if a.terrapin() {
		out = append(out, observed("medium", "Vulnerable to Terrapin (CVE-2023-48795)",
			"The handshake offers an affected cipher without strict key exchange, so a man in the middle can drop messages.",
			"Update the SSH server, or disable chacha20-poly1305 and CBC ciphers with ETM MACs."))
	}
	if w := a.weak(); len(w) > 0 {
		out = append(out, observed("low", "Weak SSH algorithms offered", strings.Join(w, ", ")+".",
			"Remove them from KexAlgorithms, HostKeyAlgorithms, Ciphers and MACs in sshd_config."))
	}
	return out
}

// ======================================================
// HTTP
// ======================================================

var (
	scriptTagRe  = regexp.MustCompile(`(?i)<script\b[^>]*>`)
	srcRe        = regexp.MustCompile(`(?i)\bsrc\s*=\s*["']?([^"'\s>]+)`)
	integrityRe  = regexp.MustCompile(`(?i)\bintegrity\s*=`)
	hstsAgeRe    = regexp.MustCompile(`(?i)max-age\s*=\s*"?(\d+)`)
	hasVersionRe = regexp.MustCompile(`/\d`)
)

func httpFindings(h *httpResult, host string, https bool, headers []headerCheck) []Finding {
	var out []Finding
	if !https {
		out = append(out, observed("medium", "Page served without encryption",
			"Anyone on the network path can read or change it.", "Redirect every HTTP request to HTTPS."))
	}

	missing := []string{}
	for _, c := range headers {
		if !c.Present {
			missing = append(missing, c.Name)
		}
	}
	if len(missing) > 0 {
		out = append(out, observed("low", "Missing security headers", strings.Join(missing, ", ")+".",
			"Add them on the web server or proxy, for every response."))
	}
	if m := hstsAgeRe.FindStringSubmatch(h.Header.Get("Strict-Transport-Security")); https && m != nil {
		if age, err := strconv.Atoi(m[1]); err == nil && age < 15552000 {
			out = append(out, observed("low", "HSTS lifetime too short", "max-age is "+m[1]+" seconds.", "Raise max-age to 31536000 (one year)."))
		}
	}
	if weakCSP(h.Header.Get("Content-Security-Policy")) {
		out = append(out, observed("low", "Content-Security-Policy allows inline scripts",
			"'unsafe-inline' cancels most of its protection against XSS.", "Replace it with nonces or hashes."))
	}

	insecure := []string{}
	for _, c := range (&http.Response{Header: h.Header}).Cookies() {
		if strings.HasPrefix(c.Name, "__cf") || strings.HasPrefix(c.Name, "cf_") {
			continue // set by Cloudflare, not by the site
		}
		lacks := []string{}
		if https && !c.Secure {
			lacks = append(lacks, "Secure")
		}
		if !c.HttpOnly {
			lacks = append(lacks, "HttpOnly")
		}
		if len(lacks) > 0 && len(insecure) < 8 {
			insecure = append(insecure, c.Name+" (no "+strings.Join(lacks, ", ")+")")
		}
	}
	if len(insecure) > 0 {
		out = append(out, observed("low", "Cookies without protection flags", strings.Join(insecure, "; ")+".",
			"Set Secure on all cookies, and HttpOnly on those JavaScript does not need."))
	}

	mixed, noSRI := scriptIssues(h.Body, host, https)
	if len(mixed) > 0 {
		out = append(out, observed("medium", "Scripts loaded over plain HTTP", strings.Join(mixed, ", ")+".", "Load them over HTTPS."))
	}
	if len(noSRI) > 0 {
		out = append(out, observed("low", "Third-party scripts without integrity check",
			"From "+strings.Join(noSRI, ", ")+". If that host is compromised, its code runs on this site.",
			"Pin the version and add integrity and crossorigin, or host the file yourself."))
	}

	title := strings.ToLower(pageTitle(h.Body))
	if strings.HasPrefix(title, "index of /") || strings.HasPrefix(title, "directory listing for") {
		out = append(out, observed("medium", "Directory listing enabled", "Visitors can browse the files on the server.", "Turn off automatic indexes."))
	}
	if strings.HasPrefix(title, "welcome to nginx") || strings.Contains(title, "apache2") && strings.Contains(title, "default page") || title == "iis windows server" {
		out = append(out, observed("low", "Default server page", "The server is reachable but no site is configured.", "Configure the site or close the port."))
	}
	for _, name := range []string{"Server", "X-Powered-By"} {
		if v := h.Header.Get(name); hasVersionRe.MatchString(v) {
			out = append(out, observed("low", "Software version disclosed", name+": "+clip(v, 120), "Hide the version (server_tokens off, ServerTokens Prod, expose_php Off)."))
			break
		}
	}
	return out
}

func clip(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

func weakCSP(csp string) bool {
	directives := map[string]string{}
	for _, d := range strings.Split(strings.ToLower(csp), ";") {
		name, value, _ := strings.Cut(strings.TrimSpace(d), " ")
		if _, dup := directives[name]; !dup {
			directives[name] = value
		}
	}
	v, ok := directives["script-src"]
	if !ok {
		v = directives["default-src"]
	}
	// Browsers ignore 'unsafe-inline' when a nonce or hash is present.
	return strings.Contains(v, "'unsafe-inline'") && !strings.Contains(v, "'nonce-") && !strings.Contains(v, "'sha")
}

// scriptIssues returns hosts of scripts loaded over HTTP from an HTTPS page,
// and of third-party scripts without Subresource Integrity.
func scriptIssues(body, host string, https bool) (mixed, noSRI []string) {
	add := func(list []string, h string) []string {
		if !slices.Contains(list, h) && len(list) < 8 {
			list = append(list, h)
		}
		return list
	}
	for _, tag := range scriptTagRe.FindAllString(body, 300) {
		m := srcRe.FindStringSubmatch(tag)
		if m == nil {
			continue
		}
		u, err := url.Parse(m[1])
		if err != nil || u.Host == "" {
			continue
		}
		name := strings.ToLower(u.Hostname())
		if https && u.Scheme == "http" {
			mixed = add(mixed, name)
		}
		if name != host && !sameSite(name, host) && !integrityRe.MatchString(tag) {
			noSRI = add(noSRI, name)
		}
	}
	return mixed, noSRI
}

func sameSite(a, b string) bool {
	a, b = strings.TrimPrefix(a, "www."), strings.TrimPrefix(b, "www.")
	return a == b || strings.HasSuffix(a, "."+b) || strings.HasSuffix(b, "."+a)
}

// ======================================================
// SOFTWARE
// ======================================================

func displayName(p Product) string {
	return strings.ReplaceAll(strings.ReplaceAll(p.Name, "_", " "), `\`, "") + " " + p.Version
}

func productFindings(p productReport) []Finding {
	var out []Finding
	name := displayName(p.Product)
	upgrade := "Upgrade to a supported release."
	if p.Life != nil && !p.Life.EOL && p.Life.Latest != "" {
		upgrade = "Upgrade to " + p.Life.Latest + "."
	} else if p.Life == nil && p.FixedIn != "" {
		upgrade = "Upgrade to " + p.FixedIn + " or later."
	}

	if p.Life != nil && p.Life.EOL {
		detail := "This branch no longer receives security fixes"
		if p.Life.Since != "" {
			detail += " since " + p.Life.Since
		}
		sev := "high"
		if p.Distro {
			sev, detail = "medium", detail+" upstream, although the Linux distribution may still maintain it"
		}
		out = append(out, Finding{Severity: sev, Title: name + " is end of life", Detail: detail + ".", Fix: upgrade})
	}
	if p.Total == 0 {
		return out
	}

	kev, worst, updates := 0, "low", 0
	for _, c := range p.CVEs {
		if c.Conditional {
			continue
		}
		if c.KEV {
			kev++
		}
		if p.Package != "" {
			if c.FixedIn == "" {
				continue // the distribution has no fix, often because it rates the flaw as minor
			}
			updates++
		}
		if s := strings.ToLower(c.Severity); severityRank[s] < severityRank[worst] {
			if _, known := severityRank[s]; known {
				worst = s
			}
		}
	}
	detail := "Matched by version, not tested."
	if kev > 0 {
		// Known exploitation raises the urgency, but a medium XSS does not
		// become a critical flaw.
		if severityRank[worst] <= severityRank["high"] {
			worst = "critical"
		} else {
			worst = "high"
		}
		detail = fmt.Sprintf("%d known to be exploited in the wild. ", kev) + detail
	}
	switch {
	case updates > 0:
		detail = strings.TrimSuffix(detail, "Matched by version, not tested.") + fmt.Sprintf("%d fixed by a newer package of the distribution.", updates)
		upgrade = "Install pending system updates."
	case p.Package != "":
		if severityRank[worst] < severityRank["medium"] {
			worst = "medium"
		}
		detail = strings.TrimSuffix(detail, "Matched by version, not tested.") + "The distribution has not released fixes for them."
		upgrade = "Follow the distribution's security advisories."
	case p.Distro:
		// Backported fixes keep the version number, so a version-only match on
		// a distribution package is too uncertain to raise alarm. KEV-exploited
		// CVEs stay at medium (still worth attention); the rest drop to low.
		switch {
		case kev > 0 && severityRank[worst] < severityRank["medium"]:
			worst = "medium"
		case kev == 0:
			worst = "low"
		}
		detail += " It is probably a distribution package, which may already be patched."
		upgrade = "Install pending system updates and check the distribution's security advisories."
	}
	plural := "s"
	if p.Total == 1 {
		plural = ""
	}
	return append(out, Finding{Severity: worst, Title: fmt.Sprintf("%d known CVE%s for %s", p.Total, plural, name), Detail: detail, Fix: upgrade})
}
