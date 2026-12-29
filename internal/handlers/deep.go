package handlers

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"log"
	"math"
	"net"
	"net/netip"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gofiber/fiber/v2"
)

// Deep analysis of a single port. Everything here is read-only: version
// detection, handshakes and plain GETs. The tool is public and accepts third
// party targets, so it never runs exploit, brute-force or "vuln" scripts;
// CVEs come from matching the disclosed version against NVD.

type tlsVersion struct {
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	Legacy  bool   `json:"legacy"`
}

type certInfo struct {
	Subject  string   `json:"subject"`
	Issuer   string   `json:"issuer"`
	Names    []string `json:"names"`
	NotAfter string   `json:"not_after"`
	DaysLeft int      `json:"days_left"`
	Key      string   `json:"key"`
	WeakKey  bool     `json:"-"`
	Trusted  bool     `json:"trusted"`
	Problem  string   `json:"problem"`
}

type productReport struct {
	Product
	CVEs    []CVE          `json:"cves"`
	Total   int            `json:"total"`
	Counts  map[string]int `json:"counts"`
	Error   string         `json:"error,omitempty"`
	Distro  bool           `json:"distro"`
	Life    *lifecycle     `json:"life"`
	FixedIn string         `json:"fixed_in"` // covers every CVE with a known fix
	Package string         `json:"package"`  // distribution package the CVEs were checked against
	Patched int            `json:"patched"`  // CVEs that package already fixes, left out
}

// reportCheck is one protocol-specific line of the report.
type reportCheck struct {
	Name string `json:"name"`
	OK   bool   `json:"ok"`
	Text string `json:"text"`
}

type deepReport struct {
	Greeting string          `json:"greeting"`
	Checks   []reportCheck   `json:"checks"`
	Port     int             `json:"port"`
	Service  string          `json:"service"`
	Banner   string          `json:"banner"`
	Edge     bool            `json:"edge"`
	Title    string          `json:"title"`
	Status   int             `json:"status"`
	Redirect string          `json:"redirect"`
	Page     string          `json:"page"` // analyzed instead, after a redirect within the site
	Headers  []headerCheck   `json:"headers"`
	TLS      []tlsVersion    `json:"tls"`
	Cert     *certInfo       `json:"cert"`
	Findings []Finding       `json:"findings"`
	Products []productReport `json:"products"`
}

const maxProducts = 6 // each one may cost a rate-limited NVD request

var errPortSilent = errors.New("the port did not answer this time, run the scan again")

func scannablePort(raw string) (int, bool) {
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > 65535 {
		return 0, false
	}
	if _, ok := cloudflarePorts[n]; ok {
		return n, true
	}
	return n, slices.Contains(strings.Split(nmapPorts, ","), strconv.Itoa(n))
}

func StreamDeep(c *fiber.Ctx) error {
	port, ok := scannablePort(c.Query("port"))
	if !ok {
		return SSEError(c, "invalid port")
	}
	raw := c.Query("target")
	LogAccess(ClientIP(c), c.Path(), raw)
	t, err := ResolveTarget(c.UserContext(), raw)
	if err != nil {
		return SSEError(c, err.Error())
	}
	if a, err := netip.ParseAddr(c.Query("addr")); err == nil {
		t = t.at(a) // ignored unless the name resolves to it
	}
	client := ClientIP(c)
	if err := scans.acquire(client); err != nil {
		return SSEError(c, err.Error())
	}
	// Read every request value before the stream writer: by the time it runs
	// the fasthttp context is released and c.Query would panic.
	log.Printf("deep start client=%s target=%s port=%d", client, t.Host, port)

	setSSEHeaders(c)
	c.Context().SetBodyStreamWriter(func(w *bufio.Writer) {
		defer scans.release(client)
		ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
		defer cancel()

		out := &sseWriter{w: w}
		// Keeps proxies from closing an idle stream and notices when the
		// visitor leaves.
		var beat sync.WaitGroup
		stop := make(chan struct{})
		beat.Add(1)
		go func() {
			defer beat.Done()
			tick := time.NewTicker(5 * time.Second)
			defer tick.Stop()
			for {
				select {
				case <-stop:
					return
				case <-tick.C:
					if out.send("ping", "1") != nil {
						cancel()
						return
					}
				}
			}
		}()

		report, err := deepScan(ctx, t, port, func(msg string) { _ = out.send("step", msg) })
		close(stop)
		beat.Wait() // the writer is invalid once this function returns

		if err != nil {
			_ = out.send("scan-error", err.Error())
			return
		}
		b, _ := json.Marshal(report)
		_ = out.send("report", string(b))
		_ = out.send("done", "complete")
		log.Printf("deep done client=%s target=%s port=%d products=%d", client, t.Host, port, len(report.Products))
	})
	return nil
}

func deepScan(ctx context.Context, t *Target, port int, step func(string)) (deepReport, error) {
	edgeScheme, edgePort := cloudflarePorts[port]
	r := deepReport{
		Port:     port,
		Edge:     edgePort && isCloudflare(t.PrimaryAddr()),
		Products: []productReport{},
		Findings: []Finding{},
	}
	add := func(f ...Finding) { r.Findings = append(r.Findings, f...) }

	var products []Product
	var ssh *sshAlgorithms
	var ftp *ftpInfo
	scheme, distro := "", false
	disclosed := []string{}     // may name the distribution package
	detected, product := "", "" // as nmap reports them, for the exposure

	if r.Edge {
		// Fingerprinting the edge would describe Cloudflare, not the target.
		r.Service, scheme = edgeScheme, edgeScheme
	} else {
		step("Detecting service and version...")
		s, ok := nmapService(ctx, t, port)
		if !ok {
			s, ok = nmapService(ctx, t, port) // a lost packet looks like a closed port
		}
		if !ok {
			return r, errPortSilent
		}
		r.Service, detected, product = s.Name, s.Name, s.Product
		if s.Method == "table" {
			detected += "?"
		}
		if s.Tunnel == "ssl" {
			detected = "ssl/" + detected
		}
		if s.Name == "tcpwrapped" {
			r.Service = ""
			r.Checks = []reportCheck{{"Access", true, "Restricted: it closes the connection without answering"}}
		}
		r.Banner = strings.Join(strings.Fields(s.Product+" "+s.Version+" "+s.ExtraInfo), " ")
		distro = isDistroBuild(r.Banner + " " + s.OSType)
		disclosed = append(disclosed, s.Version)
		for _, cpe := range s.CPEs {
			if p, ok := productFromCPE(cpe); ok {
				products = addProduct(products, p)
			}
		}
		switch {
		case strings.HasPrefix(s.Name, "http") && s.Tunnel == "ssl", s.Name == "https":
			r.Service, scheme = "https", "https"
		case strings.HasPrefix(s.Name, "http"):
			scheme = "http"
		case s.Tunnel == "ssl" && mailProto(s.Name) == "":
			r.Service += " (TLS)"
			scheme = "tls"
		case mailProto(s.Name) != "":
			step("Checking mail encryption...")
			mail, err := probeMail(ctx, t, port, mailProto(s.Name), s.Tunnel == "ssl")
			if err != nil {
				log.Printf("deep mail %s:%d: %v", t.Host, port, err)
				break
			}
			if mail.Greeting != "" {
				r.Greeting = mail.Greeting
			}
			r.Checks = mail.checks()
			add(mail.findings()...)
			if mail.Implicit {
				scheme = "tls" // inspect the certificate and TLS versions
			}
		case dbKind(s.Name) != "":
			step("Checking database access...")
			kind := dbKind(s.Name)
			db, err := probeDB(ctx, t, port, kind)
			if err != nil {
				log.Printf("deep db %s:%d: %v", t.Host, port, err)
				break
			}
			r.Checks = db.checks()
			add(db.findings()...)
			disclosed = append(disclosed, db.Version)
			if len(products) == 0 {
				if p, ok := productFromDB(kind, db.Version); ok {
					products = addProduct(products, p)
				}
			}
		case s.Name == "redis":
			step("Checking Redis authentication...")
			rd, err := probeRedis(ctx, t, port)
			if err != nil {
				log.Printf("deep redis %s:%d: %v", t.Host, port, err)
				break
			}
			r.Checks = rd.checks()
			add(rd.findings()...)
			if rd.Version != "" && len(products) == 0 {
				products = addProduct(products, Product{Vendor: "redis", Name: "redis", Version: rd.Version})
			}
		case s.Name == "ftp":
			step("Checking FTP logins and encryption...")
			var err error
			if ftp, err = probeFTP(ctx, t, port); err != nil {
				log.Printf("deep ftp %s:%d: %v", t.Host, port, err)
				break
			}
			r.Greeting, r.Checks = ftp.Greeting, ftp.checks()
			add(ftp.findings()...)
			if ftp.TLS {
				scheme = "tls"
			}
		case s.Name == "ssh":
			step("Reading SSH algorithms...")
			var err error
			if ssh, err = probeSSH(ctx, t, port); err != nil {
				log.Printf("deep ssh %s:%d: %v", t.Host, port, err)
			} else {
				disclosed = append(disclosed, ssh.Ident)
				add(sshFindings(ssh)...)
			}
		}
	}

	if ftp == nil { // the FTP findings already cover the exposure
		add(exposureFindings(port, detected, product)...)
	}

	if scheme == "http" || scheme == "https" {
		step("Inspecting HTTP response...")
		hctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		h, err := fetchPage(hctx, t, scheme, port)
		if r.Edge && (err != nil || !classifyEdge(port, h.Status, h.Header).Online) {
			cancel()
			return r, errPortSilent
		}
		host := t.Host
		if err == nil {
			var site *Target
			if h, site = followSite(hctx, t, scheme, port, h); site.Host != t.Host {
				host, r.Page = site.Host, siteURL(site, scheme, port)
			}
		}
		cancel()
		if err == nil {
			r.Status, r.Title = h.Status, pageTitle(h.Body)
			server := h.Header.Get("Server")
			distro = distro || isDistroBuild(server)
			if r.Banner == "" {
				r.Banner = server
			}
			disclosed = append(disclosed, h.Header.Get("X-Powered-By"))
			for _, p := range productsFromHTTP(h) {
				products = addProduct(products, p)
			}
			if h.Status >= 300 && h.Status < 400 {
				// A bare redirect has no content to protect.
				r.Redirect = clip(h.Header.Get("Location"), 200)
				if scheme == "http" && !strings.HasPrefix(strings.ToLower(r.Redirect), "https://") {
					add(httpFindings(h, host, false, nil)...)
				}
			} else {
				r.Headers = checkHeaders(h.Header, scheme == "https")
				add(httpFindings(h, host, scheme == "https", r.Headers)...)
				add(esFinding(h)...)
			}
		}
	}
	if scheme == "https" || scheme == "tls" {
		step("Testing TLS versions, ciphers and certificate...")
		var weak []string
		r.TLS, weak, r.Cert = inspectTLS(ctx, t, port, ftp != nil)
		// No handshake at all says nothing about which versions are enabled.
		if !slices.ContainsFunc(r.TLS, func(v tlsVersion) bool { return v.Enabled }) {
			r.TLS = nil
		}
		add(tlsFindings(r.TLS, weak, r.Cert, r.Edge, t.IsIP())...)
	}

	if len(products) > maxProducts {
		products = products[:maxProducts]
	}
	for _, p := range products {
		step("Searching CVEs for " + displayName(p) + "...")
		pr := buildProductReport(ctx, p, ssh, disclosed)
		// OpenSSH nearly always comes from the distribution, and Red Hat
		// builds do not say so in the banner.
		pr.Distro = (distro || pr.Package != "" || p.Name == "openssh") && !p.Client
		add(productFindings(pr)...)
		r.Products = append(r.Products, pr)
	}
	sortFindings(r.Findings)
	return r, nil
}

func buildProductReport(ctx context.Context, p Product, ssh *sshAlgorithms, disclosed []string) productReport {
	pr := productReport{Product: p, CVEs: []CVE{}, Counts: map[string]int{}, Life: lookupLifecycle(ctx, p)}
	list, err := cves.Lookup(ctx, p)
	if err != nil {
		log.Printf("cve lookup %s %s: %v", p.Name, p.Version, err)
		pr.Error = "CVE database unavailable, try again in a minute"
		return pr
	}
	var status distroStatus
	if pkg, ok := findDistroPackage(p, disclosed); ok && !p.Client && len(list) > 0 {
		// Without an answer the CVEs stay as unconfirmed matches.
		if status, err = distros.Lookup(ctx, pkg); err != nil {
			log.Printf("distro lookup %s: %v", pkg.label(), err)
		} else {
			pr.Package = pkg.label()
		}
	}
	for _, c := range list {
		// The handshake shows the countermeasure, whatever the version says.
		if c.ID == "CVE-2023-48795" && ssh != nil && !ssh.terrapin() {
			continue
		}
		if pr.Package != "" {
			fixed, affected := status.Affected[c.ID]
			if status.Known[c.ID] && !affected {
				pr.Patched++
				continue
			}
			c.FixedIn = fixed // upstream versions do not apply to the package
		}
		pr.Total++
		pr.Counts[c.Severity]++
		if pr.Package == "" && c.FixedIn != "" && (pr.FixedIn == "" || compareVersions(c.FixedIn, pr.FixedIn) > 0) {
			pr.FixedIn = c.FixedIn
		}
		pr.CVEs = append(pr.CVEs, c)
	}
	return pr
}

func isDistroBuild(s string) bool {
	s = strings.ToLower(s)
	for _, d := range []string{"ubuntu", "debian", "red hat", "rhel", "centos", "fedora", "almalinux", "rocky", "suse", "amazon", "raspbian"} {
		if strings.Contains(s, d) {
			return true
		}
	}
	return false
}

// ======================================================
// VERSION DETECTION
// ======================================================

type nmapServiceInfo struct {
	Name      string   `xml:"name,attr"`
	Method    string   `xml:"method,attr"` // "table": guessed from the port number
	Product   string   `xml:"product,attr"`
	Version   string   `xml:"version,attr"`
	ExtraInfo string   `xml:"extrainfo,attr"`
	Tunnel    string   `xml:"tunnel,attr"`
	OSType    string   `xml:"ostype,attr"`
	CPEs      []string `xml:"cpe"`
}

type nmapRun struct {
	Hosts []struct {
		Ports []struct {
			State struct {
				State string `xml:"state,attr"`
			} `xml:"state"`
			Service nmapServiceInfo `xml:"service"`
		} `xml:"ports>port"`
	} `xml:"host"`
}

func parseNmapXML(b []byte) (nmapServiceInfo, bool) {
	var run nmapRun
	if xml.Unmarshal(b, &run) != nil {
		return nmapServiceInfo{}, false
	}
	for _, h := range run.Hosts {
		for _, p := range h.Ports {
			if p.State.State == "open" {
				return p.Service, true
			}
		}
	}
	return nmapServiceInfo{}, false
}

func nmapService(ctx context.Context, t *Target, port int) (nmapServiceInfo, bool) {
	args := []string{"-Pn", "-sV", "-T4",
		"--host-timeout", "60s", "-oX", "-", "-p", strconv.Itoa(port)}
	if t.PrimaryAddr().Is6() {
		args = append(args, "-6")
	}
	args = append(args, t.PrimaryAddr().String())
	b, err := exec.CommandContext(ctx, "nmap", args...).Output()
	if err != nil {
		log.Printf("deep nmap %s:%d: %v", t.Host, port, err)
		return nmapServiceInfo{}, false
	}
	return parseNmapXML(b)
}

// Vendor:product pairs that nmap names differently from NVD.
var cpeAliases = map[string][2]string{
	"igor_sysoev:nginx":           {"f5", "nginx"},
	"nginx:nginx":                 {"f5", "nginx"},
	"mysql:mysql":                 {"oracle", "mysql"},
	"vsftpd:vsftpd":               {"vsftpd_project", "vsftpd"},
	"redislabs:redis":             {"redis", "redis"},
	"elasticsearch:elasticsearch": {"elastic", "elasticsearch"},
}

var (
	versionRe  = regexp.MustCompile(`^\d+(?:\.\d+)+(?:-?[a-z]{1,5}\d*)?$`)
	cpeTokenRe = regexp.MustCompile(`^[a-z0-9_.+\\!-]{1,64}$`)
)

// productFromCPE accepts "cpe:/a:vendor:product:version[:update]". Entries
// without an exact version are dropped: they cannot be matched to a CVE.
func productFromCPE(cpe string) (Product, bool) {
	f := strings.Split(strings.ToLower(strings.TrimPrefix(cpe, "cpe:/")), ":")
	if len(f) < 4 || f[0] != "a" {
		return Product{}, false
	}
	return newProduct(f[1], f[2], f[3])
}

// buildSuffixRe matches what packagers append to the upstream version, as in
// 7.4.3-4ubuntu2.24, 5.7.33-0ubuntu0.18.04.1-log or 10.6.18-mariadb-cll-lve.
var buildSuffixRe = regexp.MustCompile(`-(?:\d+[\w.+~]*(?:ubuntu|deb)|mariadb|log|community|cll).*$`)

// productFromDB reads the version a MySQL-compatible server announces.
func productFromDB(kind, version string) (Product, bool) {
	version = strings.ToLower(version)
	if strings.Contains(version, "mariadb") {
		// Old clients expect the 5.5.5- prefix.
		return newProduct("mariadb", "mariadb", strings.TrimPrefix(version, "5.5.5-"))
	}
	return newProduct(kind, kind, version)
}

func newProduct(vendor, name, version string) (Product, bool) {
	version = buildSuffixRe.ReplaceAllString(strings.ToLower(version), "")
	if a, ok := cpeAliases[vendor+":"+name]; ok {
		vendor, name = a[0], a[1]
	}
	if len(version) > 32 || !versionRe.MatchString(version) || !cpeTokenRe.MatchString(vendor) || !cpeTokenRe.MatchString(name) {
		return Product{}, false
	}
	return Product{Vendor: vendor, Name: name, Version: version}, true
}

func addProduct(list []Product, p Product) []Product {
	for _, x := range list {
		if x.Vendor == p.Vendor && x.Name == p.Name {
			return list
		}
	}
	return append(list, p)
}

var (
	headerProductRe = regexp.MustCompile(`([A-Za-z][A-Za-z_-]*)/(\d[0-9A-Za-z.+~\-]*)`)
	generatorRe     = regexp.MustCompile(`(?i)<meta[^>]+name=["']generator["'][^>]+content=["'](wordpress|drupal|joomla!?)\s+([0-9.]+)`)
)

var headerProducts = map[string][2]string{
	"nginx":         {"f5", "nginx"},
	"apache":        {"apache", "http_server"},
	"openssl":       {"openssl", "openssl"},
	"php":           {"php", "php"},
	"openresty":     {"openresty", "openresty"},
	"lighttpd":      {"lighttpd", "lighttpd"},
	"microsoft-iis": {"microsoft", "internet_information_services"},
	"wordpress":     {"wordpress", "wordpress"},
	"drupal":        {"drupal", "drupal"},
	"joomla":        {"joomla", "joomla\\!"},
}

func productsFromHTTP(h *httpResult) []Product {
	var out []Product
	add := func(name, version string) {
		id, ok := headerProducts[strings.ToLower(strings.TrimSuffix(name, "!"))]
		if !ok {
			return
		}
		if p, ok := newProduct(id[0], id[1], strings.TrimRight(version, ".-")); ok {
			out = addProduct(out, p)
		}
	}
	for _, v := range []string{h.Header.Get("Server"), h.Header.Get("X-Powered-By")} {
		for _, m := range headerProductRe.FindAllStringSubmatch(v, 10) {
			add(m[1], m[2])
		}
	}
	if m := generatorRe.FindStringSubmatch(h.Body); m != nil {
		add(m[1], m[2])
	}
	// Libraries are visible in the page even when a CDN hides the server.
	for _, tag := range scriptTagRe.FindAllString(h.Body, 300) {
		src := srcRe.FindStringSubmatch(tag)
		if src == nil {
			continue
		}
		for _, re := range []*regexp.Regexp{libraryRe, wpJQueryRe} {
			if m := re.FindStringSubmatch(src[1]); m != nil {
				id := libraryProducts[strings.ToLower(m[1])]
				if id[1] == "angularjs" && !strings.HasPrefix(m[2], "1.") {
					break // Angular 2+ is a different product
				}
				if p, ok := newProduct(id[0], id[1], m[2]); ok {
					p.Client = true
					out = addProduct(out, p)
				}
				break
			}
		}
	}
	return out
}

// jquery-3.3.1.min.js, jquery/3.3.1/jquery.js, jquery@3.3.1/dist/... but not
// plugins such as jquery-ui or jquery-migrate.
var (
	libraryRe  = regexp.MustCompile(`(?i)(?:^|[/@])(jquery|bootstrap|angularjs|angular|lodash|moment)(?:\.js)?[-.@/]v?(\d+\.\d+\.\d+)`)
	wpJQueryRe = regexp.MustCompile(`(?i)/wp-includes/js/jquery/(jquery)(?:\.min)?\.js\?ver=(\d+\.\d+\.\d+)`)
)

var libraryProducts = map[string][2]string{
	"jquery":    {"jquery", "jquery"},
	"bootstrap": {"getbootstrap", "bootstrap"},
	"angularjs": {"angularjs", "angularjs"},
	"angular":   {"angularjs", "angularjs"},
	"lodash":    {"lodash", "lodash"},
	"moment":    {"momentjs", "moment"},
}

// ======================================================
// TLS
// ======================================================

// Broken ciphers only; Go also calls CBC and RSA key exchange insecure.
func brokenSuites() []uint16 {
	out := []uint16{}
	for _, s := range tls.InsecureCipherSuites() {
		if strings.Contains(s.Name, "RC4") || strings.Contains(s.Name, "3DES") {
			out = append(out, s.ID)
		}
	}
	return out
}

func inspectTLS(ctx context.Context, t *Target, port int, ftp bool) ([]tlsVersion, []string, *certInfo) {
	all := []uint16{}
	for _, s := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		all = append(all, s.ID) // legacy servers may only offer these
	}
	serverName := t.Host
	if t.IsIP() {
		serverName = ""
	}
	ftpSlot := make(chan struct{}, 2)
	handshake := func(minV, maxV uint16, suites []uint16) *tls.ConnectionState {
		dctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		var raw net.Conn
		var err error
		if ftp {
			// FTP servers often cap connections per address.
			ftpSlot <- struct{}{}
			defer func() { <-ftpSlot }()
			raw, err = dialFTPTLS(dctx, t, port)
		} else {
			d := net.Dialer{Timeout: 6 * time.Second}
			raw, err = d.DialContext(dctx, "tcp", net.JoinHostPort(t.PrimaryAddr().String(), strconv.Itoa(port)))
		}
		if err != nil {
			return nil
		}
		defer raw.Close()
		_ = raw.SetDeadline(time.Now().Add(8 * time.Second))
		conn := tls.Client(raw, &tls.Config{
			ServerName: serverName, InsecureSkipVerify: true, // judged in describeCert
			MinVersion: minV, MaxVersion: maxV, CipherSuites: suites,
		})
		if conn.HandshakeContext(dctx) != nil {
			return nil
		}
		st := conn.ConnectionState()
		return &st
	}

	versions := []uint16{tls.VersionTLS10, tls.VersionTLS11, tls.VersionTLS12, tls.VersionTLS13}
	states := make([]*tls.ConnectionState, len(versions)+1)
	var wg sync.WaitGroup
	for i, v := range versions {
		wg.Add(1)
		go func() {
			defer wg.Done()
			states[i] = handshake(v, v, all)
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		states[len(versions)] = handshake(tls.VersionTLS10, tls.VersionTLS12, brokenSuites())
	}()
	wg.Wait()

	out := make([]tlsVersion, len(versions))
	var cert *certInfo
	for i, v := range versions {
		out[i] = tlsVersion{Name: tls.VersionName(v), Enabled: states[i] != nil, Legacy: v < tls.VersionTLS12}
		if states[i] != nil && len(states[i].PeerCertificates) > 0 {
			cert = describeCert(states[i].PeerCertificates, serverName, time.Now())
		}
	}
	weak := []string{}
	if st := states[len(versions)]; st != nil {
		weak = append(weak, tls.CipherSuiteName(st.CipherSuite))
	}
	return out, weak, cert
}

func describeCert(chain []*x509.Certificate, serverName string, now time.Time) *certInfo {
	c := chain[0]
	info := &certInfo{
		Subject:  c.Subject.CommonName,
		Issuer:   strings.Join(append(append([]string{}, c.Issuer.Organization...), c.Issuer.CommonName), " "),
		Names:    c.DNSNames,
		NotAfter: c.NotAfter.UTC().Format("2006-01-02"),
		DaysLeft: int(math.Floor(c.NotAfter.Sub(now).Hours() / 24)),
		Key:      c.PublicKeyAlgorithm.String(),
	}
	if len(info.Names) > 30 {
		info.Names = info.Names[:30]
	}
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		info.Key, info.WeakKey = fmt.Sprintf("RSA %d", k.N.BitLen()), k.N.BitLen() < 2048
	case *ecdsa.PublicKey:
		info.Key, info.WeakKey = fmt.Sprintf("ECDSA %d", k.Curve.Params().BitSize), k.Curve.Params().BitSize < 256
	}
	inter := x509.NewCertPool()
	for _, ic := range chain[1:] {
		inter.AddCert(ic)
	}
	_, err := c.Verify(x509.VerifyOptions{DNSName: serverName, Intermediates: inter, CurrentTime: now})
	var hostErr x509.HostnameError
	var invalid x509.CertificateInvalidError
	switch {
	case err == nil:
		info.Trusted = true
	case errors.As(err, &hostErr):
		info.Problem = "It does not cover " + serverName
	case errors.As(err, &invalid) && invalid.Reason == x509.Expired:
		info.Problem = "It is expired or not valid yet"
	case bytes.Equal(c.RawIssuer, c.RawSubject):
		info.Problem = "It is self-signed"
	default:
		info.Problem = "Its issuer is unknown or the intermediate certificate is missing"
	}
	return info
}
