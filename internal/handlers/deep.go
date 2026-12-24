package handlers

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/xml"
	"errors"
	"log"
	"net"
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
// detection, handshakes and one GET. The tool is public and accepts third
// party targets, so it never runs exploit, brute-force or "vuln" scripts;
// CVEs come from matching the disclosed version against NVD.

type tlsVersion struct {
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	Legacy  bool   `json:"legacy"`
}

type productReport struct {
	Product
	CVEs   []CVE          `json:"cves"`
	Total  int            `json:"total"`
	Counts map[string]int `json:"counts"`
	Error  string         `json:"error,omitempty"`
	Distro bool           `json:"distro"`
}

type deepReport struct {
	Port     int             `json:"port"`
	Service  string          `json:"service"`
	Banner   string          `json:"banner"`
	Edge     bool            `json:"edge"`
	Title    string          `json:"title"`
	Status   int             `json:"status"`
	Headers  []headerCheck   `json:"headers"`
	TLS      []tlsVersion    `json:"tls"`
	Risk     string          `json:"risk"`
	Products []productReport `json:"products"`
}

const maxCVEsShown = 25

var errPortSilent = errors.New("the port did not answer this time, run the scan again")

// Services that should rarely face the internet.
var exposureRisks = map[int]string{
	21:    "FTP sends credentials in clear text. Prefer SFTP.",
	23:    "Telnet is unencrypted. Replace it with SSH.",
	111:   "RPC portmapper discloses internal services and is abused for amplification.",
	135:   "Windows RPC should not be reachable from the internet.",
	139:   "NetBIOS should not be reachable from the internet.",
	389:   "LDAP without TLS exposes directory data and credentials.",
	445:   "SMB exposed to the internet is a common ransomware entry point.",
	1433:  "Database exposed to the internet. Restrict it by firewall.",
	1521:  "Database exposed to the internet. Restrict it by firewall.",
	1883:  "MQTT without TLS. Restrict access or use port 8883.",
	2049:  "NFS should not be reachable from the internet.",
	2181:  "ZooKeeper has no authentication by default.",
	2375:  "Unauthenticated Docker API gives root on the host.",
	3306:  "Database exposed to the internet. Restrict it by firewall.",
	3389:  "RDP is a frequent brute-force target. Put it behind a VPN.",
	5432:  "Database exposed to the internet. Restrict it by firewall.",
	5601:  "Kibana should sit behind authentication or a VPN.",
	5672:  "Message broker exposed to the internet.",
	5900:  "VNC is a frequent brute-force target. Put it behind a VPN.",
	5985:  "WinRM over HTTP should not be reachable from the internet.",
	6379:  "Redis is meant for trusted networks only.",
	6443:  "Kubernetes API reachable from the internet. Restrict source addresses.",
	9200:  "Elasticsearch exposed to the internet often leaks data.",
	9300:  "Elasticsearch transport port should be internal.",
	11211: "Memcached has no authentication and is abused for amplification.",
	15672: "RabbitMQ management console exposed to the internet.",
	27017: "Database exposed to the internet. Restrict it by firewall.",
}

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
	t, err := ResolveTarget(c.UserContext(), c.Query("target"))
	if err != nil {
		return SSEError(c, err.Error())
	}
	client := ClientIP(c)
	if err := scans.acquire(client); err != nil {
		return SSEError(c, err.Error())
	}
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
		Risk:     exposureRisks[port],
	}
	var products []Product
	scheme, distro := "", false

	if r.Edge {
		// Fingerprinting the edge would describe Cloudflare, not the target.
		r.Service, scheme = edgeScheme, edgeScheme
	} else {
		step("Detecting service and version...")
		s, ok := nmapService(ctx, t, port)
		if !ok {
			return r, errPortSilent
		}
		r.Service = s.Name
		r.Banner = strings.Join(strings.Fields(s.Product+" "+s.Version+" "+s.ExtraInfo), " ")
		distro = isDistroBuild(r.Banner + " " + s.OSType)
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
		case s.Tunnel == "ssl":
			r.Service += " (TLS)"
			scheme = "tls"
		}
	}

	if scheme == "http" || scheme == "https" {
		step("Inspecting HTTP response...")
		hctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		if h, err := fetchHTTP(hctx, t, scheme, port); err == nil {
			if r.Edge && !classifyEdge(port, h.Status, h.Header).Online {
				cancel()
				return r, errPortSilent
			}
			r.Status, r.Title = h.Status, pageTitle(h.Body)
			r.Headers = checkHeaders(h.Header, scheme == "https")
			for _, p := range productsFromHTTP(h) {
				products = addProduct(products, p)
			}
			server := h.Header.Get("Server")
			distro = distro || isDistroBuild(server)
			if r.Banner == "" {
				r.Banner = server
			}
		} else if r.Edge {
			cancel()
			return r, errPortSilent
		}
		cancel()
	}
	if scheme == "https" || scheme == "tls" {
		step("Testing TLS versions...")
		r.TLS = tlsVersions(ctx, t, port)
	}

	if len(products) > 4 {
		products = products[:4]
	}
	for _, p := range products {
		step("Searching CVEs for " + p.Name + " " + p.Version + "...")
		pr := productReport{Product: p, CVEs: []CVE{}, Counts: map[string]int{}, Distro: distro}
		list, err := cves.Lookup(ctx, p)
		if err != nil {
			log.Printf("cve lookup %s %s: %v", p.Name, p.Version, err)
			pr.Error = "CVE database unavailable, try again in a minute"
		}
		pr.Total = len(list)
		for _, c := range list {
			pr.Counts[c.Severity]++
		}
		pr.CVEs = append(pr.CVEs, list[:min(len(list), maxCVEsShown)]...)
		r.Products = append(r.Products, pr)
	}
	return r, nil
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
	args := []string{"-Pn", "-sV", "--version-intensity", "9", "-T4",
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

func newProduct(vendor, name, version string) (Product, bool) {
	version = strings.ToLower(version)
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
	headerProductRe = regexp.MustCompile(`([A-Za-z][A-Za-z_-]*)/(\d[0-9A-Za-z.\-]*)`)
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
	return out
}

// ======================================================
// TLS
// ======================================================

func tlsVersions(ctx context.Context, t *Target, port int) []tlsVersion {
	suites := []uint16{}
	for _, s := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		suites = append(suites, s.ID) // legacy servers may only offer these
	}
	serverName := t.Host
	if t.IsIP() {
		serverName = ""
	}
	versions := []uint16{tls.VersionTLS10, tls.VersionTLS11, tls.VersionTLS12, tls.VersionTLS13}
	out := make([]tlsVersion, len(versions))
	var wg sync.WaitGroup
	for i, v := range versions {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out[i] = tlsVersion{Name: tls.VersionName(v), Legacy: v < tls.VersionTLS12}
			dctx, cancel := context.WithTimeout(ctx, 8*time.Second)
			defer cancel()
			d := tls.Dialer{Config: &tls.Config{
				ServerName: serverName, InsecureSkipVerify: true,
				MinVersion: v, MaxVersion: v, CipherSuites: suites,
			}}
			conn, err := d.DialContext(dctx, "tcp", net.JoinHostPort(t.PrimaryAddr().String(), strconv.Itoa(port)))
			if err == nil {
				out[i].Enabled = true
				conn.Close()
			}
		}()
	}
	wg.Wait()
	return out
}
