package handlers

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gofiber/fiber/v2"
)

type LookupRequest struct {
	Target string `json:"target"`
}

var (
	httpClient = &http.Client{Timeout: 5 * time.Second}

	// MAX_CONCURRENT_SCANS limits simultaneous nmap processes (default 2).
	scans = newScanSlots(envInt("MAX_CONCURRENT_SCANS", 2))
)

func envInt(key string, fallback int) int {
	if v, err := strconv.Atoi(os.Getenv(key)); err == nil && v > 0 {
		return v
	}
	return fallback
}

func Index(c *fiber.Ctx) error {
	return c.SendFile("./templates/index.html")
}

func Health(c *fiber.Ctx) error {
	return c.SendString("ok")
}

// parseTarget reads the JSON body and resolves the target, writing the
// appropriate error response when it fails.
func parseTarget(c *fiber.Ctx) (*Target, error) {
	req := new(LookupRequest)
	if err := c.BodyParser(req); err != nil {
		return nil, c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "invalid payload"})
	}
	LogAccess(ClientIP(c), c.Path(), req.Target)
	t, err := ResolveTarget(c.UserContext(), req.Target)
	if err != nil {
		return nil, c.Status(targetErrorStatus(err)).JSON(fiber.Map{"error": err.Error()})
	}
	return t, nil
}

func targetErrorStatus(err error) int {
	switch {
	case errors.Is(err, ErrForbiddenTarget):
		return fiber.StatusForbidden
	case errors.Is(err, ErrUnresolvable):
		return fiber.StatusUnprocessableEntity
	default:
		return fiber.StatusBadRequest
	}
}

// ======================================================
// DNS
// ======================================================

func LookupDNS(c *fiber.Ctx) error {
	req := new(LookupRequest)
	if err := c.BodyParser(req); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "invalid payload"})
	}
	LogAccess(ClientIP(c), c.Path(), req.Target)
	// DNS only issues queries, so private answers are fine to show here.
	host, err := NormalizeTarget(req.Target)
	if err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": err.Error()})
	}

	ctx, cancel := context.WithTimeout(c.UserContext(), 5*time.Second)
	defer cancel()

	ipList, mxList, nsList := []string{}, []string{}, []string{}
	spf, dmarc := "", ""

	if addr, err := netip.ParseAddr(host); err == nil {
		ipList = append(ipList, addr.String())
		return c.JSON(fiber.Map{"ips": ipList, "mx": mxList, "ns": nsList})
	}

	var wg sync.WaitGroup
	wg.Add(5)
	go func() {
		defer wg.Done()
		if ips, err := resolver.LookupNetIP(ctx, "ip", host); err == nil {
			for _, ip := range ips {
				ipList = append(ipList, ip.Unmap().String())
			}
		}
	}()
	go func() {
		defer wg.Done()
		if mx, err := resolver.LookupMX(ctx, host); err == nil {
			for _, r := range mx {
				if h := strings.TrimSuffix(r.Host, "."); h != "" { // "." means no mail (RFC 7505)
					mxList = append(mxList, h)
				}
			}
		}
	}()
	go func() {
		defer wg.Done()
		if ns, err := resolver.LookupNS(ctx, host); err == nil {
			for _, r := range ns {
				nsList = append(nsList, strings.TrimSuffix(r.Host, "."))
			}
		}
	}()
	go func() {
		defer wg.Done()
		spf = findTXT(ctx, host, "v=spf1")
	}()
	go func() {
		defer wg.Done()
		dmarc = findTXT(ctx, "_dmarc."+host, "v=dmarc1")
	}()
	wg.Wait()

	return c.JSON(fiber.Map{"ips": ipList, "mx": mxList, "ns": nsList, "spf": spf, "dmarc": dmarc})
}

func findTXT(ctx context.Context, name, prefix string) string {
	records, err := resolver.LookupTXT(ctx, name)
	if err != nil {
		return ""
	}
	for _, r := range records {
		if strings.HasPrefix(strings.ToLower(r), prefix) {
			return r
		}
	}
	return ""
}

// ======================================================
// WHOIS / GEO
// ======================================================

type ipAPIResponse struct {
	Status     string  `json:"status"`
	Org        string  `json:"org"`
	Country    string  `json:"country"`
	AS         string  `json:"as"`
	City       string  `json:"city"`
	RegionName string  `json:"regionName"`
	Lat        float64 `json:"lat"`
	Lon        float64 `json:"lon"`
}

func LookupWhois(c *fiber.Ctx) error {
	t, err := parseTarget(c)
	if t == nil {
		return err
	}

	info := fiber.Map{
		"owner": "N/A", "country": "N/A", "as": "N/A",
		"city": "N/A", "region": "N/A", "lat": 0, "lon": 0,
	}

	ctx, cancel := context.WithTimeout(c.UserContext(), 5*time.Second)
	defer cancel()

	// ip-api.com's free tier is HTTP only.
	url := fmt.Sprintf(
		"http://ip-api.com/json/%s?fields=status,org,country,as,city,regionName,lat,lon",
		t.PrimaryAddr(),
	)
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	resp, err := httpClient.Do(req)
	if err != nil {
		log.Printf("whois %s: %v", t.Host, err)
		return c.JSON(info)
	}
	defer resp.Body.Close()

	var r ipAPIResponse
	if err := json.NewDecoder(resp.Body).Decode(&r); err != nil || r.Status != "success" {
		return c.JSON(info)
	}

	set := func(k, v string) {
		if v != "" {
			info[k] = v
		}
	}
	set("owner", r.Org)
	set("country", r.Country)
	set("as", r.AS)
	set("city", r.City)
	set("region", r.RegionName)
	info["lat"], info["lon"] = r.Lat, r.Lon

	return c.JSON(info)
}

// ======================================================
// SSL
// ======================================================

func LookupSSL(c *fiber.Ctx) error {
	t, err := parseTarget(c)
	if t == nil {
		return err
	}

	serverName := t.Host
	if t.IsIP() {
		serverName = "" // no SNI for IP literals
	}

	// Dial the already-validated address (not the name) so DNS cannot
	// change between validation and connection.
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := tls.DialWithDialer(dialer, "tcp",
		net.JoinHostPort(t.PrimaryAddr().String(), "443"),
		&tls.Config{ServerName: serverName, InsecureSkipVerify: true}, // verified below
	)
	if err != nil {
		return c.JSON(fiber.Map{"active": false})
	}
	defer conn.Close()

	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return c.JSON(fiber.Map{"active": false})
	}
	cert := state.PeerCertificates[0]

	inter := x509.NewCertPool()
	for _, ic := range state.PeerCertificates[1:] {
		inter.AddCert(ic)
	}
	_, verr := cert.Verify(x509.VerifyOptions{DNSName: serverName, Intermediates: inter})

	issuer := cert.Issuer.CommonName
	if issuer == "" && len(cert.Issuer.Organization) > 0 {
		issuer = cert.Issuer.Organization[0]
	}

	return c.JSON(fiber.Map{
		"active":    true,
		"valid":     verr == nil,
		"issuer":    issuer,
		"subject":   cert.Subject.CommonName,
		"not_after": cert.NotAfter.UTC().Format(time.RFC3339),
		"days_left": int(time.Until(cert.NotAfter).Hours() / 24),
		"tls":       tls.VersionName(state.Version),
	})
}

// ======================================================
// NMAP STREAM (SSE)
// ======================================================

const nmapPorts = "21,22,23,25,53,80,110,111,123,135,139,143,161,389,443,445,465,512,513,514,548,554,587,631,873,990,993,995,1025,1080,1433,1521,1723,1883,2049,2052,2053,2077,2078,2082,2083,2086,2087,2095,2096,2181,2222,2323,2375,2376,2379,3000,3001,3128,3306,3307,3389,4443,4848,5000,5432,5433,5601,5672,5900,5984,5985,5986,6000,6379,6380,6443,6667,7001,7002,7070,7443,7474,7777,7778,8000,8001,8008,8009,8080,8081,8082,8088,8089,8161,8200,8443,8500,8834,8880,8888,8983,9000,9042,9090,9091,9092,9100,9200,9300,9418,9443,10000,10050,10250,11211,11434,15672,22222,27017,27018,50000"

func nonCloudflarePorts() string {
	keep := []string{}
	for _, p := range strings.Split(nmapPorts, ",") {
		n, _ := strconv.Atoi(p)
		if _, proxied := cloudflarePorts[n]; !proxied {
			keep = append(keep, p)
		}
	}
	return strings.Join(keep, ",")
}

type portResult struct {
	Port    string `json:"port"`
	Status  string `json:"status"`
	Service string `json:"service"`
	Version string `json:"version"`
	Note    string `json:"note,omitempty"`
	Risk    string `json:"risk,omitempty"`
	Addr    string `json:"addr"`            // where it was found
	Extra   bool   `json:"extra,omitempty"` // open only there, not on the primary address
}

// sseWriter serialises events from several goroutines and remembers the
// first write error (the client went away).
type sseWriter struct {
	mu  sync.Mutex
	w   *bufio.Writer
	err error
}

func (s *sseWriter) send(event, data string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return s.err
	}
	// SSE data must not contain raw newlines.
	data = strings.ReplaceAll(data, "\n", " ")
	if _, err := fmt.Fprintf(s.w, "event: %s\ndata: %s\n\n", event, data); err != nil {
		s.err = err
		return err
	}
	s.err = s.w.Flush()
	return s.err
}

func setSSEHeaders(c *fiber.Ctx) {
	c.Set("Content-Type", "text/event-stream")
	c.Set("Cache-Control", "no-cache")
	c.Set("Connection", "keep-alive")
	c.Set("X-Accel-Buffering", "no")
}

// SSEError answers with a single error event. EventSource cannot read the
// body of a non-200 response, so errors are delivered as events instead.
func SSEError(c *fiber.Ctx, msg string) error {
	setSSEHeaders(c)
	return c.SendString(fmt.Sprintf("event: scan-error\ndata: %s\n\n", msg))
}

func StreamScan(c *fiber.Ctx) error {
	raw := c.Query("target")
	client := ClientIP(c)
	LogAccess(client, c.Path(), raw)
	t, err := ResolveTarget(c.UserContext(), raw)
	if err != nil {
		return SSEError(c, err.Error())
	}

	if err := scans.acquire(client); err != nil {
		return SSEError(c, err.Error())
	}

	ipv6 := hasIPv6()
	if t.PrimaryAddr().Is6() && !ipv6 {
		return SSEError(c, "this address is IPv6 and the scanner has no IPv6 connection")
	}
	addr := t.PrimaryAddr().String()
	log.Printf("scan start client=%s target=%s addr=%s", client, t.Host, addr)

	setSSEHeaders(c)
	c.Context().SetBodyStreamWriter(func(w *bufio.Writer) {
		defer scans.release(client)

		ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
		defer cancel()

		out := &sseWriter{w: w}
		openPorts := []portResult{}
		var portsMu sync.Mutex
		report := func(p portResult) {
			if n, err := strconv.Atoi(p.Port); err == nil {
				e, _ := serviceExposure(n, p.Service, p.Version)
				p.Risk = e.Message
			}
			if p.Addr == "" {
				p.Addr = addr
			}
			portsMu.Lock()
			openPorts = append(openPorts, p)
			portsMu.Unlock()
			b, _ := json.Marshal(p)
			if out.send("port", string(b)) != nil {
				cancel()
			}
		}

		// Behind Cloudflare a completed handshake proves nothing on the
		// proxied ports, so those are verified over HTTP instead of by nmap.
		ports, unconfirmed := nmapPorts, []string{}
		var edge sync.WaitGroup
		defer edge.Wait() // out must not be used after this function returns
		proxied := isCloudflare(t.PrimaryAddr())
		if proxied {
			_ = out.send("edge", "Cloudflare")
			ports = nonCloudflarePorts()
			for port := range cloudflarePorts {
				edge.Add(1)
				go func() {
					defer edge.Done()
					if p, ok := verifyEdgePort(ctx, t, port); ok {
						report(p)
						return
					}
					portsMu.Lock()
					unconfirmed = append(unconfirmed, strconv.Itoa(port))
					portsMu.Unlock()
				}()
			}
		}

		// UDP needs no second analysis: the answer already tells everything.
		if !proxied {
			edge.Add(1)
			go func() {
				defer edge.Done()
				scanUDP(ctx, t, func(s udpService, r *udpResult) {
					b, _ := json.Marshal(fiber.Map{
						"port": strconv.Itoa(s.Port), "service": s.Name, "version": r.Greeting, "addr": addr,
						"report": deepReport{
							Port: s.Port, Service: s.Name, Greeting: r.Greeting, Checks: r.Checks,
							Findings: append([]Finding{}, r.Findings...), Products: []productReport{},
						},
					})
					_ = out.send("udp", string(b))
				})
			}()
		}

		// The other addresses of the name are often forgotten by the firewall.
		others, skipped := scannableAddrs(t, ipv6)
		otherOpen := make([][]string, len(others))
		for i, a := range others {
			edge.Add(1)
			go func() {
				defer edge.Done()
				otherOpen[i] = connectable(ctx, t.at(a), strings.Split(ports, ","))
			}()
		}

		found := map[string]bool{}
		silent := []string{} // completed the handshake, then hung up without a word
		onPort := func(p portResult) {
			if found[p.Port] {
				return
			}
			if p.Service == "tcpwrapped" {
				if !slices.Contains(silent, p.Port) {
					silent = append(silent, p.Port)
				}
				return
			}
			found[p.Port] = true
			report(p)
		}
		onProgress := func(p string) {
			if out.send("progress", p) != nil {
				cancel() // client disconnected: stop nmap
			}
		}
		waitErr := scanPorts(ctx, t, ports, onPort, onProgress, "--min-rate", "1000", "--max-retries", "1", "--host-timeout", "100s")

		// The first pass is fast and may miss ports, so whatever it did not
		// see gets a second, slower chance.
		if waitErr == nil && out.err == nil {
			missed := []string{}
			for _, p := range strings.Split(ports, ",") {
				if !found[p] && !slices.Contains(silent, p) {
					missed = append(missed, p)
				}
			}
			if proxied {
				missed = nil // the edge drops everything but the ports verified above
			}
			recovered := connectable(ctx, t, missed)
			retry := append(slices.Clone(silent), recovered...)
			if len(retry) > 0 && len(retry) <= maxSilentPorts {
				// Failing here only leaves these ports unconfirmed.
				if err := scanPorts(ctx, t, strings.Join(retry, ","), onPort, onProgress, "--max-retries", "3", "--host-timeout", "40s"); err != nil {
					log.Printf("nmap retry %s: %v", t.Host, err)
				}
			}
			// A few silent ports are services limited to certain addresses. Many
			// of them, or any at Cloudflare, are a firewall answering for all.
			restricted := !proxied && len(retry) <= maxSilentPorts
			for _, p := range retry {
				switch {
				case found[p]:
				case restricted:
					report(portResult{Port: p, Status: "restricted", Service: "tcpwrapped", Note: restrictedNote})
					found[p] = true
				default:
					portsMu.Lock()
					unconfirmed = append(unconfirmed, p)
					portsMu.Unlock()
				}
			}
		}
		edge.Wait()

		if waitErr == nil && out.err == nil {
			for i, a := range others {
				scanOther(ctx, t.at(a), otherOpen[i], found, report)
			}
		}

		switch {
		case out.err != nil:
			log.Printf("scan aborted client=%s target=%s: client disconnected", client, t.Host)
			return
		case ctx.Err() == context.DeadlineExceeded:
			_ = out.send("scan-error", "scan timed out")
			return
		case waitErr != nil:
			log.Printf("nmap %s: %v", t.Host, waitErr)
			_ = out.send("scan-error", "scan failed")
			return
		}

		sort.Slice(unconfirmed, func(i, j int) bool {
			a, _ := strconv.Atoi(unconfirmed[i])
			b, _ := strconv.Atoi(unconfirmed[j])
			return a < b
		})
		u, _ := json.Marshal(unconfirmed)
		_ = out.send("unconfirmed", string(u))
		if !proxied && len(t.Addrs) > 1 {
			b, _ := json.Marshal(fiber.Map{"scanned": append([]netip.Addr{t.PrimaryAddr()}, others...), "skipped": skipped, "ipv6": ipv6})
			_ = out.send("addresses", string(b))
		}
		b, _ := json.Marshal(openPorts)
		_ = out.send("result", string(b))
		_ = out.send("progress", "100")
		_ = out.send("done", "complete")
		log.Printf("scan done client=%s target=%s open=%d", client, t.Host, len(openPorts))
	})

	return nil
}

const (
	maxSilentPorts = 10
	maxOtherAddrs  = 3
)

// scannableAddrs splits the other addresses of the target into those worth
// scanning and those left out.
func scannableAddrs(t *Target, ipv6 bool) (scan, skipped []netip.Addr) {
	scan, skipped = []netip.Addr{}, []netip.Addr{}
	if isCloudflare(t.PrimaryAddr()) {
		return scan, skipped // the edge is the same on all of them
	}
	for _, a := range t.otherAddrs() {
		if len(scan) < maxOtherAddrs && !isCloudflare(a) && (a.Is4() || ipv6) {
			scan = append(scan, a)
		} else {
			skipped = append(skipped, a)
		}
	}
	return scan, skipped
}

// scanOther reports the ports that are open on this address but were not on
// the ones before it.
func scanOther(ctx context.Context, t *Target, open []string, found map[string]bool, report func(portResult)) {
	addr := t.PrimaryAddr().String()
	extra := []string{}
	for _, p := range open {
		if !found[p] {
			extra = append(extra, p)
		}
	}
	if len(extra) == 0 {
		return
	}
	silent := []string{}
	err := scanPorts(ctx, t, strings.Join(extra, ","), func(p portResult) {
		if p.Service == "tcpwrapped" {
			silent = append(silent, p.Port)
			return
		}
		if found[p.Port] {
			return
		}
		found[p.Port] = true
		p.Addr, p.Extra = addr, true
		report(p)
	}, func(string) {}, "--max-retries", "2", "--host-timeout", "30s")
	if err != nil {
		log.Printf("nmap %s at %s: %v", t.Host, addr, err)
	}
	if len(silent) > maxSilentPorts {
		return // a firewall answering for every port
	}
	for _, p := range silent {
		found[p] = true
		report(portResult{Port: p, Status: "restricted", Service: "tcpwrapped", Addr: addr, Extra: true, Note: restrictedNote})
	}
}

const restrictedNote = "Open, but it closes the connection without answering. It may accept only certain addresses."

// scanPorts runs nmap with version detection. It scans the validated IP, never
// the hostname, so a DNS change cannot redirect it to an internal address.
func scanPorts(ctx context.Context, t *Target, ports string, onPort func(portResult), onProgress func(string), extra ...string) error {
	args := append([]string{
		"-Pn", "-sV", "--version-light", "-T4",
		"--stats-every", "1s",
		"--open", "-oN", "-",
		"-p", ports,
	}, extra...)
	if t.PrimaryAddr().Is6() {
		args = append(args, "-6")
	}
	cmd := exec.CommandContext(ctx, "nmap", append(args, t.PrimaryAddr().String())...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}

	// Progress lines come from stderr ("About 42.00% done").
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		sc := bufio.NewScanner(stderr)
		for sc.Scan() {
			if p, ok := parseProgress(sc.Text()); ok {
				onProgress(p)
			}
		}
	}()
	sc := bufio.NewScanner(stdout)
	for sc.Scan() {
		if p, ok := parsePortLine(sc.Text()); ok {
			onPort(p)
		}
	}
	wg.Wait() // pipes must be drained before Wait
	return cmd.Wait()
}

// connectable returns which ports complete a TCP handshake.
func connectable(ctx context.Context, t *Target, ports []string) []string {
	open := make([]bool, len(ports))
	slots := make(chan struct{}, 30)
	var wg sync.WaitGroup
	for i, p := range ports {
		wg.Add(1)
		go func() {
			defer wg.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			d := net.Dialer{Timeout: 3 * time.Second}
			if conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(t.PrimaryAddr().String(), p)); err == nil {
				conn.Close()
				open[i] = true
			}
		}()
	}
	wg.Wait()
	out := []string{}
	for i, p := range ports {
		if open[i] {
			out = append(out, p)
		}
	}
	return out
}

func parseProgress(line string) (string, bool) {
	start := strings.Index(line, "About ")
	end := strings.Index(line, "%")
	if start == -1 || end <= start+6 {
		return "", false
	}
	p := strings.TrimSpace(line[start+6 : end])
	if _, err := strconv.ParseFloat(p, 64); err != nil {
		return "", false
	}
	return p, true
}

// parsePortLine parses nmap normal output such as
// "443/tcp open  ssl/http nginx 1.25".
func parsePortLine(line string) (portResult, bool) {
	fields := strings.Fields(line)
	if len(fields) < 3 || fields[1] != "open" || !strings.HasSuffix(fields[0], "/tcp") {
		return portResult{}, false
	}
	port := strings.TrimSuffix(fields[0], "/tcp")
	if _, err := strconv.Atoi(port); err != nil {
		return portResult{}, false
	}
	return portResult{
		Port:    port,
		Status:  "open",
		Service: fields[2],
		Version: strings.Join(fields[3:], " "),
	}, true
}
