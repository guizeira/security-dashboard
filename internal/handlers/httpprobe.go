package handlers

import (
	"context"
	"crypto/tls"
	"html"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gofiber/fiber/v2"
)

const maxProbeBody = 256 << 10

type httpResult struct {
	Status int
	Header http.Header
	Body   string
}

// fetchHTTP sends one GET to an already-validated address, never following
// redirects: a redirect could point at an internal host.
func fetchHTTP(ctx context.Context, t *Target, scheme string, port int) (*httpResult, error) {
	return fetchPath(ctx, t, scheme, port, "/")
}

// fetchPage is fetchHTTP plus redirects that stay on the same origin
// ("/" -> "/login"), which keep using the validated address.
func fetchPage(ctx context.Context, t *Target, scheme string, port int) (*httpResult, error) {
	path := "/"
	for hop := 0; ; hop++ {
		r, err := fetchPath(ctx, t, scheme, port, path)
		if err != nil || hop == 3 || r.Status < 300 || r.Status > 399 {
			return r, err
		}
		next, ok := sameOriginPath(t.Host, scheme, port, path, r.Header.Get("Location"))
		if !ok || next == path {
			return r, nil
		}
		path = next
	}
}

// Replaced in tests, where hosts live on the loopback.
var resolveSite = ResolveTarget

// followSite follows redirects between names of the same site, such as
// example.com to www.example.com, on the same scheme and port. Every new name
// goes through ResolveTarget, so a redirect cannot reach an internal address.
// It returns the last response and the target that gave it.
func followSite(ctx context.Context, t *Target, scheme string, port int, r *httpResult) (*httpResult, *Target) {
	for hop := 0; hop < 3 && r.Status >= 300 && r.Status < 400; hop++ {
		name, path, ok := siteRedirect(t.Host, scheme, port, r.Header.Get("Location"))
		if !ok {
			break
		}
		next, err := resolveSite(ctx, name)
		if err != nil {
			break
		}
		page, err := fetchPath(ctx, next, scheme, port, path)
		if err != nil {
			break
		}
		if again, ok := sameOriginPath(next.Host, scheme, port, path, page.Header.Get("Location")); ok && page.Status >= 300 && page.Status < 400 && again != path {
			if p, err := fetchPath(ctx, next, scheme, port, again); err == nil {
				page = p // "/" -> "/en/"
			}
		}
		t, r = next, page
	}
	return r, t
}

func siteRedirect(host, scheme string, port int, location string) (name, path string, ok bool) {
	u, err := url.Parse(location)
	if err != nil || u.Scheme != scheme {
		return "", "", false
	}
	name = strings.ToLower(u.Hostname())
	if _, err := netip.ParseAddr(host); err == nil || name == host || !sameSite(name, host) {
		return "", "", false
	}
	p := u.Port()
	if p == "" {
		p = defaultPorts[scheme]
	}
	return name, u.RequestURI(), p == strconv.Itoa(port)
}

func siteURL(t *Target, scheme string, port int) string {
	u := scheme + "://" + t.Host
	if p := strconv.Itoa(port); p != defaultPorts[scheme] {
		u += ":" + p
	}
	return u
}

var defaultPorts = map[string]string{"http": "80", "https": "443"}

func sameOriginPath(host, scheme string, port int, base, location string) (string, bool) {
	b, err := url.Parse(scheme + "://" + net.JoinHostPort(host, strconv.Itoa(port)) + base)
	if err != nil || location == "" {
		return "", false
	}
	u, err := b.Parse(location)
	if err != nil || u.Scheme != scheme || !strings.EqualFold(u.Hostname(), host) {
		return "", false
	}
	p := u.Port()
	if p == "" {
		p = defaultPorts[scheme]
	}
	return u.RequestURI(), p == strconv.Itoa(port)
}

func fetchPath(ctx context.Context, t *Target, scheme string, port int, path string) (*httpResult, error) {
	addr := net.JoinHostPort(t.PrimaryAddr().String(), strconv.Itoa(port))
	serverName := t.Host
	if t.IsIP() {
		serverName = ""
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 6 * time.Second}).DialContext(ctx, "tcp", addr)
		},
		// Certificates are judged by the SSL card; here we want the response.
		TLSClientConfig:        &tls.Config{ServerName: serverName, InsecureSkipVerify: true, MinVersion: tls.VersionTLS10},
		TLSHandshakeTimeout:    8 * time.Second,
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 64 << 10,
	}
	client := &http.Client{
		Transport:     tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	host := t.Host
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if !(scheme == "http" && port == 80) && !(scheme == "https" && port == 443) {
		host += ":" + strconv.Itoa(port)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+host+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; security-dashboard)")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxProbeBody))
	return &httpResult{Status: resp.StatusCode, Header: resp.Header, Body: string(body)}, nil
}

// ======================================================
// SECURITY HEADERS
// ======================================================

type headerCheck struct {
	Name    string `json:"name"`
	Present bool   `json:"present"`
}

func checkHeaders(h http.Header, https bool) []headerCheck {
	csp := h.Get("Content-Security-Policy")
	checks := []headerCheck{
		{"Content-Security-Policy", csp != ""},
		{"X-Content-Type-Options", strings.EqualFold(h.Get("X-Content-Type-Options"), "nosniff")},
		{"Clickjacking protection", h.Get("X-Frame-Options") != "" || strings.Contains(csp, "frame-ancestors")},
		{"Referrer-Policy", h.Get("Referrer-Policy") != ""},
		{"Permissions-Policy", h.Get("Permissions-Policy") != ""},
	}
	if https { // browsers ignore HSTS received over plain HTTP
		checks = append([]headerCheck{{"Strict-Transport-Security", h.Get("Strict-Transport-Security") != ""}}, checks...)
	}
	return checks
}

var titleRe = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

func pageTitle(body string) string {
	m := titleRe.FindStringSubmatch(body)
	if m == nil {
		return ""
	}
	r := []rune(strings.Join(strings.Fields(html.UnescapeString(m[1])), " "))
	if len(r) > 120 {
		r = append(r[:120], '…')
	}
	return string(r)
}

// LookupHTTP reports how the site answers on the standard web ports.
func LookupHTTP(c *fiber.Ctx) error {
	t, err := parseTarget(c)
	if t == nil {
		return err
	}
	ctx, cancel := context.WithTimeout(c.UserContext(), 12*time.Second)
	defer cancel()

	plainCh := make(chan *httpResult, 1)
	go func() {
		r, err := fetchHTTP(ctx, t, "http", 80)
		if err == nil {
			r, _ = followSite(ctx, t, "http", 80, r)
		}
		plainCh <- r
	}()
	page, err := fetchPage(ctx, t, "https", 443)
	site := t
	if err == nil {
		page, site = followSite(ctx, t, "https", 443, page)
	}
	plain := <-plainCh

	redirects := false
	if plain != nil {
		redirects = plain.Status >= 300 && plain.Status < 400 &&
			strings.HasPrefix(strings.ToLower(plain.Header.Get("Location")), "https://")
	}
	https := page != nil
	if page == nil {
		page = plain
	}
	if page == nil {
		return c.JSON(fiber.Map{"active": false})
	}

	analyzed := ""
	if site.Host != t.Host {
		analyzed = siteURL(site, "https", 443)
	}
	cdn := ""
	if isCloudflare(t.PrimaryAddr()) {
		cdn = "Cloudflare"
	}
	return c.JSON(fiber.Map{
		"active":         true,
		"page":           analyzed,
		"https":          https,
		"http_open":      plain != nil,
		"https_redirect": redirects,
		"status":         page.Status,
		"title":          pageTitle(page.Body),
		"server":         page.Header.Get("Server"),
		"cdn":            cdn,
		"headers":        checkHeaders(page.Header, https),
	})
}
