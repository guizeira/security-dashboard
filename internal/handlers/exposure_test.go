package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

func TestServiceExposure(t *testing.T) {
	for _, c := range []struct {
		port             int
		service, product string
		want             string // key in exposures, "" for none
	}{
		{3306, "mysql", "MySQL 5.7", "database"},
		{33060, "mysql", "MySQL 5.7", "database"}, // unusual port
		{3306, "ssh", "OpenSSH 8.0", ""},          // another service on a database port
		{3306, "mysql?", "", "database"},          // guess from the port
		{3306, "tcpwrapped", "", ""},
		{8080, "http", "nginx 1.18.0", ""},
		{9200, "http", "nginx 1.18.0", ""},
		{9200, "http", "Elasticsearch REST API 7.1", "elasticsearch"},
		{8080, "http", "Elasticsearch REST API 7.1", "elasticsearch"},
		{15672, "http", "Cowboy httpd", "rabbitmq"},
		{7474, "http", "Jetty 9.4", "database"}, // Neo4j
		{7777, "http", "", ""},
		{6443, "ssl/http", "Golang net/http server", "kubernetes"},
		{6443, "ssl/unknown", "", "kubernetes"},
		{3389, "http", "", ""}, // RDP is not spoken over HTTP
		{389, "ldap", "OpenLDAP", "ldap"},
		{636, "ssl/ldap", "OpenLDAP", ""},
		{445, "netbios-ssn", "Samba smbd 4.6.2", "smb"},
		{22, "ssh", "", ""},
	} {
		got, ok := serviceExposure(c.port, c.service, c.product)
		if ok != (c.want != "") || got != exposures[c.want] {
			t.Errorf("%d %s %q: got %q, want %q", c.port, c.service, c.product, got.Message, c.want)
		}
	}
}

func TestExposureKeys(t *testing.T) {
	keys := append([]string{}, httpExposures...)
	for p, k := range exposedPorts {
		keys = append(keys, k)
		if _, ok := scannablePort(strconv.Itoa(p)); !ok {
			t.Errorf("port %d has a risk but is not scanned", p)
		}
	}
	for _, k := range exposedServices {
		keys = append(keys, k)
	}
	for _, p := range exposedProducts {
		keys = append(keys, p.exposure)
	}
	for _, k := range keys {
		if exposures[k].Message == "" {
			t.Errorf("unknown exposure %q", k)
		}
	}
}

func TestSiteRedirect(t *testing.T) {
	for _, c := range []struct {
		location string
		port     int
		want     string
	}{
		{"https://www.example.com/a?b=1", 443, "www.example.com/a?b=1"},
		{"https://www.example.com:8443/", 8443, "www.example.com/"},
		{"https://www.example.com/", 8443, ""}, // another port
		{"http://www.example.com/", 443, ""},   // downgrade
		{"https://example.com/x", 443, ""},     // same origin, handled by fetchPage
		{"https://notexample.com/", 443, ""},
		{"https://169.254.169.254/", 443, ""},
		{"/login", 443, ""},
	} {
		name, path, ok := siteRedirect("example.com", "https", c.port, c.location)
		if got := name + path; ok != (c.want != "") || ok && got != c.want {
			t.Errorf("%s: got %q %v, want %q", c.location, got, ok, c.want)
		}
	}
}

func TestFollowSite(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, port, _ := strings.Cut(r.Host, ":")
		switch {
		case host == "example.com":
			http.Redirect(w, r, "http://www.example.com:"+port+"/", http.StatusMovedPermanently)
		case host == "www.example.com" && r.URL.Path == "/":
			http.Redirect(w, r, "/en/", http.StatusFound)
		case host == "internal.example.com":
			t.Error("internal host was reached")
		default:
			w.Header().Set("X-Frame-Options", "DENY")
		}
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	local := func(host string) *Target {
		return &Target{Host: host, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}}
	}
	resolveSite = func(_ context.Context, host string) (*Target, error) {
		if host == "internal.example.com" {
			return nil, ErrForbiddenTarget
		}
		return local(host), nil
	}
	defer func() { resolveSite = ResolveTarget }()

	first, err := fetchPage(context.Background(), local("example.com"), "http", port)
	if err != nil {
		t.Fatal(err)
	}
	last, site := followSite(context.Background(), local("example.com"), "http", port, first)
	if last.Status != 200 || site.Host != "www.example.com" || last.Header.Get("X-Frame-Options") != "DENY" {
		t.Errorf("got %d at %s", last.Status, site.Host)
	}

	bad := &httpResult{Status: 302, Header: http.Header{"Location": {"http://internal.example.com:" + u.Port() + "/"}}}
	if r, site := followSite(context.Background(), local("example.com"), "http", port, bad); r != bad || site.Host != "example.com" {
		t.Error("followed a redirect to a forbidden address")
	}
}

func TestConnectable(t *testing.T) {
	srv := httptest.NewServer(nil)
	u, _ := url.Parse(srv.URL)
	target := &Target{Host: "127.0.0.1", Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}}
	if got := connectable(context.Background(), target, []string{"1", u.Port()}); len(got) != 1 || got[0] != u.Port() {
		t.Errorf("got %v", got)
	}
	srv.Close()
	if got := connectable(context.Background(), target, []string{u.Port()}); len(got) != 0 {
		t.Errorf("closed port: got %v", got)
	}
}
