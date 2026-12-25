package handlers

import (
	"net/http"
	"net/netip"
	"testing"
)

func TestClassifyEdge(t *testing.T) {
	origin := http.Header{"Cf-Cache-Status": {"DYNAMIC"}}
	for _, c := range []struct {
		port, status int
		h            http.Header
		online       bool
	}{
		{8443, 521, nil, false}, // origin refused
		{2053, 522, origin, false},
		{8080, 530, nil, false},
		{443, 200, origin, true},
		{8443, 401, origin, true},
		{443, 526, nil, true},  // origin up, bad certificate
		{8080, 200, nil, true}, // Worker
		{443, 403, nil, true},  // challenge on a standard port
		{2087, 403, nil, false},
		{8080, 301, nil, false}, // "Always Use HTTPS"
	} {
		if got := classifyEdge(c.port, c.status, c.h).Online; got != c.online {
			t.Errorf("port %d status %d: online=%v, want %v", c.port, c.status, got, c.online)
		}
	}
}

func TestIsCloudflare(t *testing.T) {
	for ip, want := range map[string]bool{
		"172.67.189.188": true, "104.21.49.96": true, "2606:4700:3032::ac43:bdbc": true,
		"8.8.8.8": false, "172.15.0.1": false,
	} {
		if got := isCloudflare(netip.MustParseAddr(ip)); got != want {
			t.Errorf("%s: %v", ip, got)
		}
	}
}

func TestCompareVersions(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"1.18.0", "1.9.5", 1}, {"1.18", "1.18.0", 0}, {"8.5p1", "8.5", 1}, {"8.5p1", "8.8", -1},
		{"1.0.2k", "1.0.2", 1}, {"1.0.2k", "1.0.2zg", -1}, {"2.0rc1", "2.0", -1}, {"2.4.49", "2.4.49", 0},
	} {
		if got := compareVersions(c.a, c.b); got != c.want {
			t.Errorf("compare(%s, %s) = %d, want %d", c.a, c.b, got, c.want)
		}
		if got := compareVersions(c.b, c.a); got != -c.want {
			t.Errorf("compare(%s, %s) = %d, want %d", c.b, c.a, got, -c.want)
		}
	}
}

func TestCPEMatch(t *testing.T) {
	p := Product{Vendor: "f5", Name: "nginx", Version: "1.18.0"}
	any := "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*"
	for i, c := range []struct {
		m    cpeMatch
		want bool
	}{
		{cpeMatch{Vulnerable: true, Criteria: any, StartInclude: "0.6.18", EndExclude: "1.20.1"}, true},
		{cpeMatch{Vulnerable: true, Criteria: any, EndExclude: "1.18.0"}, false},
		{cpeMatch{Vulnerable: true, Criteria: any, EndInclude: "1.18.0"}, true},
		{cpeMatch{Vulnerable: true, Criteria: any}, false}, // unbounded
		{cpeMatch{Vulnerable: true, Criteria: any, StartInclude: "r22", EndInclude: "r27"}, false},
		{cpeMatch{Vulnerable: true, Criteria: "cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*"}, true},
		{cpeMatch{Vulnerable: true, Criteria: "cpe:2.3:a:f5:nginx:1.19.0:*:*:*:*:*:*:*"}, false},
		{cpeMatch{Vulnerable: false, Criteria: any, EndInclude: "2.0"}, false},
		{cpeMatch{Vulnerable: true, Criteria: "cpe:2.3:a:f5:njs:*:*:*:*:*:*:*:*", EndInclude: "2.0"}, false},
	} {
		if got := c.m.matches(p); got != c.want {
			t.Errorf("case %d: got %v", i, got)
		}
	}
}

func TestProducts(t *testing.T) {
	if p, ok := productFromCPE("cpe:/a:igor_sysoev:nginx:1.18.0"); !ok || p.Vendor != "f5" {
		t.Errorf("nginx alias: %+v %v", p, ok)
	}
	for _, bad := range []string{"cpe:/o:linux:linux_kernel", "cpe:/a:openbsd:openssh", "cpe:/a:x:y:5.x", "cpe:/a:x&a=b:y:1.0"} {
		if p, ok := productFromCPE(bad); ok {
			t.Errorf("%s accepted as %+v", bad, p)
		}
	}
	got := productsFromHTTP(&httpResult{
		Header: http.Header{"Server": {"Apache/2.4.49 (Unix) OpenSSL/1.1.1k"}, "X-Powered-By": {"PHP/8.1.2"}},
		Body:   `<meta name="generator" content="WordPress 6.4.2" />`,
	})
	if len(got) != 4 {
		t.Errorf("got %+v", got)
	}
}

func TestJoomlaCPE(t *testing.T) {
	got := productsFromHTTP(&httpResult{Body: `<meta name="generator" content="Joomla! 3.9.1" />`})
	if len(got) != 1 || got[0].Name != `joomla\!` {
		t.Errorf("got %+v", got)
	}
}

func TestScannablePort(t *testing.T) {
	for in, want := range map[string]bool{"443": true, "2052": true, "7474": true, "7777": true, "7778": true, "22": true, "4": false, "-p-": false, "0": false, "443,22": false} {
		if _, ok := scannablePort(in); ok != want {
			t.Errorf("%q: %v", in, ok)
		}
	}
}

func TestParseNmapXML(t *testing.T) {
	s, ok := parseNmapXML([]byte(`<nmaprun><host><ports><port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="8.0" extrainfo="protocol 2.0"><cpe>cpe:/a:openbsd:openssh:8.0</cpe></service></port></ports></host></nmaprun>`))
	if !ok || s.Version != "8.0" || len(s.CPEs) != 1 {
		t.Errorf("%+v %v", s, ok)
	}
}
