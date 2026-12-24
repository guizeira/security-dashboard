package handlers

import (
	"bytes"
	"encoding/binary"
	"net/http"
	"strings"
	"testing"
	"time"
)

func kexInit(lists ...string) []byte {
	p := append([]byte{20}, make([]byte, 16)...)
	for i := 0; i < 10; i++ {
		s := ""
		if i < len(lists) {
			s = lists[i]
		}
		p = binary.BigEndian.AppendUint32(p, uint32(len(s)))
		p = append(p, s...)
	}
	p = append(p, 0, 0, 0, 0, 0)
	const pad = 4
	out := []byte("notice\r\nSSH-2.0-OpenSSH_8.9p1\r\n")
	out = binary.BigEndian.AppendUint32(out, uint32(len(p)+pad+1))
	out = append(out, pad)
	return append(append(out, p...), make([]byte, pad)...)
}

func TestSSH(t *testing.T) {
	const chacha = "chacha20-poly1305@openssh.com"
	for _, c := range []struct {
		kex, cipher, mac string
		terrapin         bool
	}{
		{"curve25519-sha256", chacha, "hmac-sha2-256", true},
		{"curve25519-sha256,kex-strict-s-v00@openssh.com", chacha, "hmac-sha2-256", false},
		{"curve25519-sha256", "aes256-cbc", "hmac-sha2-256-etm@openssh.com", true},
		{"curve25519-sha256", "aes256-gcm@openssh.com", "hmac-sha2-256-etm@openssh.com", false},
	} {
		a, err := readKexInit(bytes.NewReader(kexInit(c.kex, "ssh-ed25519", c.cipher, c.cipher, c.mac, c.mac)))
		if err != nil {
			t.Fatal(err)
		}
		if a.terrapin() != c.terrapin {
			t.Errorf("%+v: terrapin=%v", c, a.terrapin())
		}
	}
	a, _ := readKexInit(bytes.NewReader(kexInit("diffie-hellman-group14-sha1", "ssh-rsa,rsa-sha2-512", "", "aes128-ctr,3des-cbc", "", "hmac-md5")))
	if got := len(a.weak()); got != 4 {
		t.Errorf("weak: %v", a.weak())
	}
	// Truncated or hostile input must fail, not panic.
	full := kexInit("a", "b", "c", "d", "e", "f")
	for i := range full {
		_, _ = readKexInit(bytes.NewReader(full[:i]))
	}
	huge := append([]byte("SSH-2.0-x\n"), 0, 0, 0, 60, 4, 20)
	huge = append(append(huge, make([]byte, 16)...), bytes.Repeat([]byte{0xff}, 60)...)
	if _, err := readKexInit(bytes.NewReader(huge)); err == nil {
		t.Error("oversized name-list accepted")
	}
}

func TestLifecycle(t *testing.T) {
	now := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	cycles := []eolCycle{{"1.18", "1.18.0", "2021-04-20"}, {"1.1", "1.1.19", true}, {"3", "3.8.0", false}, {"8.5", "8.5.14", "2029-12-31"}}
	if l := findLifecycle(cycles, "1.18.0", now); l == nil || !l.EOL || l.Since != "2021-04-20" {
		t.Errorf("1.18.0: %+v", l)
	}
	if l := findLifecycle(cycles, "3.3.1", now); l == nil || l.EOL || l.Latest != "3.8.0" {
		t.Errorf("3.3.1: %+v", l)
	}
	if l := findLifecycle(cycles, "8.5.1", now); l == nil || l.EOL {
		t.Errorf("8.5.1: %+v", l)
	}
	if l := findLifecycle(cycles, "1.19.0", now); l != nil {
		t.Errorf("1.19.0 matched %+v", l)
	}
}

func TestWeakCSP(t *testing.T) {
	for csp, want := range map[string]bool{
		"":                                       false,
		"default-src 'self'":                     false,
		"script-src 'unsafe-inline'":             true,
		"default-src * 'unsafe-inline'":          true,
		"script-src 'unsafe-inline' 'nonce-abc'": false,
		"script-src 'self'; style-src 'self' 'unsafe-inline'": false,
		"default-src 'unsafe-inline'; script-src 'self'":      false,
	} {
		if weakCSP(csp) != want {
			t.Errorf("%q: want %v", csp, want)
		}
	}
}

func TestLibraries(t *testing.T) {
	for src, want := range map[string]string{
		"https://code.jquery.com/jquery-3.3.1.min.js":                           "jquery 3.3.1",
		"https://cdnjs.cloudflare.com/ajax/libs/jquery/1.12.4/jquery.min.js":    "jquery 1.12.4",
		"https://cdn.jsdelivr.net/npm/bootstrap@4.1.0/dist/js/bootstrap.min.js": "bootstrap 4.1.0",
		"https://ajax.googleapis.com/ajax/libs/angularjs/1.6.9/angular.min.js":  "angularjs 1.6.9",
		"https://cdnjs.cloudflare.com/ajax/libs/moment.js/2.18.1/moment.min.js": "moment 2.18.1",
		"/wp-includes/js/jquery/jquery.min.js?ver=3.7.1":                        "jquery 3.7.1",
		"/js/jquery-ui-1.12.1.min.js":                                           "",
		"/wp-includes/js/jquery/jquery-migrate.min.js?ver=3.4.1":                "",
		"/wp-content/themes/x/bootstrap.min.js?ver=6.4.2":                       "",
		"https://unpkg.com/@angular/core@17.0.0/bundle.js":                      "",
	} {
		got := ""
		if p := productsFromHTTP(&httpResult{Body: `<script defer src="` + src + `"></script>`}); len(p) > 0 {
			got = displayName(p[0])
			if !p[0].Client {
				t.Errorf("%s not marked as client library", src)
			}
		}
		if got != want {
			t.Errorf("%s: got %q, want %q", src, got, want)
		}
	}
}

func TestScriptIssues(t *testing.T) {
	mixed, noSRI := scriptIssues(`<script src="/a.js"></script><script src="http://cdn.x.com/a.js"></script>
		<script src="//static.example.com/b.js"></script><script src='https://cdn.y.com/c.js' integrity="sha384-x"></script>`, "example.com", true)
	if strings.Join(mixed, ",") != "cdn.x.com" || strings.Join(noSRI, ",") != "cdn.x.com" {
		t.Errorf("mixed=%v noSRI=%v", mixed, noSRI)
	}
}

func TestCookies(t *testing.T) {
	h := &httpResult{Header: http.Header{"Set-Cookie": {"sid=1; Path=/", "ok=1; Secure; HttpOnly", "__cf_bm=x"}}}
	f := httpFindings(h, "example.com", true, nil)
	if len(f) != 1 || !strings.Contains(f[0].Detail, "sid (no Secure, HttpOnly)") || strings.Contains(f[0].Detail, "ok") || strings.Contains(f[0].Detail, "__cf") {
		t.Errorf("%+v", f)
	}
}

func TestSameOriginPath(t *testing.T) {
	for loc, want := range map[string]string{
		"/login?x=1": "/login?x=1", "https://example.com/a": "/a", "https://EXAMPLE.com:443/a": "/a",
		"http://example.com/a": "", "https://127.0.0.1/": "", "https://example.com:8443/": "", "//evil.com/": "",
	} {
		got, ok := sameOriginPath("example.com", "https", 443, "/", loc)
		if !ok {
			got = ""
		}
		if got != want {
			t.Errorf("%s: got %q, want %q", loc, got, want)
		}
	}
}

func TestProductFindings(t *testing.T) {
	p := productReport{Product: Product{Name: "http_server", Version: "2.4.49"}, Total: 1,
		CVEs: []CVE{{ID: "CVE-1", Severity: "HIGH", KEV: true}}, Life: &lifecycle{Latest: "2.4.72"}}
	f := productFindings(p)
	if len(f) != 1 || f[0].Severity != "critical" || f[0].Confirmed || f[0].Fix != "Upgrade to 2.4.72." {
		t.Errorf("%+v", f)
	}
	p.CVEs[0].Severity = "MEDIUM"
	if f = productFindings(p); f[0].Severity != "high" {
		t.Errorf("exploited medium: %+v", f)
	}
	p.CVEs[0].Severity = "HIGH"
	p.Distro = true // possibly backported
	if f = productFindings(p); f[0].Severity != "medium" {
		t.Errorf("distro: %+v", f)
	}
}
