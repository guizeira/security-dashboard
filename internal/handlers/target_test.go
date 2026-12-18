package handlers

import (
	"context"
	"errors"
	"net/netip"
	"testing"
)

func TestNormalizeTarget(t *testing.T) {
	ok := map[string]string{
		"Example.COM":                    "example.com",
		"https://example.com:8443/a?b=c": "example.com",
		"user@sub.my-site.co.uk":         "sub.my-site.co.uk",
		"example.com.":                   "example.com",
		"8.8.8.8":                        "8.8.8.8",
		"[2606:4700:4700::1111]:443":     "2606:4700:4700::1111",
		"2606:4700:4700::1111":           "2606:4700:4700::1111",
		"xn--bcher-kva.example":          "xn--bcher-kva.example",
		"a1.b2-c3.d4.io":                 "a1.b2-c3.d4.io",
	}
	for in, want := range ok {
		got, err := NormalizeTarget(in)
		if err != nil || got != want {
			t.Errorf("NormalizeTarget(%q) = %q, %v; want %q", in, got, err, want)
		}
	}

	bad := []string{
		"", "   ", "localhost", "-iL /etc/passwd", "--script=http-title",
		"-oN/tmp/x", "foo bar.com", "exa_mple.com", "-example.com",
		"example-.com", "a..b.com", "fe80::1%eth0", "$(id).com", "example.c",
	}
	for _, in := range bad {
		if got, err := NormalizeTarget(in); err == nil {
			t.Errorf("NormalizeTarget(%q) = %q; want error", in, got)
		}
	}
}

func TestIsPublicAddr(t *testing.T) {
	private := []string{
		"127.0.0.1", "10.1.2.3", "172.25.0.2", "192.168.0.1", "169.254.169.254",
		"100.64.0.1", "0.0.0.0", "255.255.255.255", "224.0.0.1", "::1", "fc00::1",
		"fe80::1", "::ffff:127.0.0.1", "64:ff9b::a00:1", "2002:a00:1::1",
	}
	for _, s := range private {
		if IsPublicAddr(netip.MustParseAddr(s)) {
			t.Errorf("%s should not be public", s)
		}
	}
	for _, s := range []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"} {
		if !IsPublicAddr(netip.MustParseAddr(s)) {
			t.Errorf("%s should be public", s)
		}
	}
}

func TestResolveTargetRefusesInternal(t *testing.T) {
	for _, in := range []string{"127.0.0.1", "172.25.0.120", "http://169.254.169.254/latest"} {
		if _, err := ResolveTarget(context.Background(), in); !errors.Is(err, ErrForbiddenTarget) {
			t.Errorf("ResolveTarget(%q) err = %v; want ErrForbiddenTarget", in, err)
		}
	}
}

func TestParsePortLine(t *testing.T) {
	p, ok := parsePortLine("443/tcp open  ssl/http nginx 1.25")
	if !ok || p.Port != "443" || p.Service != "ssl/http" || p.Version != "nginx 1.25" {
		t.Fatalf("got %+v %v", p, ok)
	}
	for _, l := range []string{"Nmap scan report for x", "22/tcp filtered ssh", "PORT STATE SERVICE"} {
		if _, ok := parsePortLine(l); ok {
			t.Errorf("%q should not parse", l)
		}
	}
}

func TestScanSlots(t *testing.T) {
	s := newScanSlots(1)
	if err := s.acquire("a"); err != nil {
		t.Fatal(err)
	}
	if err := s.acquire("a"); err != errClientBusy {
		t.Fatalf("got %v", err)
	}
	if err := s.acquire("b"); err != errServerBusy {
		t.Fatalf("got %v", err)
	}
	s.release("a")
	if err := s.acquire("b"); err != nil {
		t.Fatal(err)
	}
}
