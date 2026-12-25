package handlers

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
)

func TestFindDistroPackage(t *testing.T) {
	for _, c := range []struct{ product, disclosed, want string }{
		{"openssh", "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10", "Ubuntu:22.04:LTS openssh 1:8.9p1-3ubuntu0.10"},
		{"openssh", "SSH-2.0-OpenSSH_7.6p1 Ubuntu-4ubuntu0.7+esm3", "Ubuntu:Pro:18.04:LTS openssh 1:7.6p1-4ubuntu0.7+esm3"},
		{"openssh", "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3", "Debian:12 openssh 1:9.2p1-2+deb12u3"},
		{"openssh", "SSH-2.0-OpenSSH_10.0p2 Debian-7", "Debian:13 openssh 1:10.0p1-7"},
		{"openssh", "SSH-2.0-OpenSSH_9.9", ""},
		{"openssh", "SSH-2.0-OpenSSH_9.7p1 Ubuntu-7ubuntu4", ""}, // not a known release
		{"mysql", "8.0.39-0ubuntu0.22.04.1", "Ubuntu:22.04:LTS mysql-8.0 8.0.39-0ubuntu0.22.04.1"},
		{"mysql", "5.7.33-0ubuntu0.18.04.1-log", "Ubuntu:18.04:LTS mysql-5.7 5.7.33-0ubuntu0.18.04.1"},
		{"mysql", "8.0.36", ""},
		{"mariadb", "5.5.5-10.6.18-MariaDB-0ubuntu0.22.04.1", "Ubuntu:22.04:LTS mariadb-10.6 1:10.6.18-0ubuntu0.22.04.1"},
		{"mariadb", "10.11.6-MariaDB-0+deb12u1", "Debian:12 mariadb 1:10.11.6-0+deb12u1"},
		{"mariadb", "5.5.5-10.5.23-MariaDB-0+deb11u1", "Debian:11 mariadb-10.5 1:10.5.23-0+deb11u1"},
		{"php", "PHP/7.4.3-4ubuntu2.24", "Ubuntu:20.04:LTS php7.4 7.4.3-4ubuntu2.24"},
		{"php", "PHP/8.1.2-1+ubuntu22.04.1+deb.sury.org+1", ""},
		{"nginx", "nginx/1.18.0 (Ubuntu)", ""},
	} {
		p, ok := findDistroPackage(Product{Name: c.product}, []string{"", c.disclosed})
		got := ""
		if ok {
			got = p.Ecosystem + " " + p.Name + " " + p.Version
		}
		if got != c.want {
			t.Errorf("%s: got %q, want %q", c.disclosed, got, c.want)
		}
	}
}

func TestBuildSuffixes(t *testing.T) {
	for in, want := range map[string]string{
		"7.4.3-4ubuntu2.24": "7.4.3", "5.7.33-0ubuntu0.18.04.1-log": "5.7.33", "8.1.2-1+ubuntu22.04.1+deb.sury.org+1": "8.1.2",
		"10.6.18-MariaDB-cll-lve": "10.6.18", "5.7.33-log": "5.7.33", "8.0.36": "8.0.36", "2.0-rc1": "2.0-rc1", "8.9p1": "8.9p1",
	} {
		if p, ok := newProduct("v", "p", in); !ok || p.Version != want {
			t.Errorf("%s: %+v %v", in, p, ok)
		}
	}
	if p, _ := productFromDB("mysql", "5.5.5-10.6.18-MariaDB-0ubuntu0.22.04.1"); p.Name != "mariadb" || p.Version != "10.6.18" {
		t.Errorf("mariadb: %+v", p)
	}
	if p, _ := productFromDB("mysql", "8.0.39-0ubuntu0.22.04.1"); p.Vendor != "oracle" || p.Version != "8.0.39" {
		t.Errorf("mysql: %+v", p)
	}
}

func TestOSVCollect(t *testing.T) {
	var page osvPage
	err := json.Unmarshal([]byte(`{"vulns":[
		{"id":"UBUNTU-CVE-2024-1","affected":[
			{"package":{"name":"openssh","ecosystem":"Ubuntu:20.04:LTS"},"ranges":[{"events":[{"introduced":"0"},{"fixed":"1:8.2"}]}]},
			{"package":{"name":"openssh","ecosystem":"Ubuntu:22.04:LTS"},"ranges":[{"events":[{"introduced":"0"},{"fixed":"1:8.9"}]}]}]},
		{"id":"UBUNTU-CVE-2024-2","affected":[{"package":{"name":"openssh","ecosystem":"Ubuntu:22.04:LTS"},"ranges":[{"events":[{"introduced":"0"}]}]}]},
		{"id":"USN-1-1"}]}`), &page)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	page.collect(distroPackage{"Ubuntu:22.04:LTS", "openssh", "x"}, out)
	if fix, ok := out["CVE-2024-2"]; len(out) != 2 || out["CVE-2024-1"] != "1:8.9" || !ok || fix != "" {
		t.Errorf("%v", out)
	}
}

func TestPackageFindings(t *testing.T) {
	r := productReport{Product: Product{Name: "openssh", Version: "8.9p1"}, Total: 2, Package: "x", Distro: true,
		CVEs: []CVE{{Severity: "CRITICAL"}, {Severity: "HIGH", FixedIn: "1:8.9p1-9"}}}
	if f := productFindings(r); f[0].Severity != "high" || !strings.HasPrefix(f[0].Detail, "1 fixed by") {
		t.Errorf("%+v", f)
	}
	r.CVEs = r.CVEs[:1]
	if f := productFindings(r); f[0].Severity != "low" {
		t.Errorf("no fix available: %+v", f)
	}
}

func TestAddresses(t *testing.T) {
	addrs := []netip.Addr{}
	for _, s := range []string{"8.8.4.4", "8.8.8.8", "2001:4860:4860::8888"} {
		addrs = append(addrs, netip.MustParseAddr(s))
	}
	target := &Target{Host: "x.com", Addrs: addrs}
	if got := target.at(addrs[2]).PrimaryAddr(); got != addrs[2] || target.PrimaryAddr() != addrs[0] {
		t.Errorf("at: %v", got)
	}
	if got := target.at(netip.MustParseAddr("1.1.1.1")).PrimaryAddr(); got != addrs[0] {
		t.Errorf("foreign address accepted: %v", got)
	}
	scan, skipped := scannableAddrs(target, false)
	if len(scan) != 1 || len(skipped) != 1 || !skipped[0].Is6() {
		t.Errorf("%v %v", scan, skipped)
	}
	if scan, _ = scannableAddrs(target, true); len(scan) != 2 {
		t.Errorf("%v", scan)
	}
}
