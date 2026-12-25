package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Linux distributions fix flaws without changing the upstream version. When a
// service discloses its package revision, OSV tells which CVEs that exact
// package still has.

const osvURL = "https://api.osv.dev/v1/query"

type distroPackage struct {
	Ecosystem string // OSV name, e.g. "Ubuntu:22.04:LTS"
	Name      string // source package
	Version   string // with epoch
}

func (p distroPackage) label() string {
	eco := strings.TrimSuffix(strings.Replace(p.Ecosystem, "Ubuntu:Pro:", "Ubuntu:", 1), ":LTS")
	return strings.Replace(eco, ":", " ", 1) + ", " + p.Name + " " + p.Version
}

var (
	sshPackageRe     = regexp.MustCompile(`OpenSSH_(\d[\w.]*) (Ubuntu|Debian)-(\d[\w.+~]*)`)
	mysqlPackageRe   = regexp.MustCompile(`^(\d+\.\d+)(\.\d+)-(0ubuntu0\.(\d\d\.04)\.[\w.+~]*)`)
	mariadbPackageRe = regexp.MustCompile(`(\d+\.\d+)(\.\d+)-MariaDB-(?:\d:[\d.]+\+maria~)?(\d+(?:ubuntu0\.(\d\d\.04)\.|\+deb(\d+)u)[\w.+~]*)`)
	phpPackageRe     = regexp.MustCompile(`PHP/(\d+\.\d+)(\.\d+)-(\d+(?:ubuntu|\+deb(\d+)u)[\w.+~]*)`)
	debianReleaseRe  = regexp.MustCompile(`deb(\d+)u`)
)

// Releases told apart by the upstream version they ship.
var (
	ubuntuSSH = map[string]string{"7.2p2": "16.04", "7.6p1": "18.04", "8.2p1": "20.04", "8.9p1": "22.04", "9.6p1": "24.04"}
	debianSSH = map[string]string{"7.9p1": "10", "8.4p1": "11", "9.2p1": "12", "10.0p1": "13"}
	ubuntuPHP = map[string]string{"7.0": "16.04", "7.2": "18.04", "7.4": "20.04", "8.1": "22.04", "8.3": "24.04"}
)

// findDistroPackage looks for the package behind a product in what the
// service disclosed: SSH identification, database version, X-Powered-By.
func findDistroPackage(p Product, disclosed []string) (distroPackage, bool) {
	ubuntu := func(release, name, version string) (distroPackage, bool) {
		eco := "Ubuntu:" + release + ":LTS"
		if strings.Contains(version, "esm") {
			eco = "Ubuntu:Pro:" + release + ":LTS"
		}
		return distroPackage{eco, name, version}, release != ""
	}
	debian := func(release, name, version string) (distroPackage, bool) {
		return distroPackage{"Debian:" + release, name, version}, release != ""
	}
	for _, s := range disclosed {
		if strings.Contains(s, "sury") {
			continue // third-party repository, not the distribution
		}
		switch p.Name {
		case "openssh":
			m := sshPackageRe.FindStringSubmatch(s)
			if m == nil {
				continue
			}
			upstream := m[1]
			if upstream == "10.0p2" {
				upstream = "10.0p1" // that release announces itself as p2
			}
			version := "1:" + upstream + "-" + m[3]
			if m[2] == "Ubuntu" {
				return ubuntu(ubuntuSSH[upstream], "openssh", version)
			}
			if d := debianReleaseRe.FindStringSubmatch(m[3]); d != nil {
				return debian(d[1], "openssh", version)
			}
			return debian(debianSSH[upstream], "openssh", version)
		case "mysql":
			if m := mysqlPackageRe.FindStringSubmatch(s); m != nil {
				return ubuntu(m[4], "mysql-"+m[1], m[1]+m[2]+"-"+m[3])
			}
		case "mariadb":
			m := mariadbPackageRe.FindStringSubmatch(s)
			if m == nil {
				continue
			}
			version := "1:" + m[1] + m[2] + "-" + m[3]
			name := "mariadb-" + m[1]
			if n, _ := strconv.Atoi(m[5]); n >= 12 || m[4] >= "24.04" {
				name = "mariadb" // the version left the package name
			}
			if m[4] != "" {
				return ubuntu(m[4], name, version)
			}
			return debian(m[5], name, version)
		case "php":
			m := phpPackageRe.FindStringSubmatch(s)
			if m == nil {
				continue
			}
			version := m[1] + m[2] + "-" + m[3]
			if m[4] != "" {
				return debian(m[4], "php"+m[1], version)
			}
			return ubuntu(ubuntuPHP[m[1]], "php"+m[1], version)
		}
	}
	return distroPackage{}, false
}

// distroStatus is what the distribution knows about one package version. A
// CVE missing from Known was never evaluated there, so nothing can be said.
type distroStatus struct {
	Known    map[string]bool
	Affected map[string]string // CVE -> package version with the fix, or ""
	at       time.Time
}

type distroStore struct {
	mu    sync.Mutex
	cache map[distroPackage]distroStatus
}

var distros = &distroStore{cache: map[distroPackage]distroStatus{}}

func (s *distroStore) Lookup(ctx context.Context, p distroPackage) (distroStatus, error) {
	s.mu.Lock()
	st, ok := s.cache[p]
	s.mu.Unlock()
	if ok && time.Since(st.at) < cveTTL {
		return st, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	all, err := queryOSV(ctx, p, false)
	if err != nil {
		return st, err
	}
	if len(all) == 0 {
		return st, errors.New("osv: no data for " + p.label())
	}
	affected, err := queryOSV(ctx, p, true)
	if err != nil {
		return st, err
	}
	st = distroStatus{Known: map[string]bool{}, Affected: affected, at: time.Now()}
	for id := range all {
		st.Known[id] = true
	}
	s.mu.Lock()
	if len(s.cache) >= 200 {
		s.cache = map[distroPackage]distroStatus{}
	}
	s.cache[p] = st
	s.mu.Unlock()
	return st, nil
}

type osvPage struct {
	Vulns []struct {
		ID       string `json:"id"`
		Affected []struct {
			Package struct {
				Name      string `json:"name"`
				Ecosystem string `json:"ecosystem"`
			} `json:"package"`
			Ranges []struct {
				Events []struct {
					Fixed string `json:"fixed"`
				} `json:"events"`
			} `json:"ranges"`
		} `json:"affected"`
	} `json:"vulns"`
	Next string `json:"next_page_token"`
}

// queryOSV returns the CVEs recorded for a package, or only those that affect
// its version, with the fixed version of each.
func queryOSV(ctx context.Context, p distroPackage, thisVersion bool) (map[string]string, error) {
	out := map[string]string{}
	q := map[string]any{"package": map[string]string{"name": p.Name, "ecosystem": p.Ecosystem}}
	if thisVersion {
		q["version"] = p.Version
	}
	for range 10 {
		body, _ := json.Marshal(q)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, osvURL, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return nil, err
		}
		var page osvPage
		if resp.StatusCode != http.StatusOK {
			err = fmt.Errorf("osv: HTTP %d", resp.StatusCode)
		} else {
			err = json.NewDecoder(io.LimitReader(resp.Body, 40<<20)).Decode(&page)
		}
		resp.Body.Close()
		if err != nil {
			return nil, err
		}
		page.collect(p, out)
		if page.Next == "" {
			return out, nil
		}
		q["page_token"] = page.Next
	}
	return nil, errors.New("osv: too many pages")
}

func (page *osvPage) collect(p distroPackage, out map[string]string) {
	for _, v := range page.Vulns {
		// UBUNTU-CVE-..., DEBIAN-CVE-... Advisories (USN, DSA) repeat them.
		i := strings.Index(v.ID, "CVE-")
		if i < 0 {
			continue
		}
		fixed := ""
		for _, a := range v.Affected {
			if a.Package.Name != p.Name || a.Package.Ecosystem != p.Ecosystem {
				continue
			}
			for _, r := range a.Ranges {
				for _, e := range r.Events {
					if e.Fixed != "" {
						fixed = e.Fixed
					}
				}
			}
		}
		out[v.ID[i:]] = fixed
	}
}
