package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Product is a piece of software whose version was disclosed by the target.
type Product struct {
	Vendor  string `json:"-"`
	Name    string `json:"name"`
	Version string `json:"version"`
	Client  bool   `json:"client"` // runs in the browser, not on the server
}

type CVE struct {
	ID          string  `json:"id"`
	Score       float64 `json:"score"`
	Severity    string  `json:"severity"`
	Summary     string  `json:"summary"`
	Published   string  `json:"published"`
	KEV         bool    `json:"kev"`         // in CISA's Known Exploited Vulnerabilities
	EPSS        float64 `json:"epss"`        // probability of exploitation in 30 days
	Conditional bool    `json:"conditional"` // also depends on platform or configuration
	FixedIn     string  `json:"fixed_in"`
	// Filled only on an opt-in "deep exploitability" request. Describe the
	// flaw and point to published material; they never probe the target.
	Vector   string   `json:"vector,omitempty"`   // CVSS base vector string
	Exploits []string `json:"exploits,omitempty"` // references NVD tags as Exploit
	Patches  []string `json:"patches,omitempty"`  // references NVD tags as Patch
}

// ======================================================
// NVD MODEL
// ======================================================

type cpeMatch struct {
	Vulnerable   bool   `json:"vulnerable"`
	Criteria     string `json:"criteria"`
	StartInclude string `json:"versionStartIncluding"`
	StartExclude string `json:"versionStartExcluding"`
	EndInclude   string `json:"versionEndIncluding"`
	EndExclude   string `json:"versionEndExcluding"`
}

type nvdConfig struct {
	Operator string `json:"operator"`
	Nodes    []struct {
		Negate   bool       `json:"negate"`
		CPEMatch []cpeMatch `json:"cpeMatch"`
	} `json:"nodes"`
}

type nvdMetric struct {
	Type         string `json:"type"`
	BaseSeverity string `json:"baseSeverity"` // CVSS v2 only
	Data         struct {
		BaseScore    float64 `json:"baseScore"`
		BaseSeverity string  `json:"baseSeverity"`
		VectorString string  `json:"vectorString"`
	} `json:"cvssData"`
}

type nvdCVE struct {
	ID           string `json:"id"`
	Published    string `json:"published"`
	Status       string `json:"vulnStatus"`
	KEVAdded     string `json:"cisaExploitAdd"`
	Descriptions []struct {
		Lang  string `json:"lang"`
		Value string `json:"value"`
	} `json:"descriptions"`
	Metrics struct {
		V40 []nvdMetric `json:"cvssMetricV40"`
		V31 []nvdMetric `json:"cvssMetricV31"`
		V30 []nvdMetric `json:"cvssMetricV30"`
		V2  []nvdMetric `json:"cvssMetricV2"`
	} `json:"metrics"`
	Configurations []nvdConfig `json:"configurations"`
	References     []struct {
		URL  string   `json:"url"`
		Tags []string `json:"tags"`
	} `json:"references"`
}

type nvdResponse struct {
	TotalResults    int `json:"totalResults"`
	Vulnerabilities []struct {
		CVE nvdCVE `json:"cve"`
	} `json:"vulnerabilities"`
}

// ======================================================
// VERSION MATCHING
// ======================================================

var versionTokenRe = regexp.MustCompile(`\d+|[a-z]+`)

func isPreRelease(s string) bool {
	switch s {
	case "rc", "beta", "alpha", "pre", "dev":
		return true
	}
	return false
}

// compareVersions orders versions such as 1.18.0, 8.5p1, 1.0.2k and 2.0rc1.
func compareVersions(a, b string) int {
	ta := versionTokenRe.FindAllString(strings.ToLower(a), -1)
	tb := versionTokenRe.FindAllString(strings.ToLower(b), -1)
	for i := 0; i < len(ta) || i < len(tb); i++ {
		if i >= len(ta) {
			return -compareTail(tb[i:])
		}
		if i >= len(tb) {
			return compareTail(ta[i:])
		}
		na, ea := strconv.Atoi(ta[i])
		nb, eb := strconv.Atoi(tb[i])
		switch {
		case ea == nil && eb == nil:
			if na != nb {
				return sign(na - nb)
			}
		case ea == nil: // number beats letters: 1.0.1 > 1.0rc1
			return 1
		case eb == nil:
			return -1
		case ta[i] != tb[i]:
			return strings.Compare(ta[i], tb[i])
		}
	}
	return 0
}

// compareTail compares the extra tokens of a longer version with nothing:
// "1.0rc1" < "1.0", "1.0.0" == "1.0", "1.0.2k" > "1.0.2".
func compareTail(tail []string) int {
	for _, t := range tail {
		if n, err := strconv.Atoi(t); err == nil {
			if n != 0 {
				return 1
			}
			continue
		}
		if isPreRelease(t) {
			return -1
		}
		return 1
	}
	return 0
}

func sign(n int) int {
	switch {
	case n < 0:
		return -1
	case n > 0:
		return 1
	}
	return 0
}

func startsWithDigit(s string) bool { return s != "" && s[0] >= '0' && s[0] <= '9' }

// matches reports whether the criteria cover this exact product version.
func (m cpeMatch) matches(p Product) bool {
	f := strings.Split(m.Criteria, ":")
	if !m.Vulnerable || len(f) < 7 || f[3] != p.Vendor || f[4] != p.Name {
		return false
	}
	version, update := f[5], f[6]
	if version != "*" {
		if version == "-" || !startsWithDigit(version) {
			return false
		}
		if update != "*" && update != "-" {
			// "8.5" + "p1" describes the build 8.5p1. If the target did not
			// disclose a patch level, a different one cannot be assumed.
			return compareVersions(p.Version, version+update) == 0
		}
		return compareVersions(p.Version, version) == 0
	}
	bounded := false
	for _, b := range []struct {
		bound string
		ok    func(int) bool
	}{
		{m.StartInclude, func(c int) bool { return c >= 0 }},
		{m.StartExclude, func(c int) bool { return c > 0 }},
		{m.EndInclude, func(c int) bool { return c <= 0 }},
		{m.EndExclude, func(c int) bool { return c < 0 }},
	} {
		if b.bound == "" {
			continue
		}
		// e.g. NGINX Plus releases ("r22") are not comparable to 1.18.0
		if !startsWithDigit(b.bound) || !b.ok(compareVersions(p.Version, b.bound)) {
			return false
		}
		bounded = true
	}
	// "All versions" entries say nothing about this one and are mostly noise.
	return bounded
}

// affects returns whether the CVE covers the product version, whether it
// additionally requires another component, and the first fixed version.
func (c nvdCVE) affects(p Product) (hit, conditional bool, fixed string) {
	conditional = true
	for _, cfg := range c.Configurations {
		for _, n := range cfg.Nodes {
			if n.Negate {
				continue
			}
			for _, m := range n.CPEMatch {
				if m.matches(p) {
					hit = true
					if fixed == "" {
						fixed = m.EndExclude
					}
					if !(cfg.Operator == "AND" && len(cfg.Nodes) > 1) {
						conditional = false
					}
				}
			}
		}
	}
	return hit, hit && conditional, fixed
}

func (c nvdCVE) toCVE(conditional bool) CVE {
	out := CVE{ID: c.ID, KEV: c.KEVAdded != "", Severity: "UNKNOWN", Conditional: conditional}
	if len(c.Published) >= 10 {
		out.Published = c.Published[:10]
	}
	for _, d := range c.Descriptions {
		if d.Lang == "en" {
			r := []rune(strings.Join(strings.Fields(d.Value), " "))
			if len(r) > 320 {
				r = append(r[:320], '…')
			}
			out.Summary = string(r)
			break
		}
	}
	for _, list := range [][]nvdMetric{c.Metrics.V31, c.Metrics.V40, c.Metrics.V30, c.Metrics.V2} {
		if len(list) == 0 {
			continue
		}
		m := list[0]
		for _, x := range list {
			if x.Type == "Primary" {
				m = x
				break
			}
		}
		out.Score = m.Data.BaseScore
		out.Vector = m.Data.VectorString
		if out.Severity = m.Data.BaseSeverity; out.Severity == "" {
			out.Severity = m.BaseSeverity
		}
		break
	}
	for _, r := range c.References {
		for _, tag := range r.Tags {
			if tag == "Exploit" && len(out.Exploits) < 4 {
				out.Exploits = append(out.Exploits, r.URL)
			} else if tag == "Patch" && len(out.Patches) < 3 {
				out.Patches = append(out.Patches, r.URL)
			}
		}
	}
	return out
}

// ======================================================
// LOOKUP
// ======================================================

const (
	nvdURL  = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	epssURL = "https://api.first.org/data/v1/epss"
	cveTTL  = 12 * time.Hour
)

type cveEntry struct {
	list []CVE
	at   time.Time
}

type cveStore struct {
	mu    sync.Mutex
	cache map[string]cveEntry

	gate chan struct{} // one NVD request at a time
	sent []time.Time   // recent request times, guarded by gate
}

// NVD files the same software under more than one vendor.
var extraVendors = map[string][]string{
	"vsftpd_project:vsftpd": {"beasts"},
	"proftpd:proftpd":       {"proftpd_project"},
}

var cves = &cveStore{cache: map[string]cveEntry{}, gate: make(chan struct{}, 1)}

// Lookup returns the known CVEs for an exact product version, worst first.
func (s *cveStore) Lookup(ctx context.Context, p Product) ([]CVE, error) {
	key := p.Vendor + ":" + p.Name + ":" + p.Version
	s.mu.Lock()
	e, ok := s.cache[key]
	s.mu.Unlock()
	if ok && time.Since(e.at) < cveTTL {
		return e.list, nil
	}

	// Ask for the whole product: NVD's own version search silently omits
	// CVEs whose range has no lower bound (e.g. "before 2.4.52").
	list, seen := []CVE{}, map[string]bool{}
	for _, vendor := range append([]string{p.Vendor}, extraVendors[p.Vendor+":"+p.Name]...) {
		q := p
		q.Vendor = vendor
		raw, err := s.queryNVD(ctx, q.Vendor+":"+q.Name)
		if err != nil {
			return nil, err
		}
		for _, v := range raw.Vulnerabilities {
			if v.CVE.Status == "Rejected" || seen[v.CVE.ID] {
				continue
			}
			if hit, cond, fixed := v.CVE.affects(q); hit {
				seen[v.CVE.ID] = true
				item := v.CVE.toCVE(cond)
				item.FixedIn = fixed
				list = append(list, item)
			}
		}
	}
	addEPSS(ctx, list)
	sort.SliceStable(list, func(i, j int) bool {
		a, b := list[i], list[j]
		if a.KEV != b.KEV {
			return a.KEV
		}
		if a.Conditional != b.Conditional {
			return !a.Conditional
		}
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		return a.EPSS > b.EPSS
	})

	s.mu.Lock()
	if len(s.cache) >= 500 {
		s.cache = map[string]cveEntry{}
	}
	s.cache[key] = cveEntry{list, time.Now()}
	s.mu.Unlock()
	return list, nil
}

func (s *cveStore) queryNVD(ctx context.Context, cpe string) (*nvdResponse, error) {
	select {
	case s.gate <- struct{}{}:
		defer func() { <-s.gate }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	// Public limit is 5 requests in a rolling 30s window; 50 with a key.
	apiKey, limit := os.Getenv("NVD_API_KEY"), 5
	if apiKey != "" {
		limit = 50
	}
	if len(s.sent) >= limit {
		if wait := 31*time.Second - time.Since(s.sent[len(s.sent)-limit]); wait > 0 {
			select {
			case <-time.After(wait):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		s.sent = s.sent[len(s.sent)-limit+1:]
	}
	s.sent = append(s.sent, time.Now())

	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	var out nvdResponse
	hdr := http.Header{}
	if apiKey != "" {
		hdr.Set("apiKey", apiKey)
	}
	q := url.Values{"virtualMatchString": {"cpe:2.3:a:" + cpe}}
	if err := getJSON(ctx, nvdURL+"?"+q.Encode(), hdr, 40<<20, &out); err != nil {
		return nil, err
	}
	if out.TotalResults > len(out.Vulnerabilities) {
		return nil, fmt.Errorf("nvd: %s has %d results, more than one page", cpe, out.TotalResults)
	}
	return &out, nil
}

// addEPSS is best effort: a missing score only hides that column.
func addEPSS(ctx context.Context, list []CVE) {
	idx := map[string]int{}
	ids := []string{}
	for i, c := range list {
		idx[c.ID] = i
		ids = append(ids, c.ID)
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	for len(ids) > 0 {
		n := min(len(ids), 80)
		var r struct {
			Data []struct {
				CVE  string `json:"cve"`
				EPSS string `json:"epss"`
			} `json:"data"`
		}
		if getJSON(ctx, epssURL+"?cve="+strings.Join(ids[:n], ","), nil, 1<<20, &r) != nil {
			return
		}
		for _, d := range r.Data {
			if i, ok := idx[d.CVE]; ok {
				list[i].EPSS, _ = strconv.ParseFloat(d.EPSS, 64)
			}
		}
		ids = ids[n:]
	}
}

func getJSON(ctx context.Context, u string, hdr http.Header, limit int64, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	for k, v := range hdr {
		req.Header[k] = v
	}
	resp, err := http.DefaultClient.Do(req) // the deadline comes from ctx
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: HTTP %d", req.URL.Host, resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, limit)).Decode(out)
}
