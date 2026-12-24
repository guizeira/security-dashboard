package handlers

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"time"
)

// Support status from https://endoflife.date. Only the product slug is sent.
var eolSlugs = map[string]string{
	"f5:nginx": "nginx", "apache:http_server": "apache-http-server", "php:php": "php",
	"openssl:openssl": "openssl", "wordpress:wordpress": "wordpress", "drupal:drupal": "drupal",
	`joomla:joomla\!`: "joomla", "oracle:mysql": "mysql", "mariadb:mariadb": "mariadb",
	"postgresql:postgresql": "postgresql", "redis:redis": "redis", "exim:exim": "exim",
	"mongodb:mongodb": "mongodb", "elastic:elasticsearch": "elasticsearch",
	"jquery:jquery": "jquery", "getbootstrap:bootstrap": "bootstrap", "angularjs:angularjs": "angularjs",
}

type eolCycle struct {
	Cycle  string `json:"cycle"`
	Latest string `json:"latest"`
	EOL    any    `json:"eol"` // false, true or "2006-01-02"
}

type lifecycle struct {
	Latest string `json:"latest"` // newest release of the same branch
	EOL    bool   `json:"eol"`
	Since  string `json:"since"`
}

var eolCache = struct {
	sync.Mutex
	m map[string][]eolCycle
	t map[string]time.Time
}{m: map[string][]eolCycle{}, t: map[string]time.Time{}}

// lookupLifecycle is best effort and returns nil when the status is unknown.
func lookupLifecycle(ctx context.Context, p Product) *lifecycle {
	slug, ok := eolSlugs[p.Vendor+":"+p.Name]
	if !ok {
		return nil
	}
	eolCache.Lock()
	cycles, at := eolCache.m[slug], eolCache.t[slug]
	eolCache.Unlock()
	if time.Since(at) > 24*time.Hour {
		ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
		defer cancel()
		var raw []json.RawMessage
		if getJSON(ctx, "https://endoflife.date/api/"+slug+".json", nil, 1<<20, &raw) != nil {
			return nil
		}
		cycles = nil
		for _, r := range raw {
			var c eolCycle
			if json.Unmarshal(r, &c) == nil {
				cycles = append(cycles, c)
			}
		}
		eolCache.Lock()
		eolCache.m[slug], eolCache.t[slug] = cycles, time.Now()
		eolCache.Unlock()
	}
	return findLifecycle(cycles, p.Version, time.Now())
}

func findLifecycle(cycles []eolCycle, version string, now time.Time) *lifecycle {
	var best *eolCycle
	for i, c := range cycles {
		if c.Cycle == "" || !strings.HasPrefix(version, c.Cycle) {
			continue
		}
		if rest := version[len(c.Cycle):]; rest != "" && rest[0] >= '0' && rest[0] <= '9' {
			continue // "1.1" is not the branch of 1.18
		}
		if best == nil || len(c.Cycle) > len(best.Cycle) {
			best = &cycles[i]
		}
	}
	if best == nil {
		return nil
	}
	l := &lifecycle{Latest: best.Latest}
	switch v := best.EOL.(type) {
	case bool:
		l.EOL = v
	case string:
		if d, err := time.Parse("2006-01-02", v); err == nil && d.Before(now) {
			l.EOL, l.Since = true, v
		}
	}
	return l
}
