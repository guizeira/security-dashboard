package handlers

import (
	"context"
	"testing"
)

func TestProbeRedis(t *testing.T) {
	cases := map[string]struct {
		reply   map[string]string
		noAuth  bool
		version string
		finding bool
	}{
		"open": {map[string]string{
			"PING": "+PONG\r\n",
			"INFO": "$21\r\nredis_version:7.2.4\r\n"},
			true, "7.2.4", true},
		"auth required": {map[string]string{"PING": "-NOAUTH Authentication required.\r\n"},
			false, "", false},
	}
	for name, c := range cases {
		tg, port := scriptServer(t, "", c.reply)
		r, err := probeRedis(context.Background(), tg, port)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if r.NoAuth != c.noAuth || r.Version != c.version {
			t.Errorf("%s: noAuth=%v version=%q, want %v/%q", name, r.NoAuth, r.Version, c.noAuth, c.version)
		}
		if got := len(r.findings()) > 0; got != c.finding {
			t.Errorf("%s: finding=%v want %v", name, got, c.finding)
		}
	}
}
