package handlers

import (
	"bufio"
	"context"
	"io"
	"net"
	"strings"
	"time"
)

// Redis check: a single read-only PING tells whether the datastore answers
// commands without authentication. No key is read, written or deleted.

type redisInfo struct {
	NoAuth  bool
	Version string
}

func probeRedis(ctx context.Context, t *Target, port int) (*redisInfo, error) {
	d := net.Dialer{Timeout: 6 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", addrPort(t, port))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	br := bufio.NewReader(conn)

	if _, err := io.WriteString(conn, "PING\r\n"); err != nil {
		return nil, err
	}
	line, err := readLine(br)
	if err != nil {
		return nil, err
	}
	info := &redisInfo{}
	switch {
	case strings.HasPrefix(line, "+PONG"), strings.HasPrefix(line, "+OK"):
		info.NoAuth = true
	default:
		// -NOAUTH Authentication required. (or -ERR ... unknown command for a
		// non-Redis service): authentication is in the way, nothing to report.
		return info, nil
	}
	// Only when it already answered unauthenticated: read the version to match
	// CVEs. INFO is read-only.
	if _, err := io.WriteString(conn, "INFO server\r\n"); err == nil {
		for _, l := range readBulk(br) {
			if v, ok := strings.CutPrefix(strings.TrimSpace(l), "redis_version:"); ok {
				info.Version = v
			}
		}
	}
	_, _ = io.WriteString(conn, "QUIT\r\n")
	return info, nil
}

func (r *redisInfo) checks() []reportCheck {
	return []reportCheck{{"Authentication", !r.NoAuth, pick(r.NoAuth, "None", "Required")}}
}

func (r *redisInfo) findings() []Finding {
	if !r.NoAuth {
		return nil
	}
	return []Finding{observed("critical", "Redis reachable without authentication",
		"The datastore answered a command with no password, so anyone who reaches this port can read, change or delete every key, and often run commands on the host.",
		"Set requirepass (or ACLs), keep protected-mode on, and allow only trusted addresses by firewall.")}
}
