package handlers

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
)

var (
	ErrInvalidTarget   = errors.New("invalid domain or IP")
	ErrForbiddenTarget = errors.New("target resolves to a private or reserved address")
	ErrUnresolvable    = errors.New("could not resolve target")
)

// A DNS label: alphanumeric, may contain inner hyphens, 1-63 chars.
const label = `[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?`

// Hostname with at least two labels and an alphabetic (or punycode) TLD.
var hostnameRe = regexp.MustCompile(`^(?:` + label + `\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$`)

// Ranges that must never be scanned or connected to, on top of what
// netip.Addr already classifies (loopback, private, link-local, multicast...).
var reservedPrefixes = mustPrefixes(
	"0.0.0.0/8",       // "this" network
	"100.64.0.0/10",   // carrier-grade NAT
	"192.0.0.0/24",    // IETF protocol assignments
	"192.0.2.0/24",    // TEST-NET-1
	"198.18.0.0/15",   // benchmarking
	"198.51.100.0/24", // TEST-NET-2
	"203.0.113.0/24",  // TEST-NET-3
	"240.0.0.0/4",     // reserved + broadcast
	"64:ff9b::/96",    // NAT64 (can map to internal IPv4)
	"64:ff9b:1::/48",  // local-use NAT64
	"2001:db8::/32",   // documentation
	"2002::/16",       // 6to4 (can embed internal IPv4)
)

func mustPrefixes(cidrs ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(cidrs))
	for i, c := range cidrs {
		out[i] = netip.MustParsePrefix(c)
	}
	return out
}

// NormalizeTarget turns user input such as "https://Example.com:8443/path"
// into a bare lowercase hostname or IP literal, and rejects anything else.
// The result can never start with "-", so it is safe as a command argument.
func NormalizeTarget(raw string) (string, error) {
	t := strings.ToLower(strings.TrimSpace(raw))
	if i := strings.Index(t, "://"); i >= 0 {
		t = t[i+3:]
	}
	if i := strings.IndexAny(t, "/?#"); i >= 0 {
		t = t[:i]
	}
	if i := strings.LastIndexByte(t, '@'); i >= 0 {
		t = t[i+1:]
	}

	// Bracketed IPv6 with optional port: [::1]:443
	if strings.HasPrefix(t, "[") {
		end := strings.IndexByte(t, ']')
		if end < 0 {
			return "", ErrInvalidTarget
		}
		t = t[1:end]
	} else if strings.Count(t, ":") == 1 {
		t = t[:strings.IndexByte(t, ':')] // host:port
	}
	t = strings.TrimSuffix(t, ".")

	if t == "" || len(t) > 253 {
		return "", ErrInvalidTarget
	}
	if addr, err := netip.ParseAddr(t); err == nil {
		if addr.Zone() != "" {
			return "", ErrInvalidTarget
		}
		return addr.Unmap().String(), nil
	}
	if !hostnameRe.MatchString(t) {
		return "", ErrInvalidTarget
	}
	return t, nil
}

// IsPublicAddr reports whether addr is a globally routable unicast address.
func IsPublicAddr(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsValid() ||
		addr.IsUnspecified() ||
		addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsInterfaceLocalMulticast() ||
		addr.IsMulticast() {
		return false
	}
	for _, p := range reservedPrefixes {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

// Target is a validated host plus the public addresses it resolved to.
type Target struct {
	Host  string       // normalized hostname or IP literal
	Addrs []netip.Addr // all public; never empty
	pin   netip.Addr   // set by at
}

// at returns the target seen through one of its own addresses.
func (t *Target) at(a netip.Addr) *Target {
	c := *t
	if slices.Contains(t.Addrs, a) {
		c.pin = a
	}
	return &c
}

// otherAddrs returns the addresses besides the primary one.
func (t *Target) otherAddrs() []netip.Addr {
	out := []netip.Addr{}
	for _, a := range t.Addrs {
		if a != t.PrimaryAddr() {
			out = append(out, a)
		}
	}
	return out
}

// hasIPv6 reports whether this machine has a route to the IPv6 internet.
// Connecting a UDP socket only consults the routing table.
func hasIPv6() bool {
	conn, err := net.Dial("udp6", "[2606:4700:4700::1111]:53")
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// IsIP reports whether the user supplied an IP literal instead of a name.
func (t *Target) IsIP() bool {
	_, err := netip.ParseAddr(t.Host)
	return err == nil
}

var resolver = &net.Resolver{}

// ResolveTarget validates input and resolves it. If any resolved address is
// internal the whole target is refused, so a hostname that mixes public and
// private records cannot be used to reach the internal network.
func ResolveTarget(ctx context.Context, raw string) (*Target, error) {
	host, err := NormalizeTarget(raw)
	if err != nil {
		return nil, err
	}

	var addrs []netip.Addr
	if addr, err := netip.ParseAddr(host); err == nil {
		addrs = []netip.Addr{addr}
	} else {
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		ips, err := resolver.LookupNetIP(ctx, "ip", host)
		if err != nil || len(ips) == 0 {
			return nil, ErrUnresolvable
		}
		addrs = ips
	}

	seen := make(map[netip.Addr]bool, len(addrs))
	out := addrs[:0]
	for _, a := range addrs {
		a = a.Unmap()
		if !IsPublicAddr(a) {
			return nil, ErrForbiddenTarget
		}
		if !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	// DNS rotates its answers: a fixed order keeps the scan and the deep
	// analyses on the same machine.
	slices.SortFunc(out, netip.Addr.Compare)
	return &Target{Host: host, Addrs: out}, nil
}

// PrimaryAddr prefers IPv4, which is what the scanner and geo lookup expect.
func (t *Target) PrimaryAddr() netip.Addr {
	if t.pin.IsValid() {
		return t.pin
	}
	for _, a := range t.Addrs {
		if a.Is4() {
			return a
		}
	}
	return t.Addrs[0]
}
