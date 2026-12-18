package handlers

import (
	"net/netip"
	"strings"
	"sync"

	"github.com/gofiber/fiber/v2"
)

// ClientIP returns the real visitor address. The service is only reachable
// through Traefik behind Cloudflare, so the CDN header is preferred.
func ClientIP(c *fiber.Ctx) string {
	for _, h := range []string{"CF-Connecting-IP", "X-Real-Ip", "X-Forwarded-For"} {
		v := c.Get(h)
		if v == "" {
			continue
		}
		if i := strings.IndexByte(v, ','); i >= 0 {
			v = v[:i]
		}
		if addr, err := netip.ParseAddr(strings.TrimSpace(v)); err == nil {
			return addr.Unmap().String()
		}
	}
	return c.IP()
}

// scanSlots caps concurrent nmap runs globally and to one per client.
type scanSlots struct {
	mu     sync.Mutex
	global chan struct{}
	active map[string]bool
}

func newScanSlots(max int) *scanSlots {
	if max < 1 {
		max = 1
	}
	return &scanSlots{global: make(chan struct{}, max), active: map[string]bool{}}
}

type slotError string

func (e slotError) Error() string { return string(e) }

const (
	errClientBusy = slotError("a scan from your address is already running")
	errServerBusy = slotError("scanner busy, try again in a minute")
)

func (s *scanSlots) acquire(client string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active[client] {
		return errClientBusy
	}
	select {
	case s.global <- struct{}{}:
	default:
		return errServerBusy
	}
	s.active[client] = true
	return nil
}

func (s *scanSlots) release(client string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active[client] {
		delete(s.active, client)
		<-s.global
	}
}
