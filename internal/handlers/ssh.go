package handlers

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"
)

// sshAlgorithms is what a server offers in its first handshake message,
// which is sent in clear text before any authentication.
type sshAlgorithms struct {
	Ident   string // "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10"
	Kex     []string
	HostKey []string
	Ciphers []string
	MACs    []string
}

func probeSSH(ctx context.Context, t *Target, port int) (*sshAlgorithms, error) {
	d := net.Dialer{Timeout: 6 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(t.PrimaryAddr().String(), strconv.Itoa(port)))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(conn, "SSH-2.0-security-dashboard\r\n"); err != nil {
		return nil, err
	}
	return readKexInit(conn)
}

// readKexInit parses the identification line and SSH_MSG_KEXINIT (RFC 4253).
func readKexInit(r io.Reader) (*sshAlgorithms, error) {
	br := bufio.NewReader(io.LimitReader(r, 64<<10))
	ident := ""
	for i := 0; ; i++ { // servers may send text lines before the version
		line, err := br.ReadString('\n')
		if err != nil {
			return nil, err
		}
		if strings.HasPrefix(line, "SSH-") {
			ident = clip(strings.TrimSpace(line), 200)
			break
		}
		if i > 20 {
			return nil, errors.New("ssh: no identification")
		}
	}
	var head [5]byte
	if _, err := io.ReadFull(br, head[:]); err != nil {
		return nil, err
	}
	size, pad := binary.BigEndian.Uint32(head[:4]), uint32(head[4])
	if size > 35000 || size < pad+1+17 {
		return nil, errors.New("ssh: bad packet length")
	}
	payload := make([]byte, size-1)
	if _, err := io.ReadFull(br, payload); err != nil {
		return nil, err
	}
	payload = payload[:size-1-pad]
	if payload[0] != 20 {
		return nil, errors.New("ssh: not a KEXINIT")
	}
	rest := payload[17:] // message type + 16 byte cookie
	var lists [6][]string
	for i := range lists {
		if len(rest) < 4 {
			return nil, errors.New("ssh: truncated KEXINIT")
		}
		n := binary.BigEndian.Uint32(rest)
		if uint64(n) > uint64(len(rest)-4) {
			return nil, errors.New("ssh: truncated KEXINIT")
		}
		lists[i] = strings.Split(string(rest[4:4+n]), ",")
		rest = rest[4+n:]
	}
	return &sshAlgorithms{
		Ident: ident,
		Kex:   lists[0], HostKey: lists[1],
		Ciphers: lists[3], MACs: lists[5], // server to client
	}, nil
}

func (a *sshAlgorithms) strictKex() bool {
	return slices.Contains(a.Kex, "kex-strict-s-v00@openssh.com")
}

// terrapin reports whether the handshake is open to CVE-2023-48795: an
// affected cipher mode is offered without the strict-kex countermeasure.
func (a *sshAlgorithms) terrapin() bool {
	if a.strictKex() {
		return false
	}
	if slices.Contains(a.Ciphers, "chacha20-poly1305@openssh.com") {
		return true
	}
	cbc := slices.ContainsFunc(a.Ciphers, func(s string) bool { return strings.HasSuffix(s, "-cbc") })
	etm := slices.ContainsFunc(a.MACs, func(s string) bool { return strings.HasSuffix(s, "-etm@openssh.com") })
	return cbc && etm
}

// weak lists offered algorithms that current guidance says to disable.
func (a *sshAlgorithms) weak() []string {
	out := []string{}
	for _, s := range a.Kex {
		if strings.HasSuffix(s, "-sha1") && strings.HasPrefix(s, "diffie-hellman-") {
			out = append(out, s)
		}
	}
	for _, s := range a.HostKey {
		if s == "ssh-dss" || s == "ssh-rsa" {
			out = append(out, s)
		}
	}
	for _, s := range a.Ciphers {
		if strings.HasSuffix(s, "-cbc") || strings.HasPrefix(s, "arcfour") {
			out = append(out, s)
		}
	}
	for _, s := range a.MACs {
		if strings.HasPrefix(s, "hmac-md5") || strings.HasPrefix(s, "hmac-sha1-96") {
			out = append(out, s)
		}
	}
	return out
}
