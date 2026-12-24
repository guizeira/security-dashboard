package handlers

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"net"
	"strings"
	"time"
)

// Mail checks stop at the capability dialogue (EHLO / CAPABILITY / CAPA): no
// login is attempted and no message is sent. They only describe whether the
// service protects the session and the password.

type mailInfo struct {
	Proto     string // smtp, imap or pop3
	Greeting  string
	Implicit  bool // the port is TLS from the first byte (smtps/imaps/pop3s)
	StartTLS  bool // the cleartext session offers STARTTLS/STLS
	PlainAuth bool // a login is offered before any encryption
}

func (m *mailInfo) encrypted() bool { return m.Implicit || m.StartTLS }

// mailProto maps an nmap service name to a protocol, or "" if it is not mail.
func mailProto(name string) string {
	name = strings.TrimPrefix(name, "ssl/")
	switch {
	case strings.HasPrefix(name, "smtp"), name == "submission":
		return "smtp"
	case strings.HasPrefix(name, "imap"):
		return "imap"
	case strings.HasPrefix(name, "pop3"):
		return "pop3"
	}
	return ""
}

func implicitMailPort(port int) bool {
	return port == 465 || port == 993 || port == 995
}

func probeMail(ctx context.Context, t *Target, port int, proto string, tunnel bool) (*mailInfo, error) {
	info := &mailInfo{Proto: proto, Implicit: tunnel || implicitMailPort(port)}
	d := net.Dialer{Timeout: 6 * time.Second}
	raw, err := d.DialContext(ctx, "tcp", addrPort(t, port))
	if err != nil {
		return nil, err
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(12 * time.Second))

	var conn net.Conn = raw
	if info.Implicit {
		tc := tls.Client(raw, &tls.Config{InsecureSkipVerify: true, ServerName: t.Host})
		if err := tc.HandshakeContext(ctx); err != nil {
			return nil, err
		}
		conn = tc
	}
	br := bufio.NewReader(conn)

	switch proto {
	case "smtp":
		greet, err := readMailLines(br, 220)
		if err != nil {
			return nil, err
		}
		info.Greeting = clip(strings.Join(greet, " "), 200)
		if err := writeLine(conn, "EHLO security-dashboard"); err != nil {
			return nil, err
		}
		caps, _ := readMailLines(br, 250)
		info.scanSMTP(caps)
	case "imap":
		greet, err := readLine(br)
		if err != nil {
			return nil, err
		}
		info.Greeting = clip(greet, 200)
		if err := writeLine(conn, "a CAPABILITY"); err != nil {
			return nil, err
		}
		info.scanIMAP(readUntilTag(br, "a "))
	case "pop3":
		greet, err := readLine(br)
		if err != nil || !strings.HasPrefix(greet, "+OK") {
			return nil, errMailProto
		}
		info.Greeting = clip(greet, 200)
		if err := writeLine(conn, "CAPA"); err != nil {
			return nil, err
		}
		info.scanPOP3(readMultiline(br))
	default:
		return nil, errMailProto
	}
	_, _ = io.WriteString(conn, "QUIT\r\n")
	return info, nil
}

func (m *mailInfo) scanSMTP(caps []string) {
	for _, line := range caps {
		u := strings.ToUpper(line)
		if strings.Contains(u, "STARTTLS") {
			m.StartTLS = true
		}
		if strings.HasPrefix(u, "AUTH ") || strings.HasPrefix(u, "AUTH=") {
			m.PlainAuth = true
		}
	}
}

func (m *mailInfo) scanIMAP(line string) {
	u := strings.ToUpper(line)
	m.StartTLS = strings.Contains(u, "STARTTLS")
	// LOGINDISABLED means plaintext login is refused until the session is
	// encrypted, so no password can travel in clear.
	m.PlainAuth = strings.Contains(u, "AUTH=") && !strings.Contains(u, "LOGINDISABLED")
}

func (m *mailInfo) scanPOP3(lines []string) {
	m.PlainAuth = true // USER/PASS is always available
	for _, line := range lines {
		if strings.EqualFold(strings.TrimSpace(line), "STLS") {
			m.StartTLS = true
		}
	}
}

func (m *mailInfo) checks() []reportCheck {
	enc := "Not supported"
	switch {
	case m.Implicit:
		enc = "Always on"
	case m.StartTLS:
		enc = "STARTTLS"
	}
	loginSafe := m.Implicit || !m.PlainAuth
	loginText := "Offered before encryption"
	if loginSafe {
		loginText = "Only after encryption"
	}
	return []reportCheck{
		{"Encryption", m.encrypted(), enc},
		{"Login without encryption", loginSafe, loginText},
	}
}

func (m *mailInfo) findings() []Finding {
	proto := strings.ToUpper(m.Proto)
	switch {
	case !m.encrypted():
		return []Finding{observed("high", proto+" service without encryption",
			"The server offers no TLS, so messages and passwords cross the network in clear text.",
			"Enable STARTTLS, or use the implicit-TLS port (SMTP 465, IMAP 993, POP3 995), and refuse login without it.")}
	case m.PlainAuth && !m.Implicit:
		return []Finding{observed("medium", "Login offered before encryption",
			"A login is advertised before STARTTLS runs, so a client that does not upgrade sends its password in clear text.",
			"Advertise authentication only after STARTTLS, and require encryption for login.")}
	}
	return nil
}
