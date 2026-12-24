package handlers

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// FTP checks stop at the login dialogue: no password guessing, no listing,
// no upload. The only credential ever sent is the anonymous convention
// (RFC 1635).

type ftpInfo struct {
	Greeting   string
	Anonymous  bool // anonymous login works without encryption
	PlainLogin bool // asks for a password without encryption
	LoginKnown bool // the server gave a clear answer about PlainLogin
	TLS        bool // AUTH TLS accepted
	ModCopy    bool // ProFTPD SITE CPFR/CPTO offered before login
}

type ftpConn struct {
	conn net.Conn
	r    *bufio.Reader
}

func dialFTP(ctx context.Context, t *Target, port int) (*ftpConn, string, error) {
	d := net.Dialer{Timeout: 6 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(t.PrimaryAddr().String(), strconv.Itoa(port)))
	if err != nil {
		return nil, "", err
	}
	// Some servers delay the greeting with reverse DNS or ident lookups.
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	c := &ftpConn{conn, bufio.NewReader(conn)}
	code, text, err := readFTPReply(c.r)
	if err == nil && code != 220 {
		err = fmt.Errorf("ftp: greeting %d", code)
	}
	if err != nil {
		conn.Close()
		return nil, "", err
	}
	return c, text, nil
}

func (c *ftpConn) cmd(line string) (int, string, error) {
	if _, err := io.WriteString(c.conn, line+"\r\n"); err != nil {
		return 0, "", err
	}
	return readFTPReply(c.r)
}

func (c *ftpConn) close() {
	_, _ = io.WriteString(c.conn, "QUIT\r\n")
	c.conn.Close()
}

// readFTPReply reads one reply, which may span several lines:
// "220-Welcome", ..., "220 Ready" (RFC 959, 4.2).
func readFTPReply(r *bufio.Reader) (int, string, error) {
	var text []string
	first, size := "", 0
	for {
		raw, err := r.ReadSlice('\n')
		if err != nil {
			return 0, "", err
		}
		if size += len(raw); size > 16<<10 {
			return 0, "", errors.New("ftp: reply too long")
		}
		line := strings.TrimRight(string(raw), "\r\n")
		if first == "" {
			if len(line) < 3 || line[0] < '1' || line[0] > '5' {
				return 0, "", errors.New("ftp: malformed reply")
			}
			if _, err := strconv.Atoi(line[:3]); err != nil {
				return 0, "", errors.New("ftp: malformed reply")
			}
			first = line[:3]
		}
		last := strings.HasPrefix(line, first) && (len(line) == 3 || line[3] == ' ')
		if strings.HasPrefix(line, first) && len(line) > 3 {
			line = line[4:]
		} else if last {
			line = ""
		}
		text = append(text, strings.TrimSpace(line))
		if last {
			code, _ := strconv.Atoi(first)
			return code, strings.TrimSpace(strings.Join(text, " ")), nil
		}
	}
}

var (
	needsTLSRe = regexp.MustCompile(`(?i)\b(tls|ssl|encrypt\w*|secure)\b`)
	modCopyRe  = regexp.MustCompile(`(?i)\bCP(FR|TO)\b`)
)

func probeFTP(ctx context.Context, t *Target, port int) (*ftpInfo, error) {
	c, greeting, err := dialFTP(ctx, t, port)
	if err != nil {
		return nil, err
	}
	info := &ftpInfo{Greeting: clip(greeting, 200)}
	if _, text, err := c.cmd("SITE HELP"); err == nil {
		info.ModCopy = modCopyRe.MatchString(text)
	}
	// A made-up user, and no password: this only shows whether the server
	// would let a password travel in clear text.
	if code, text, err := c.cmd("USER security-check"); err == nil {
		switch {
		case code == 331 || code == 332:
			info.PlainLogin, info.LoginKnown = true, true
		case code >= 400 && needsTLSRe.MatchString(text):
			info.LoginKnown = true
		}
	}
	c.close()

	if c, _, err := dialFTP(ctx, t, port); err == nil {
		code, _, err := c.cmd("USER anonymous")
		if err == nil && code == 331 {
			code, _, err = c.cmd("PASS anonymous@example.com")
		}
		info.Anonymous = err == nil && code == 230
		c.close()
	}

	if conn, err := dialFTPTLS(ctx, t, port); err == nil {
		info.TLS = true
		conn.Close()
	}
	return info, nil
}

// dialFTPTLS returns a connection ready for the TLS handshake (RFC 4217).
func dialFTPTLS(ctx context.Context, t *Target, port int) (net.Conn, error) {
	c, _, err := dialFTP(ctx, t, port)
	if err != nil {
		return nil, err
	}
	code, _, err := c.cmd("AUTH TLS")
	if err == nil && code != 234 {
		err = fmt.Errorf("ftp: AUTH TLS refused (%d)", code)
	}
	if err != nil {
		c.conn.Close()
		return nil, err
	}
	return c.conn, nil
}

func (f *ftpInfo) checks() []reportCheck {
	out := []reportCheck{}
	if f.LoginKnown {
		out = append(out, reportCheck{"Password without encryption", !f.PlainLogin, pick(f.PlainLogin, "Accepted", "Refused")})
	}
	return append(out,
		reportCheck{"Encryption (AUTH TLS)", f.TLS && !f.PlainLogin, pick(!f.TLS, "Not supported", pick(f.PlainLogin, "Optional", "Available"))},
		reportCheck{"Anonymous login", !f.Anonymous, pick(f.Anonymous, "Allowed", "Refused")},
	)
}

func pick(cond bool, yes, no string) string {
	if cond {
		return yes
	}
	return no
}

func (f *ftpInfo) findings() []Finding {
	const migrate = "Replace FTP with SFTP, which runs over SSH on a single encrypted port. "
	var out []Finding
	switch {
	case !f.TLS:
		out = append(out, observed("high", "FTP without any encryption",
			"The server does not support TLS, so user names, passwords and files cross the network in clear text.",
			migrate+"If FTP must stay, enable TLS and refuse unencrypted logins."))
	case f.PlainLogin:
		out = append(out, observed("high", "Passwords accepted in clear text",
			"TLS is available but optional: a client that does not ask for it sends its password unencrypted, and an attacker on the path can suppress the upgrade.",
			migrate+"Meanwhile, require TLS (vsftpd: force_local_logins_ssl=YES; ProFTPD: TLSRequired on; Pure-FTPd: TLS 2)."))
	default:
		out = append(out, observed("low", "Legacy protocol exposed",
			"FTP needs a range of extra open ports and its TLS support varies between clients.", strings.TrimSpace(migrate)))
	}
	if f.Anonymous {
		out = append(out, observed("medium", "Anonymous login allowed",
			"Anyone can sign in without an account. File permissions were not tested.",
			"Disable it, or confirm that only public files are readable and nothing is writable."))
	}
	if f.ModCopy {
		out = append(out, observed("medium", "ProFTPD mod_copy enabled",
			"SITE CPFR and CPTO are listed before login. In versions up to 1.3.5 they let anyone copy files on the server (CVE-2015-3306); later versions had related flaws.",
			"Unload mod_copy if it is not used, and update ProFTPD."))
	}
	return out
}
