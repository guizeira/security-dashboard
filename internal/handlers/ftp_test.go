package handlers

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
)

func TestReadFTPReply(t *testing.T) {
	for in, want := range map[string]string{
		"220 ready\r\n":                                       "220 ready",
		"220-Hi\r\n220-there\r\n220 ready\r\n":                "220 Hi there ready",
		"211-Features:\r\n AUTH TLS\r\n 220 x\r\n211 End\r\n": "211 Features: AUTH TLS 220 x End",
		"230\r\n":            "230 ",
		"SSH-2.0-x\r\n":      "error",
		"\r\n":               "error",
		"220-never ends\r\n": "error",
		strings.Repeat("220-aaaaaaaaaaaaaaaaaaaaaaaaaa\r\n", 5000): "error",
	} {
		code, text, err := readFTPReply(bufio.NewReader(strings.NewReader(in)))
		got := fmt.Sprintf("%d %s", code, text)
		if err != nil {
			got = "error"
		}
		if got != want {
			t.Errorf("%.40q: got %q, want %q", in, got, want)
		}
	}
}

// fakeFTP answers each command from a table; unknown ones get 500.
func fakeFTP(t *testing.T, replies map[string]string) (*Target, int) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				fmt.Fprint(c, "220 test\r\n")
				sc := bufio.NewScanner(c)
				for sc.Scan() {
					r, ok := replies[sc.Text()]
					if !ok {
						r = "500 unknown"
					}
					fmt.Fprint(c, r+"\r\n")
				}
			}()
		}
	}()
	return &Target{Host: "127.0.0.1", Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}}, l.Addr().(*net.TCPAddr).Port
}

func TestProbeFTP(t *testing.T) {
	const user, anon = "USER security-check", "USER anonymous"
	for name, c := range map[string]struct {
		replies map[string]string
		titles  string
	}{
		"plain only": {map[string]string{user: "331 password", anon: "331 password", "PASS anonymous@example.com": "530 no"},
			"FTP without any encryption"},
		"optional tls + anonymous": {map[string]string{user: "331 password", anon: "331 x", "PASS anonymous@example.com": "230 ok", "AUTH TLS": "234 go"},
			"Passwords accepted in clear text,Anonymous login allowed"},
		"tls required": {map[string]string{user: "530 Non-anonymous sessions must use encryption.", anon: "530 no", "AUTH TLS": "234 go"},
			"Legacy protocol exposed"},
		"mod_copy": {map[string]string{user: "550 SSL/TLS required on the control channel", "AUTH TLS": "234 go", "SITE HELP": "214-Commands\r\n CPFR <sp> path\r\n CPTO <sp> path\r\n214 end"},
			"Legacy protocol exposed,ProFTPD mod_copy enabled"},
	} {
		tg, port := fakeFTP(t, c.replies)
		info, err := probeFTP(context.Background(), tg, port)
		if err != nil {
			t.Fatal(name, err)
		}
		got := []string{}
		for _, f := range info.findings() {
			got = append(got, f.Title)
		}
		if strings.Join(got, ",") != c.titles {
			t.Errorf("%s: %v (%+v)", name, got, info)
		}
	}
}
