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

// scriptServer answers each request line with the mapped reply (may be
// multi-line), after sending greeting on connect.
func scriptServer(t *testing.T, greeting string, replies map[string]string) (*Target, int) {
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
				fmt.Fprint(c, greeting)
				sc := bufio.NewScanner(c)
				for sc.Scan() {
					cmd := strings.Fields(sc.Text())
					if len(cmd) == 0 {
						continue
					}
					if r, ok := replies[strings.ToUpper(cmd[0])]; ok {
						fmt.Fprint(c, r)
					}
				}
			}()
		}
	}()
	return &Target{Host: "127.0.0.1", Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}}, l.Addr().(*net.TCPAddr).Port
}

func TestProbeMail(t *testing.T) {
	cases := map[string]struct {
		proto    string
		greeting string
		replies  map[string]string
		enc      bool
		plain    bool
		titles   string
	}{
		"smtp starttls+auth": {"smtp", "220 mail ESMTP\r\n",
			map[string]string{"EHLO": "250-mail\r\n250-STARTTLS\r\n250 AUTH PLAIN LOGIN\r\n"},
			true, true, "Login offered before encryption"},
		"smtp no tls": {"smtp", "220 mail ESMTP\r\n",
			map[string]string{"EHLO": "250-mail\r\n250 AUTH PLAIN\r\n"},
			false, true, "SMTP service without encryption"},
		"imap logindisabled": {"imap", "* OK ready\r\n",
			map[string]string{"A": "* CAPABILITY IMAP4rev1 STARTTLS LOGINDISABLED AUTH=PLAIN\r\na OK done\r\n"},
			true, false, ""},
		"imap plain": {"imap", "* OK ready\r\n",
			map[string]string{"A": "* CAPABILITY IMAP4rev1 STARTTLS AUTH=PLAIN\r\na OK done\r\n"},
			true, true, "Login offered before encryption"},
		"pop3 stls": {"pop3", "+OK ready\r\n",
			map[string]string{"CAPA": "+OK\r\nSTLS\r\nUSER\r\n.\r\n"},
			true, true, "Login offered before encryption"},
		"pop3 no stls": {"pop3", "+OK ready\r\n",
			map[string]string{"CAPA": "+OK\r\nUSER\r\n.\r\n"},
			false, true, "POP3 service without encryption"},
	}
	for name, c := range cases {
		tg, port := scriptServer(t, c.greeting, c.replies)
		m, err := probeMail(context.Background(), tg, port, c.proto, false)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if m.encrypted() != c.enc || m.PlainAuth != c.plain {
			t.Errorf("%s: enc=%v plain=%v, want %v/%v", name, m.encrypted(), m.PlainAuth, c.enc, c.plain)
		}
		got := []string{}
		for _, f := range m.findings() {
			got = append(got, f.Title)
		}
		if strings.Join(got, ",") != c.titles {
			t.Errorf("%s: findings %v, want %q", name, got, c.titles)
		}
	}
}
