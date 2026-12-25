package handlers

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// UDP services never answer an empty packet, so each one is asked something in
// its own protocol. Every request is small, read-only and sent at most twice.

type udpResult struct {
	Greeting string
	Checks   []reportCheck
	Findings []Finding
}

// askFunc sends one request and returns the reply, or nil.
type askFunc func(req []byte) []byte

type udpService struct {
	Port  int
	Name  string
	Probe func(ask askFunc) *udpResult // nil when the service did not answer
}

var udpServices = []udpService{
	{53, "domain", probeDNS},
	{111, "rpcbind", probeRPC},
	{123, "ntp", probeNTP},
	{137, "netbios-ns", probeNetBIOS},
	{161, "snmp", probeSNMP},
	{389, "cldap", probeCLDAP},
	{623, "ipmi", probeIPMI},
	{1900, "ssdp", probeSSDP},
	{5353, "mdns", probeMDNS},
	{11211, "memcached", probeMemcachedUDP},
}

// scanUDP calls found for every service that answers.
func scanUDP(ctx context.Context, t *Target, found func(udpService, *udpResult)) {
	var wg sync.WaitGroup
	for _, s := range udpServices {
		wg.Add(1)
		go func() {
			defer wg.Done()
			addr := net.JoinHostPort(t.PrimaryAddr().String(), strconv.Itoa(s.Port))
			if r := s.Probe(udpAsker(ctx, addr)); r != nil {
				found(s, r)
			}
		}()
	}
	wg.Wait()
}

func udpAsker(ctx context.Context, addr string) askFunc {
	return func(req []byte) []byte {
		// A connected socket only accepts packets from the target.
		var d net.Dialer
		conn, err := d.DialContext(ctx, "udp", addr)
		if err != nil {
			return nil
		}
		defer conn.Close()
		buf := make([]byte, 8<<10)
		for range 2 {
			if ctx.Err() != nil {
				return nil
			}
			if _, err := conn.Write(req); err != nil {
				return nil
			}
			_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			if n, err := conn.Read(buf); err == nil {
				if bytes.Equal(buf[:n], req) {
					return nil // an echo service
				}
				return buf[:n]
			}
		}
		return nil
	}
}

const restrictUDP = "Block this UDP port in the firewall, or allow only trusted addresses."

// dnsQuery builds a one-question packet.
func dnsQuery(id, flags uint16, name string, qtype uint16) []byte {
	b := binary.BigEndian.AppendUint16(nil, id)
	b = binary.BigEndian.AppendUint16(b, flags)
	b = append(b, 0, 1, 0, 0, 0, 0, 0, 0)
	for _, label := range strings.Split(name, ".") {
		b = append(append(b, byte(len(label))), label...)
	}
	b = append(b, 0)
	b = binary.BigEndian.AppendUint16(b, qtype)
	return append(b, 0, 1)
}

func isDNSReply(b []byte, id uint16) bool {
	return len(b) >= 12 && binary.BigEndian.Uint16(b) == id && b[2]&0x80 != 0
}

func probeDNS(ask askFunc) *udpResult {
	const id = 0x5344
	b := ask(dnsQuery(id, 0x0100, "example.com", 1))
	if !isDNSReply(b, id) {
		return nil
	}
	// It resolved a name it is not responsible for.
	open := b[3]&0x80 != 0 && b[3]&0x0f == 0 && binary.BigEndian.Uint16(b[6:]) > 0
	r := &udpResult{Checks: []reportCheck{{"Recursion", !open, pick(open, "Open to anyone", "Refused")}}}
	if open {
		r.Findings = []Finding{observed("high", "Open DNS resolver",
			"It resolves any name for anyone, so it can be used to amplify attacks against others.",
			"Allow recursion only for your own networks, unless this is meant to be a public resolver.")}
	}
	return r
}

func probeRPC(ask askFunc) *udpResult {
	// ONC RPC call: portmapper (100000) version 2, procedure 0.
	req := []byte{0x53, 0x44, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1, 0x86, 0xa0, 0, 0, 0, 2}
	req = append(req, make([]byte, 20)...)
	b := ask(req)
	if len(b) < 12 || !bytes.Equal(b[:4], req[:4]) || binary.BigEndian.Uint32(b[4:]) != 1 {
		return nil
	}
	return &udpResult{Findings: []Finding{observed("medium", "RPC portmapper answers over UDP",
		exposures["rpc"].Message, restrictUDP)}}
}

func probeNTP(ask askFunc) *udpResult {
	req := make([]byte, 48)
	req[0] = 0x23 // version 4, client
	b := ask(req)
	if len(b) < 48 || b[0]&7 != 4 {
		return nil
	}
	r := &udpResult{Greeting: "stratum " + strconv.Itoa(int(b[1]))}

	monlist := make([]byte, 48)
	copy(monlist, []byte{0x17, 0x00, 0x03, 0x2a}) // mode 7, MON_GETLIST_1
	m := ask(monlist)
	monitor := len(m) >= 8 && m[0]&0x87 == 0x87 && m[4]>>4 == 0 && binary.BigEndian.Uint16(m[4:])&0xfff > 0
	c := ask([]byte{0x16, 0x02, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0}) // mode 6, read variables
	control := len(c) >= 12 && c[0]&7 == 6 && c[1]&0x80 != 0

	r.Checks = []reportCheck{{"Remote queries", !monitor && !control, pick(monitor || control, "Allowed", "Refused")}}
	switch {
	case monitor:
		r.Findings = []Finding{observed("high", "NTP monlist enabled",
			"One small request returns the list of recent clients, which is used to amplify attacks (CVE-2013-5211).",
			"Update ntpd, or add \"disable monitor\" to ntp.conf.")}
	case control:
		r.Findings = []Finding{observed("low", "NTP answers control queries",
			"It discloses version and system details, and can be used to amplify attacks.",
			"Add \"restrict default noquery\" to ntp.conf.")}
	}
	return r
}

func probeNetBIOS(ask askFunc) *udpResult {
	const id = 0x5344
	req := []byte{id >> 8, id & 0xff, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x20}
	req = append(req, "CK"+strings.Repeat("A", 30)...) // "*"
	req = append(req, 0, 0, 0x21, 0, 1)
	b := ask(req)
	if !isDNSReply(b, id) {
		return nil
	}
	r := &udpResult{Findings: []Finding{observed("high", "NetBIOS answers over UDP",
		"It tells anyone the machine name and workgroup.", restrictUDP)}}
	if len(b) >= 72 && b[56] > 0 {
		r.Greeting = printable(string(b[57:72]))
	}
	return r
}

// ber encodes one ASN.1 element; every length used here fits one byte.
func ber(tag byte, parts ...[]byte) []byte {
	body := bytes.Join(parts, nil)
	return append([]byte{tag, byte(len(body))}, body...)
}

func berInt(n byte) []byte { return ber(0x02, []byte{n}) }

var sysDescr = []byte{0x2b, 6, 1, 2, 1, 1, 1, 0}

func snmpGet(community string) []byte {
	return ber(0x30, berInt(1), ber(0x04, []byte(community)),
		ber(0xa0, berInt(0x53), berInt(0), berInt(0),
			ber(0x30, ber(0x30, ber(0x06, sysDescr), ber(0x05)))))
}

// snmpDiscovery asks for the SNMPv3 engine, which needs no credentials.
func snmpDiscovery() []byte {
	none := ber(0x04)
	return ber(0x30, berInt(3),
		ber(0x30, berInt(0x53), ber(0x02, []byte{0, 0xff, 0xe3}), ber(0x04, []byte{4}), berInt(3)),
		ber(0x04, ber(0x30, none, berInt(0), berInt(0), none, none, none)),
		ber(0x30, none, none, ber(0xa0, berInt(0x53), berInt(0), berInt(0), ber(0x30))))
}

func probeSNMP(ask askFunc) *udpResult {
	if b := ask(snmpGet("public")); len(b) > 2 && b[0] == 0x30 && bytes.Contains(b, sysDescr) {
		return &udpResult{
			Greeting: clip(printable(snmpString(b)), 200),
			Checks:   []reportCheck{{"Default community", false, "Accepted"}},
			Findings: []Finding{observed("high", "SNMP answers to the default community",
				"The community \"public\" lets anyone read details of the system, its network and its processes.",
				"Use SNMPv3 with a password, and allow only the monitoring server.")},
		}
	}
	b := ask(snmpDiscovery())
	if len(b) < 10 || b[0] != 0x30 {
		return nil
	}
	return &udpResult{
		Checks:   []reportCheck{{"Default community", true, "Refused"}},
		Findings: []Finding{observed("low", "SNMP reachable from the internet", "It refused the default community, but it can still be probed.", restrictUDP)},
	}
}

// snmpString reads the value that follows the sysDescr OID.
func snmpString(b []byte) string {
	i := bytes.Index(b, sysDescr)
	if i < 0 {
		return ""
	}
	v := b[i+len(sysDescr):]
	if len(v) < 2 || v[0] != 0x04 {
		return ""
	}
	n, v := int(v[1]), v[2:]
	if n&0x80 != 0 {
		size := n & 0x7f
		if size > 2 || len(v) < size {
			return ""
		}
		n = 0
		for _, c := range v[:size] {
			n = n<<8 | int(c)
		}
		v = v[size:]
	}
	return string(v[:min(n, len(v))])
}

func printable(s string) string {
	return strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		if r < 32 || r == 127 || r == 0xfffd {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, " "))), " ")
}

func probeCLDAP(ask askFunc) *udpResult {
	enum := ber(0x0a, []byte{0})
	b := ask(ber(0x30, berInt(1), ber(0x63, ber(0x04), enum, enum, berInt(0), berInt(0),
		ber(0x01, []byte{0}), ber(0x87, []byte("objectClass")), ber(0x30))))
	if len(b) < 8 || b[0] != 0x30 || !(bytes.Contains(b, []byte{2, 1, 1, 0x64}) || bytes.Contains(b, []byte{2, 1, 1, 0x65})) {
		return nil
	}
	return &udpResult{Findings: []Finding{observed("high", "LDAP answers over UDP",
		"It discloses the directory's details and is widely used to amplify attacks.", restrictUDP)}}
}

func probeIPMI(ask askFunc) *udpResult {
	// RMCP, Get Channel Authentication Capabilities.
	b := ask([]byte{6, 0, 0xff, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9, 0x20, 0x18, 0xc8, 0x81, 0, 0x38, 0x8e, 4, 0xb5})
	if len(b) < 14 || b[0] != 6 || b[3]&0x1f != 7 {
		return nil
	}
	return &udpResult{Findings: []Finding{observed("high", "Remote hardware management exposed",
		"IPMI controls the machine below the operating system, and its protocol lets anyone request password hashes (CVE-2013-4786).",
		"Keep IPMI, iDRAC and iLO on an isolated management network.")}}
}

func probeSSDP(ask askFunc) *udpResult {
	b := ask([]byte("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n"))
	if !bytes.HasPrefix(b, []byte("HTTP/1.1 200")) {
		return nil
	}
	r := &udpResult{Findings: []Finding{observed("high", "UPnP answers to the internet",
		"It describes the device to anyone and is used to amplify attacks.", restrictUDP)}}
	for _, line := range strings.Split(string(b), "\n") {
		if k, v, _ := strings.Cut(line, ":"); strings.EqualFold(k, "server") {
			r.Greeting = clip(printable(v), 200)
		}
	}
	return r
}

func probeMDNS(ask askFunc) *udpResult {
	const id = 0x5344
	if b := ask(dnsQuery(id, 0, "_services._dns-sd._udp.local", 12)); !isDNSReply(b, id) {
		return nil
	}
	return &udpResult{Findings: []Finding{observed("medium", "mDNS answers to the internet",
		"It lists the local services of the machine and is used to amplify attacks.", restrictUDP)}}
}

func probeMemcachedUDP(ask askFunc) *udpResult {
	b := ask(append([]byte{0x53, 0x44, 0, 0, 0, 1, 0, 0}, "version\r\n"...))
	if len(b) < 16 || !bytes.HasPrefix(b[8:], []byte("VERSION ")) {
		return nil
	}
	return &udpResult{Greeting: clip(printable(string(b[8:])), 60), Findings: []Finding{observed("critical", "Memcached answers over UDP",
		"It amplifies attacks by thousands of times and has no authentication (CVE-2018-1000115).",
		"Start memcached with -U 0 and listen only on internal addresses.")}}
}
