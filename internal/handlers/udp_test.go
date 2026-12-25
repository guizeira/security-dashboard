package handlers

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestProbeDNS(t *testing.T) {
	reply := func(flags byte, answers byte) askFunc {
		return func(req []byte) []byte {
			b := append([]byte{}, req...)
			b[2], b[3], b[7] = 0x81, flags, answers
			return b
		}
	}
	if r := probeDNS(reply(0x80, 1)); r == nil || len(r.Findings) != 1 {
		t.Errorf("open resolver: %+v", r)
	}
	if r := probeDNS(reply(0x05, 0)); r == nil || len(r.Findings) != 0 {
		t.Errorf("refused: %+v", r)
	}
}

func TestProbeSNMP(t *testing.T) {
	long := bytes.Repeat([]byte("Linux host "), 20) // needs a two-byte length
	public := func([]byte) []byte {
		v := append([]byte{0x04, 0x81, byte(len(long))}, long...)
		return append(append([]byte{0x30, 0x82, 0, 0}, sysDescr...), v...)
	}
	if r := probeSNMP(public); r == nil || r.Findings[0].Severity != "high" || len(r.Greeting) < 190 {
		t.Errorf("public: %+v", r)
	}
	calls := 0
	onlyV3 := func([]byte) []byte {
		if calls++; calls == 1 {
			return nil
		}
		return ber(0x30, berInt(3), ber(0x04, make([]byte, 20)))
	}
	if r := probeSNMP(onlyV3); r == nil || r.Findings[0].Severity != "low" {
		t.Errorf("v3: %+v", r)
	}
}

func TestProbeNTP(t *testing.T) {
	answer := func(monlist bool) askFunc {
		return func(req []byte) []byte {
			b := make([]byte, 48)
			switch req[0] & 7 {
			case 3:
				b[0], b[1] = 0x24, 2
			case 7:
				if !monlist {
					return nil
				}
				b[0] = 0xd7
				binary.BigEndian.PutUint16(b[4:], 6)
			case 6:
				return nil
			}
			return b
		}
	}
	if r := probeNTP(answer(false)); r == nil || len(r.Findings) != 0 || r.Greeting != "stratum 2" {
		t.Errorf("plain: %+v", r)
	}
	if r := probeNTP(answer(true)); r == nil || r.Findings[0].Severity != "high" {
		t.Errorf("monlist: %+v", r)
	}
}

// Silence, echoes and garbage must not be taken for a service, nor panic.
func TestUDPProbesRejectNoise(t *testing.T) {
	for _, s := range udpServices {
		if r := s.Probe(func([]byte) []byte { return nil }); r != nil {
			t.Errorf("%s: silence accepted", s.Name)
		}
		if r := s.Probe(func(req []byte) []byte { return req }); r != nil && s.Name != "snmp" && s.Name != "ipmi" {
			t.Errorf("%s: echo accepted", s.Name)
		}
		for n := range 90 {
			for _, c := range []byte{0, 0x30, 0x53, 0xff} {
				s.Probe(func([]byte) []byte { return bytes.Repeat([]byte{c}, n) })
			}
			s.Probe(func(req []byte) []byte { return req[:min(n, len(req))] })
		}
	}
}
