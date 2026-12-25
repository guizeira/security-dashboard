package handlers

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"testing"
)

func rawServer(t *testing.T, handle func(net.Conn)) (*Target, int) {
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
			go func() { defer c.Close(); handle(c) }()
		}
	}()
	return &Target{Host: "127.0.0.1", Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}}, l.Addr().(*net.TCPAddr).Port
}

func mysqlHandshake(version string, ssl bool) []byte {
	var p bytes.Buffer
	p.WriteByte(0x0a) // protocol version
	p.WriteString(version)
	p.WriteByte(0)
	p.Write(make([]byte, 4+8+1)) // thread id, auth part 1, filler
	capLow := uint16(0)
	if ssl {
		capLow = 0x0800
	}
	binary.Write(&p, binary.LittleEndian, capLow)
	body := p.Bytes()
	hdr := []byte{byte(len(body)), byte(len(body) >> 8), byte(len(body) >> 16), 0}
	return append(hdr, body...)
}

func bsonOk(ok float64) []byte {
	var body bytes.Buffer
	body.WriteByte(0x01) // double
	body.WriteString("ok")
	body.WriteByte(0)
	binary.Write(&body, binary.LittleEndian, ok)
	var doc bytes.Buffer
	write32(&doc, int32(4+body.Len()+1))
	doc.Write(body.Bytes())
	doc.WriteByte(0)
	return doc.Bytes()
}

func TestBSONOK(t *testing.T) {
	if !bsonOK(bsonOk(1)) {
		t.Error("ok=1 should be true")
	}
	if bsonOK(bsonOk(0)) {
		t.Error("ok=0 should be false")
	}
	if bsonOK([]byte{5, 0, 0, 0, 0}) { // empty doc
		t.Error("empty doc should be false")
	}
}

func TestESFinding(t *testing.T) {
	if len(esFinding(&httpResult{Status: 200, Body: `{"cluster_name":"es","tagline":"You Know, for Search"}`})) != 1 {
		t.Error("unauth ES should flag")
	}
	if len(esFinding(&httpResult{Status: 401, Body: "unauthorized"})) != 0 {
		t.Error("secured ES should not flag")
	}
}

func TestProbeMySQL(t *testing.T) {
	for _, ssl := range []bool{true, false} {
		tg, port := rawServer(t, func(c net.Conn) { c.Write(mysqlHandshake("8.0.36", ssl)) })
		d, err := probeDB(context.Background(), tg, port, "mysql")
		if err != nil {
			t.Fatal(err)
		}
		if d.Version != "8.0.36" || !d.TLSKnown || d.TLS != ssl {
			t.Errorf("ssl=%v: version=%q tls=%v known=%v", ssl, d.Version, d.TLS, d.TLSKnown)
		}
		wantFinding := !ssl
		if got := len(d.findings()) > 0; got != wantFinding {
			t.Errorf("ssl=%v finding=%v", ssl, got)
		}
	}
}

func TestProbePostgres(t *testing.T) {
	for _, reply := range []byte{'S', 'N'} {
		r := reply
		tg, port := rawServer(t, func(c net.Conn) {
			io.ReadFull(c, make([]byte, 8))
			c.Write([]byte{r})
		})
		d, err := probeDB(context.Background(), tg, port, "postgres")
		if err != nil {
			t.Fatal(err)
		}
		if !d.TLSKnown || d.TLS != (r == 'S') {
			t.Errorf("reply=%c tls=%v", r, d.TLS)
		}
	}
}

func TestProbeMongo(t *testing.T) {
	for _, ok := range []float64{1, 0} {
		v := ok
		tg, port := rawServer(t, func(c net.Conn) {
			io.ReadFull(c, make([]byte, 4)) // size
			io.Copy(io.Discard, &io.LimitedReader{R: c, N: 0})
			c.Write(opMsg(bsonOk(v)))
		})
		d, err := probeDB(context.Background(), tg, port, "mongodb")
		if err != nil {
			t.Fatal(err)
		}
		if d.NoAuth != (v == 1) {
			t.Errorf("ok=%v noAuth=%v", v, d.NoAuth)
		}
	}
}
