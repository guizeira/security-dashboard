package handlers

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"time"
)

// Database checks read only what the server hands an unauthenticated client:
// MySQL/PostgreSQL reveal their version and whether they can encrypt the
// session; MongoDB is asked one administrative command to see whether it
// answers with no credentials at all. No login is attempted and no document,
// row or key is read.

type dbInfo struct {
	Kind     string // mysql, postgres, mongodb
	Version  string
	TLS      bool // the server can encrypt the connection
	TLSKnown bool
	NoAuth   bool // mongodb answered a privileged command unauthenticated
}

func dbKind(name string) string {
	switch {
	case strings.HasPrefix(name, "mysql"), name == "mariadb":
		return "mysql"
	case strings.HasPrefix(name, "postgres"):
		return "postgres"
	case strings.HasPrefix(name, "mongod"):
		return "mongodb"
	}
	return ""
}

func probeDB(ctx context.Context, t *Target, port int, kind string) (*dbInfo, error) {
	d := net.Dialer{Timeout: 6 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", addrPort(t, port))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	info := &dbInfo{Kind: kind}

	switch kind {
	case "mysql":
		if err := info.readMySQL(conn); err != nil {
			return nil, err
		}
	case "postgres":
		if err := info.readPostgres(conn); err != nil {
			return nil, err
		}
	case "mongodb":
		if err := info.readMongo(conn); err != nil {
			return nil, err
		}
	default:
		return nil, errMailProto
	}
	return info, nil
}

// readMySQL parses the server's initial handshake packet.
func (d *dbInfo) readMySQL(conn net.Conn) error {
	br := bufio.NewReader(conn)
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(br, hdr); err != nil {
		return err
	}
	n := int(hdr[0]) | int(hdr[1])<<8 | int(hdr[2])<<16
	if n < 2 || n > 1<<16 {
		return errMailProto
	}
	p := make([]byte, n)
	if _, err := io.ReadFull(br, p); err != nil {
		return err
	}
	if p[0] == 0xff { // ERR packet (e.g. host not allowed): reachable, no more to read
		return nil
	}
	nul := bytes.IndexByte(p[1:], 0)
	if nul < 0 {
		return errMailProto
	}
	d.Version = clip(string(p[1:1+nul]), 60)
	// after version: 4 (thread id) + 8 (auth part 1) + 1 (filler) = capability flags
	off := 1 + nul + 1 + 4 + 8 + 1
	if off+2 <= len(p) {
		capLow := uint16(p[off]) | uint16(p[off+1])<<8
		d.TLSKnown = true
		d.TLS = capLow&0x0800 != 0 // CLIENT_SSL
	}
	return nil
}

// readPostgres sends the standard SSLRequest and reads the one-byte answer.
func (d *dbInfo) readPostgres(conn net.Conn) error {
	// length 8, request code 80877103
	if _, err := conn.Write([]byte{0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f}); err != nil {
		return err
	}
	b := make([]byte, 1)
	if _, err := io.ReadFull(conn, b); err != nil {
		return err
	}
	switch b[0] {
	case 'S', 'N':
		d.TLSKnown = true
		d.TLS = b[0] == 'S'
		return nil
	default:
		return errMailProto // not PostgreSQL
	}
}

// readMongo asks listDatabases with no credentials. A successful reply means
// the server enforces no authentication.
func (d *dbInfo) readMongo(conn net.Conn) error {
	if _, err := conn.Write(opMsg(bsonListDatabases())); err != nil {
		return err
	}
	size := make([]byte, 4)
	if _, err := io.ReadFull(conn, size); err != nil {
		return err
	}
	n := int(binary.LittleEndian.Uint32(size))
	if n < 21 || n > 1<<20 {
		return errMailProto
	}
	buf := make([]byte, n-4)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return err
	}
	// header rest (12) + flagBits (4) + section kind (1) = 17, then the BSON doc
	if len(buf) < 17 {
		return errMailProto
	}
	d.NoAuth = bsonOK(buf[17:])
	return nil
}

func (d *dbInfo) label() string {
	switch d.Kind {
	case "mysql":
		return "MySQL"
	case "postgres":
		return "PostgreSQL"
	case "mongodb":
		return "MongoDB"
	}
	return d.Kind
}

func (d *dbInfo) checks() []reportCheck {
	if d.Kind == "mongodb" {
		return []reportCheck{{"Authentication", !d.NoAuth, pick(d.NoAuth, "None", "Required")}}
	}
	if !d.TLSKnown {
		return nil
	}
	return []reportCheck{{"Encryption", d.TLS, pick(d.TLS, "Available", "Not supported")}}
}

func (d *dbInfo) findings() []Finding {
	switch {
	case d.Kind == "mongodb" && d.NoAuth:
		return []Finding{observed("critical", "MongoDB reachable without authentication",
			"The server ran an administrative command with no credentials, so anyone who reaches this port can read and change every database.",
			"Enable access control (security.authorization: enabled), create users, and allow only trusted addresses by firewall.")}
	case (d.Kind == "mysql" || d.Kind == "postgres") && d.TLSKnown && !d.TLS:
		return []Finding{observed("medium", d.label()+" without encryption in transit",
			"The server does not offer TLS, so logins and query data cross the network in clear text for anyone on the path.",
			"Enable TLS on the database and require encrypted connections from clients.")}
	}
	return nil
}

// --- MongoDB wire helpers ---

func opMsg(doc []byte) []byte {
	var b bytes.Buffer
	body := make([]byte, 5+len(doc)) // flagBits (4) + section kind (1) + doc
	copy(body[5:], doc)
	total := 16 + len(body)
	write32(&b, int32(total))
	write32(&b, 1)    // requestID
	write32(&b, 0)    // responseTo
	write32(&b, 2013) // OP_MSG
	b.Write(body)
	return b.Bytes()
}

func bsonListDatabases() []byte {
	var body bytes.Buffer
	body.WriteByte(0x10) // int32
	body.WriteString("listDatabases")
	body.WriteByte(0)
	write32(&body, 1)
	body.WriteByte(0x08) // bool
	body.WriteString("nameOnly")
	body.WriteByte(0)
	body.WriteByte(1)
	body.WriteByte(0x02) // string
	body.WriteString("$db")
	body.WriteByte(0)
	write32(&body, int32(len("admin")+1))
	body.WriteString("admin")
	body.WriteByte(0)

	var doc bytes.Buffer
	write32(&doc, int32(4+body.Len()+1))
	doc.Write(body.Bytes())
	doc.WriteByte(0)
	return doc.Bytes()
}

// bsonOK returns true when the document carries ok == 1 (a successful reply).
func bsonOK(doc []byte) bool {
	if len(doc) < 5 {
		return false
	}
	p := doc[4 : len(doc)-1] // strip length prefix and terminator
	for len(p) > 0 {
		typ := p[0]
		p = p[1:]
		nul := bytes.IndexByte(p, 0)
		if nul < 0 {
			return false
		}
		name := string(p[:nul])
		p = p[nul+1:]
		var vlen int
		switch typ {
		case 0x01, 0x12, 0x09: // double, int64, datetime
			vlen = 8
		case 0x10: // int32
			vlen = 4
		case 0x08: // bool
			vlen = 1
		case 0x0A: // null
			vlen = 0
		case 0x02: // string
			if len(p) < 4 {
				return false
			}
			vlen = 4 + int(binary.LittleEndian.Uint32(p))
		case 0x03, 0x04: // embedded doc / array
			if len(p) < 4 {
				return false
			}
			vlen = int(binary.LittleEndian.Uint32(p))
		default:
			return false // unknown type: give up safely
		}
		if vlen > len(p) {
			return false
		}
		if name == "ok" && typ == 0x01 {
			return binary.LittleEndian.Uint64(p[:8]) == 0x3FF0000000000000 // 1.0
		}
		p = p[vlen:]
	}
	return false
}

func write32(w io.Writer, v int32) {
	_ = binary.Write(w, binary.LittleEndian, v)
}

// esFinding flags an Elasticsearch node that answers an unauthenticated request
// with its own details (the "You Know, for Search" tagline).
func esFinding(h *httpResult) []Finding {
	if h.Status != 200 || !strings.Contains(h.Body, "You Know, for Search") {
		return nil
	}
	return []Finding{observed("critical", "Elasticsearch reachable without authentication",
		"The cluster answered an unauthenticated request with its node and version details, so its indexes can likely be read and changed by anyone who reaches this port.",
		"Enable the security features (authentication and TLS), and allow only trusted addresses by firewall.")}
}
