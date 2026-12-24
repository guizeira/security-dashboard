package handlers

import (
	"bufio"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
)

var errMailProto = errors.New("mail: unexpected greeting")

func addrPort(t *Target, port int) string {
	return net.JoinHostPort(t.PrimaryAddr().String(), strconv.Itoa(port))
}

func writeLine(w io.Writer, s string) error {
	_, err := io.WriteString(w, s+"\r\n")
	return err
}

func readLine(br *bufio.Reader) (string, error) {
	raw, err := br.ReadSlice('\n')
	if err != nil && len(raw) == 0 {
		return "", err
	}
	if len(raw) > 8<<10 {
		return "", errors.New("wire: line too long")
	}
	return strings.TrimRight(string(raw), "\r\n"), nil
}

// readMailLines reads an SMTP-style reply ("250-cap" ... "250 last") and
// returns the text after each code. It fails if the first code is not want.
func readMailLines(br *bufio.Reader, want int) ([]string, error) {
	var out []string
	for i := 0; i < 64; i++ {
		line, err := readLine(br)
		if err != nil {
			return out, err
		}
		if len(line) < 3 {
			return out, errMailProto
		}
		if code, err := strconv.Atoi(line[:3]); err != nil || (i == 0 && code != want) {
			return out, errMailProto
		}
		if len(line) > 4 {
			out = append(out, line[4:])
		}
		if len(line) == 3 || line[3] == ' ' { // last line
			break
		}
	}
	return out, nil
}

// readUntilTag joins untagged IMAP lines ("* ...") until the tagged reply.
func readUntilTag(br *bufio.Reader, tag string) string {
	var b strings.Builder
	for i := 0; i < 64; i++ {
		line, err := readLine(br)
		if err != nil {
			break
		}
		if strings.HasPrefix(line, tag) {
			break
		}
		b.WriteString(line)
		b.WriteByte(' ')
	}
	return b.String()
}

// readMultiline reads a POP3 CAPA list, terminated by a "." line. A "-ERR"
// reply (CAPA unsupported) yields no lines.
func readMultiline(br *bufio.Reader) []string {
	first, err := readLine(br)
	if err != nil || !strings.HasPrefix(first, "+OK") {
		return nil
	}
	var out []string
	for i := 0; i < 128; i++ {
		line, err := readLine(br)
		if err != nil || line == "." {
			break
		}
		out = append(out, line)
	}
	return out
}

// readBulk reads a RESP bulk string ("$<n>\r\n<payload>") into its lines. Any
// other reply yields nothing.
func readBulk(br *bufio.Reader) []string {
	head, err := readLine(br)
	if err != nil || !strings.HasPrefix(head, "$") {
		return nil
	}
	n, err := strconv.Atoi(head[1:])
	if err != nil || n <= 0 || n > 1<<20 {
		return nil
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(br, buf); err != nil {
		return nil
	}
	return strings.Split(string(buf), "\n")
}
