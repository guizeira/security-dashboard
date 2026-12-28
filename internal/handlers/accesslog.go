package handlers

import (
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
	"time"
)

// Access log: who asked for what. One line per API call, appended to
// ACCESS_LOG_PATH when the variable is set; otherwise the log is a no-op.
// Format: "RFC3339-UTC client endpoint target".

var (
	accessLogOnce sync.Once
	accessLogMu   sync.Mutex
	accessLogFile *os.File
)

func openAccessLog() {
	path := os.Getenv("ACCESS_LOG_PATH")
	if path == "" {
		return
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		log.Printf("access log: %v", err)
		return
	}
	accessLogFile = f
}

func LogAccess(client, endpoint, target string) {
	accessLogOnce.Do(openAccessLog)
	if accessLogFile == nil {
		return
	}
	target = sanitizeField(target)
	if target == "" {
		target = "-"
	}
	line := fmt.Sprintf("%s %s %s %s\n",
		time.Now().UTC().Format(time.RFC3339),
		sanitizeField(client),
		sanitizeField(endpoint),
		target,
	)
	accessLogMu.Lock()
	defer accessLogMu.Unlock()
	if _, err := accessLogFile.WriteString(line); err != nil {
		log.Printf("access log write: %v", err)
	}
}

// sanitizeField trims whitespace and caps the length so a crafted input
// cannot produce multi-line or oversized log entries.
func sanitizeField(s string) string {
	s = strings.TrimSpace(s)
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' {
			return ' '
		}
		return r
	}, s)
	if len(s) > 256 {
		s = s[:256]
	}
	return s
}
