package main

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// maxLogBytes keeps each category log bounded; rotation is byte-counted while
// writing, so no periodic stat is needed.
const maxLogBytes = 1 << 20

var urlRe = regexp.MustCompile(`https?://[^\s"']+`)

// Logger writes `nakedsb` prefixed lines with redaction and single-file
// rotation. Secrets (panel key, remote link) never reach a log line.
type Logger struct {
	mu      sync.Mutex
	p       *pathsShim
	secrets []string
}

type pathsShim struct {
	dir string
}

// NewLogger creates a logger over the logs directory.
func NewLogger(dir string) *Logger { return &Logger{p: &pathsShim{dir: dir}} }

// AddSecret registers a string that must never be written to a log. The list is
// de-duplicated by content: rebuildEffective registers the panel secret on every
// config change, and an unbounded list would grow for the whole uptime of the
// daemon.
func (l *Logger) AddSecret(s string) {
	if s == "" {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, have := range l.secrets {
		if have == s {
			return
		}
	}
	l.secrets = append(l.secrets, s)
}

// Redact removes URLs (keeping only scheme+host) and registered secrets.
func (l *Logger) Redact(s string) string {
	l.mu.Lock()
	secrets := append([]string(nil), l.secrets...)
	l.mu.Unlock()
	out := urlRe.ReplaceAllStringFunc(s, func(u string) string {
		i := strings.Index(u, "://")
		if i <= 0 {
			return u
		}
		scheme, rest := u[:i+3], u[i+3:]
		// Credentials before the host are dropped, never logged.
		if at := strings.Index(rest, "@"); at >= 0 {
			if cut := strings.IndexAny(rest, "/?#"); cut < 0 || at < cut {
				rest = rest[at+1:]
			}
		}
		if cut := strings.IndexAny(rest, "/?#"); cut >= 0 {
			return scheme + rest[:cut] + "/…"
		}
		return scheme + rest
	})
	for _, sec := range secrets {
		if len(sec) >= 8 {
			out = strings.ReplaceAll(out, sec, "***")
		}
	}
	return out
}

var levelOrder = map[string]int{"debug": 0, "info": 1, "warn": 2, "error": 3}

// Log appends one line to <category>.log.
func (l *Logger) Log(category, level, format string, args ...any) {
	if l == nil {
		return
	}
	msg := l.Redact(fmt.Sprintf(format, args...))
	line := fmt.Sprintf("%s nakedsb[%s] %s %s\n",
		time.Now().Format("2006-01-02T15:04:05Z07:00"), category, strings.ToUpper(level), msg)

	l.mu.Lock()
	defer l.mu.Unlock()
	if err := os.MkdirAll(l.p.dir, 0o700); err != nil {
		return
	}
	path := filepath.Join(l.p.dir, category+".log")
	st, err := os.Stat(path)
	if err == nil && st.Size() > maxLogBytes {
		_ = os.Rename(path, path+".1")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.WriteString(line)
}

// Tail returns the last n lines of a log category, filtered by minimum level.
func (l *Logger) Tail(category, level string, n int) ([]string, error) {
	if n <= 0 {
		n = 50
	}
	path := filepath.Join(l.p.dir, category+".log")
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	min := levelOrder["debug"]
	if v, ok := levelOrder[level]; ok && level != "" {
		min = v
	}
	var lines []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 256*1024)
	for sc.Scan() {
		line := sc.Text()
		if level != "" {
			cur := "info"
			for _, lv := range []string{"DEBUG", "INFO", "WARN", "ERROR"} {
				if strings.Contains(line, " "+lv+" ") {
					cur = strings.ToLower(lv)
					break
				}
			}
			if levelOrder[cur] < min {
				continue
			}
		}
		lines = append(lines, line)
	}
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return lines, nil
}
