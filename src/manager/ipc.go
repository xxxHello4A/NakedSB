package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"
	"time"
)

// Request is one client → daemon command. Arguments are always passed as an
// array; nothing is ever concatenated into a shell command.
type Request struct {
	Verb string   `json:"verb"`
	Args []string `json:"args,omitempty"`
	OpID string   `json:"op_id,omitempty"`
}

// ErrorInfo is the CLI error contract: stage, cause, retryable, hint.
type ErrorInfo struct {
	Stage     string   `json:"stage"`
	Kind      string   `json:"kind,omitempty"`
	Cause     string   `json:"cause"`
	Retryable bool     `json:"retryable"`
	Hint      string   `json:"hint,omitempty"`
	Detail    []string `json:"detail,omitempty"`
}

func (e *ErrorInfo) Error() string { return e.Stage + ": " + e.Cause }

// Response is the daemon → client reply.
type Response struct {
	OK       bool            `json:"ok"`
	OpID     string          `json:"op_id,omitempty"`
	Revision int64           `json:"revision,omitempty"`
	Output   string          `json:"output,omitempty"`
	JSON     json.RawMessage `json:"json,omitempty"`
	Error    *ErrorInfo      `json:"error,omitempty"`
}

const maxRequestBytes = 256 * 1024

// maxResponseBytes bounds a reply read by the client. Responses (logs, status,
// doctor) are allowed to be larger than requests; the request side keeps its
// stricter limit.
const maxResponseBytes = 2 * 1024 * 1024

// writeLine sends one JSON document followed by a newline.
func writeLine(conn net.Conn, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	_, err = conn.Write(data)
	return err
}

// readLine reads one JSON document with the request limit (256 KB).
func readLine(conn net.Conn) ([]byte, error) { return readLineLimit(conn, maxRequestBytes) }

// readLineLimit reads one newline-terminated JSON document up to limit bytes.
func readLineLimit(conn net.Conn, limit int) ([]byte, error) {
	r := bufio.NewReaderSize(conn, 4096)
	var buf []byte
	for {
		chunk, err := r.ReadSlice('\n')
		buf = append(buf, chunk...)
		if err == nil {
			return buf, nil
		}
		if err == bufio.ErrBufferFull {
			if len(buf) > limit {
				return nil, errors.New("消息过大")
			}
			continue
		}
		if len(buf) > 0 {
			return buf, nil
		}
		return nil, err
	}
}

// peerUID returns the uid of a unix socket peer (SO_PEERCRED).
func peerUID(conn *net.UnixConn) (int, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return -1, err
	}
	var uid int
	var serr error
	if err := raw.Control(func(fd uintptr) {
		cred, err := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
		if err != nil {
			serr = err
			return
		}
		uid = int(cred.Uid)
	}); err != nil {
		return -1, err
	}
	return uid, serr
}

// callDaemon sends one request to the running daemon.
func callDaemon(socket string, req Request, timeout time.Duration) (*Response, error) {
	if timeout <= 0 {
		timeout = 180 * time.Second
	}
	conn, err := net.DialTimeout("unix", socket, 3*time.Second)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	uc, ok := conn.(*net.UnixConn)
	if ok {
		uid, err := peerUID(uc)
		if err != nil || uid != 0 {
			return nil, fmt.Errorf("对端 uid=%d 不受信任", uid)
		}
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if err := writeLine(conn, req); err != nil {
		return nil, err
	}
	data, err := readLineLimit(conn, maxResponseBytes)
	if err != nil {
		return nil, err
	}
	var resp Response
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, errors.New("管理器回复无法解析")
	}
	return &resp, nil
}

// daemonSocketReady reports whether something is listening on the socket.
func daemonSocketReady(socket string) bool {
	conn, err := net.DialTimeout("unix", socket, 300*time.Millisecond)
	if err != nil {
		return false
	}
	conn.Close()
	if st, err := os.Stat(socket); err == nil {
		return st.Mode()&os.ModeSocket != 0
	}
	return true
}
