// Package stack reports which address families the running kernel can actually
// provide, so that configuration derivation and the data plane agree about IPv6.
//
// The answer is evidence based. A missing, empty or unreadable proc entry is
// never read as "IPv6 disabled": an unreadable entry is an error, and only
// positive evidence (the sysctl switch, a real IPv6 address, or a readable
// kernel protocol table with no IPv6 protocol at all) decides the result.
package stack

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// ProcRoot is the production procfs mount point. Tests pass a virtual root.
const ProcRoot = "/proc"

// The only proc entries consulted. They are relative to the proc root and are
// read in this order: the sysctl switch is authoritative, the others are
// corroborating evidence used only when the switch is absent.
const (
	relDisableIPv6 = "sys/net/ipv6/conf/all/disable_ipv6"
	relIfInet6     = "net/if_inet6"
	relProtocols   = "net/protocols"
)

// Source names the piece of evidence a decision was based on.
type Source string

// Evidence sources.
const (
	SourceDisableIPv6 Source = "disable_ipv6"
	SourceIfInet6     Source = "if_inet6"
	SourceProtocols   Source = "protocols"
)

// Evidence records why the IPv6 answer was given. It is meant for logs: a
// wrong family decision is only diagnosable if the reason is recorded.
type Evidence struct {
	IPv6   bool   `json:"ipv6"`
	Source Source `json:"source"`
	Detail string `json:"detail"`
}

func (e Evidence) String() string {
	state := "IPv6 可用"
	if !e.IPv6 {
		state = "IPv6 不可用"
	}
	return fmt.Sprintf("%s（依据 %s: %s）", state, e.Source, e.Detail)
}

// IPv6 reports whether the kernel has a usable IPv6 stack.
//
// procRoot is the procfs mount point ("/proc" in production, a temporary
// directory in tests). The returned bool is meaningful only when error is nil;
// on error the value is false and must not be used.
func IPv6(procRoot string) (bool, error) {
	ev, err := IPv6Evidence(procRoot)
	if err != nil {
		return false, err
	}
	return ev.IPv6, nil
}

// IPv6Evidence is IPv6 plus the reason for the answer.
func IPv6Evidence(procRoot string) (Evidence, error) {
	root, err := cleanRoot(procRoot)
	if err != nil {
		return Evidence{}, err
	}

	// 1. The authoritative switch. "1" means the stack is disabled, "0" means it
	//    is enabled. Anything else is unexpected and is reported, never guessed.
	v, st, rerr := readProc(root, relDisableIPv6)
	switch st {
	case readOK:
		switch v {
		case "1":
			return Evidence{IPv6: false, Source: SourceDisableIPv6, Detail: relDisableIPv6 + " = 1"}, nil
		case "0":
			return Evidence{IPv6: true, Source: SourceDisableIPv6, Detail: relDisableIPv6 + " = 0"}, nil
		}
		return Evidence{}, fmt.Errorf("%s 内容异常 %q，无法判定 IPv6 状态", relDisableIPv6, clip(v))
	case readDenied:
		return Evidence{}, fmt.Errorf("没有权限读取 %s: %w", relDisableIPv6, rerr)
	case readFailed:
		return Evidence{}, fmt.Errorf("读取 %s 失败: %w", relDisableIPv6, rerr)
	}

	// The sysctl is missing (kernel built without IPv6, or procfs not mounted).
	// Fall back to locally readable evidence, never to "missing means disabled".

	// 2. A single IPv6 address on any interface proves the stack exists.
	v, st, rerr = readProc(root, relIfInet6)
	switch st {
	case readOK:
		if n := countIfInet6(v); n > 0 {
			return Evidence{IPv6: true, Source: SourceIfInet6,
				Detail: fmt.Sprintf("%s 列出 %d 个 IPv6 地址", relIfInet6, n)}, nil
		}
		// An empty table only means "no address configured"; an enabled stack
		// without addresses is normal, so this is not evidence of a disable.
	case readDenied:
		return Evidence{}, fmt.Errorf("没有权限读取 %s: %w", relIfInet6, rerr)
	case readFailed:
		return Evidence{}, fmt.Errorf("读取 %s 失败: %w", relIfInet6, rerr)
	}

	// 3. The kernel protocol table. When it is readable and lists protocols but
	//    none of them is an IPv6 protocol, the kernel really has no IPv6 stack.
	v, st, rerr = readProc(root, relProtocols)
	switch st {
	case readOK:
		if n := countProtocols(v); n > 0 {
			if hasV6Protocol(v) {
				return Evidence{IPv6: true, Source: SourceProtocols,
					Detail: fmt.Sprintf("%s 的 %d 项协议中包含 IPv6 协议", relProtocols, n)}, nil
			}
			return Evidence{IPv6: false, Source: SourceProtocols,
				Detail: fmt.Sprintf("%s 的 %d 项协议中没有任何 IPv6 协议", relProtocols, n)}, nil
		}
		// Empty protocol table: not conclusive either way.
	case readDenied:
		return Evidence{}, fmt.Errorf("没有权限读取 %s: %w", relProtocols, rerr)
	case readFailed:
		return Evidence{}, fmt.Errorf("读取 %s 失败: %w", relProtocols, rerr)
	}

	return Evidence{}, fmt.Errorf("无法判定 IPv6 协议栈状态: %s 不存在，且 %s 与 %s 均不足以证明协议栈缺失（不会把缺失或空白当作禁用）",
		relDisableIPv6, relIfInet6, relProtocols)
}

// cleanRoot normalises the proc root. An empty root means the production mount.
func cleanRoot(procRoot string) (string, error) {
	root := strings.TrimSpace(procRoot)
	if root == "" {
		root = ProcRoot
	}
	if strings.ContainsRune(root, '\x00') {
		return "", errors.New("proc 根目录包含非法字符")
	}
	clean := filepath.Clean(root)
	if !filepath.IsAbs(clean) {
		return "", fmt.Errorf("proc 根目录必须是绝对路径: %q", procRoot)
	}
	return clean, nil
}

// read states of one proc entry.
type readState int

const (
	readOK readState = iota
	readMissing
	readDenied
	readFailed
)

// readProc reads one entry below the proc root. Only "does not exist" is
// reported as missing; permission problems and every other failure are errors,
// because an entry we are not allowed to read says nothing about the stack.
func readProc(root, rel string) (string, readState, error) {
	data, err := os.ReadFile(filepath.Join(root, rel))
	if err == nil {
		return strings.TrimSpace(string(data)), readOK, nil
	}
	switch {
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, syscall.ENOTDIR):
		return "", readMissing, nil
	case errors.Is(err, fs.ErrPermission):
		return "", readDenied, err
	}
	return "", readFailed, err
}

// countIfInet6 counts address lines. A line is "addr ifindex prefix scope flags
// name"; anything with at least an address and an index counts.
func countIfInet6(body string) int {
	n := 0
	for _, line := range strings.Split(body, "\n") {
		if len(strings.Fields(line)) >= 2 {
			n++
		}
	}
	return n
}

// countProtocols counts the rows of /proc/net/protocols, skipping the header.
func countProtocols(body string) int {
	n := 0
	for _, line := range strings.Split(body, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || f[0] == "protocol" {
			continue
		}
		n++
	}
	return n
}

// hasV6Protocol reports whether the table lists any IPv6 protocol. Real kernels
// use names such as TCPv6, UDPv6, RAWv6, ICMPv6 and PINGv6.
func hasV6Protocol(body string) bool {
	for _, line := range strings.Split(body, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		name := strings.ToLower(f[0])
		if strings.Contains(name, "ipv6") || strings.HasSuffix(name, "v6") {
			return true
		}
	}
	return false
}

// clip shortens unexpected file content for an error message.
func clip(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 32 {
		return s[:32] + "…"
	}
	return s
}
