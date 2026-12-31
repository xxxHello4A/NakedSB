package stack

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeProc creates one proc entry below a fresh virtual proc root.
func writeProc(t *testing.T, root, rel, body string) {
	t.Helper()
	full := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// The authoritative switch decides, with or without the corroborating files.
func TestSysctlSwitchDecides(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
		want bool
	}{
		{"disabled", "1\n", false},
		{"enabled", "0\n", true},
		{"disabled-no-newline", "1", false},
		{"enabled-spaces", "  0 \n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeProc(t, root, relDisableIPv6, tc.body)
			// Corroborating files must not override the switch.
			writeProc(t, root, relIfInet6, "")
			got, err := IPv6(root)
			if err != nil {
				t.Fatalf("IPv6: %v", err)
			}
			if got != tc.want {
				t.Fatalf("IPv6 = %v，期望 %v", got, tc.want)
			}
		})
	}
}

// Unexpected switch content is an error: it is never read as enabled/disabled.
func TestSysctlUnexpectedContentIsError(t *testing.T) {
	for _, body := range []string{"", "\n", "2\n", "true\n", "01", "yes please\n", strings.Repeat("x", 100)} {
		root := t.TempDir()
		writeProc(t, root, relDisableIPv6, body)
		writeProc(t, root, relIfInet6, "00000000000000000000000000000001 01 80 10 80       lo\n")
		if _, err := IPv6(root); err == nil {
			t.Fatalf("内容 %q 应报错", body)
		}
	}
}

// An unreadable switch (permission denied or any other I/O failure) is an error
// and never falls back to "disabled".
func TestUnreadableSysctlIsError(t *testing.T) {
	root := t.TempDir()
	// A directory where the file belongs: reading it fails with EISDIR.
	dir := filepath.Join(root, relDisableIPv6)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Even with strong IPv6 evidence present, the failure must surface.
	writeProc(t, root, relIfInet6, "00000000000000000000000000000001 01 80 10 80       lo\n")
	writeProc(t, root, relProtocols, "protocol size sockets memory\nTCPv6 100 0 0\n")
	if _, err := IPv6(root); err == nil {
		t.Fatal("无法读取 disable_ipv6 时必须报错")
	}
	if _, err := IPv6Evidence(root); err == nil {
		t.Fatal("IPv6Evidence 也必须报错")
	}
}

// Missing switch, but a real IPv6 address exists: the stack is usable.
func TestMissingSysctlIfInet6HasAddress(t *testing.T) {
	root := t.TempDir()
	writeProc(t, root, relIfInet6, "00000000000000000000000000000001 01 80 10 80       lo\n"+
		"fe800000000000000000000000000001 02 40 20 80     wlan0\n")
	ev, err := IPv6Evidence(root)
	if err != nil {
		t.Fatalf("IPv6Evidence: %v", err)
	}
	if !ev.IPv6 || ev.Source != SourceIfInet6 {
		t.Fatalf("应依据 if_inet6 判定可用: %+v", ev)
	}
	if _, err := IPv6(root); err != nil {
		t.Fatal(err)
	}
}

// An empty if_inet6 only means "no address configured". It is not evidence of a
// disabled stack, so the protocol table has to decide.
func TestEmptyIfInet6IsNotDisabled(t *testing.T) {
	t.Run("protocols-with-v6", func(t *testing.T) {
		root := t.TempDir()
		writeProc(t, root, relIfInet6, "")
		writeProc(t, root, relProtocols, "protocol size sockets\nTCP 100 0\nTCPv6 100 0\n")
		got, err := IPv6(root)
		if err != nil {
			t.Fatalf("IPv6: %v", err)
		}
		if !got {
			t.Fatal("空 if_inet6 不得被判为禁用")
		}
	})
	t.Run("protocols-without-v6", func(t *testing.T) {
		root := t.TempDir()
		writeProc(t, root, relIfInet6, "")
		writeProc(t, root, relProtocols, "protocol size sockets memory\nTCP 100 0 0\nUDP 100 0 0\nRAW 100 0 0\n")
		ev, err := IPv6Evidence(root)
		if err != nil {
			t.Fatalf("IPv6Evidence: %v", err)
		}
		if ev.IPv6 || ev.Source != SourceProtocols {
			t.Fatalf("协议表无 IPv6 时应判为不可用: %+v", ev)
		}
	})
}

// Evidence is explicit only when the kernel still reports its protocol table.
// No protocol table at all leaves the question open, so it is an error: the
// repository's virtual proc roots (t.TempDir() with no sysctl created) land
// here and must not silently degrade a dual-stack device to IPv4-only.
func TestVirtualProcWithoutSysctlIsError(t *testing.T) {
	t.Run("empty-proc-root", func(t *testing.T) {
		root := t.TempDir()
		if _, err := IPv6(root); err == nil {
			t.Fatal("完全空的虚拟 proc 必须报错，不能当作禁用")
		}
	})
	t.Run("only-empty-if-inet6", func(t *testing.T) {
		root := t.TempDir()
		writeProc(t, root, relIfInet6, "")
		if _, err := IPv6(root); err == nil {
			t.Fatal("只有空 if_inet6 时必须报错")
		}
	})
	t.Run("header-only-protocols", func(t *testing.T) {
		root := t.TempDir()
		writeProc(t, root, relProtocols, "protocol size sockets memory\n")
		if _, err := IPv6(root); err == nil {
			t.Fatal("协议表为空时必须报错")
		}
	})
	t.Run("unreadable-if-inet6", func(t *testing.T) {
		root := t.TempDir()
		if err := os.MkdirAll(filepath.Join(root, relIfInet6), 0o700); err != nil {
			t.Fatal(err)
		}
		if _, err := IPv6(root); err == nil {
			t.Fatal("if_inet6 读取失败必须报错")
		}
	})
	// The layout the repository's other tests build: a virtual proc directory
	// below the test root, with no sysctl tree created inside it.
	t.Run("testpaths-virtual-proc", func(t *testing.T) {
		root := filepath.Join(t.TempDir(), "proc")
		if err := os.MkdirAll(root, 0o700); err != nil {
			t.Fatal(err)
		}
		if _, err := IPv6(root); err == nil {
			t.Fatal("未创建 sysctl 的虚拟 proc 必须报错，不得静默降级为 IPv4-only")
		}
		// As soon as the test does provide evidence, the answer is usable.
		writeProc(t, root, relIfInet6, "00000000000000000000000000000001 01 80 10 80       lo\n")
		got, err := IPv6(root)
		if err != nil || !got {
			t.Fatalf("有 IPv6 地址时应为可用: %v %v", got, err)
		}
		if err := os.RemoveAll(filepath.Join(root, "net")); err != nil {
			t.Fatal(err)
		}
		writeProc(t, root, relDisableIPv6, "1\n")
		got, err = IPv6(root)
		if err != nil || got {
			t.Fatalf("disable_ipv6=1 时应为不可用: %v %v", got, err)
		}
	})
}

// A kernel built without IPv6: no switch, no address table, and the protocol
// table proves the absence. This is the only "missing => disabled" path.
func TestNoStackWithExplicitEvidence(t *testing.T) {
	root := t.TempDir()
	writeProc(t, root, relProtocols, "protocol size sockets memory\nTCP 100 0 0\nUDP 100 0 0\n")
	ev, err := IPv6Evidence(root)
	if err != nil {
		t.Fatalf("IPv6Evidence: %v", err)
	}
	if ev.IPv6 {
		t.Fatal("无协议栈证据明确时应为 false")
	}
	if ev.Source != SourceProtocols || !strings.Contains(ev.String(), "IPv6 不可用") {
		t.Fatalf("证据描述不符: %+v / %s", ev, ev.String())
	}
	got, err := IPv6(root)
	if err != nil || got {
		t.Fatalf("IPv6 = %v, %v", got, err)
	}
}

// Evidence sources are reported for logs.
func TestEvidenceReportsSource(t *testing.T) {
	root := t.TempDir()
	writeProc(t, root, relDisableIPv6, "0")
	ev, err := IPv6Evidence(root)
	if err != nil {
		t.Fatal(err)
	}
	if ev.Source != SourceDisableIPv6 || !ev.IPv6 || !strings.Contains(ev.Detail, "disable_ipv6") {
		t.Fatalf("证据不符: %+v", ev)
	}
}

// The proc root argument is normalised, and a relative root is rejected.
func TestCleanRoot(t *testing.T) {
	if got, err := cleanRoot(""); err != nil || got != ProcRoot {
		t.Fatalf("空路径应回落到 %s: %q %v", ProcRoot, got, err)
	}
	if got, err := cleanRoot("  /tmp/p/  "); err != nil || got != "/tmp/p" {
		t.Fatalf("规范化失败: %q %v", got, err)
	}
	if _, err := cleanRoot("proc"); err == nil {
		t.Fatal("相对路径必须被拒绝")
	}
	if _, err := cleanRoot("/proc\x00"); err == nil {
		t.Fatal("含 NUL 的路径必须被拒绝")
	}
	if _, err := IPv6("relative/proc"); err == nil {
		t.Fatal("IPv6 应拒绝相对路径")
	}
}

// A trailing slash and a symlinked proc root are handled like any other root.
func TestTrailingSlashRoot(t *testing.T) {
	root := t.TempDir()
	writeProc(t, root, relDisableIPv6, "1\n")
	got, err := IPv6(root + "/")
	if err != nil || got {
		t.Fatalf("IPv6 = %v, %v", got, err)
	}
	link := filepath.Join(t.TempDir(), "proc-link")
	if err := os.Symlink(root, link); err != nil {
		t.Skipf("symlink 不可用: %v", err)
	}
	if got, err := IPv6(link); err != nil || got {
		t.Fatalf("符号链接根目录 IPv6 = %v, %v", got, err)
	}
}
