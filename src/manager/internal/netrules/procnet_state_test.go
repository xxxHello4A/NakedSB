package netrules

import (
	"strings"
	"testing"
)

// normalizeProcNetState: the standard TCP/UDP states only use the low bits.
// OPLUS/ColorOS kernels OR 0x80 onto IP_TRANSPARENT sockets (0x8A, 0x87), so the
// high bit must be masked off before comparing with 0A/07 — while a real
// non-listening state with the same high bit (0x81) must stay non-listening.
func TestNormalizeProcNetState(t *testing.T) {
	cases := []struct{ in, want string }{
		{"0A", "0A"},
		{"0a", "0A"},
		{"07", "07"},
		{"01", "01"},
		{"8A", "0A"},
		{"8a", "0A"},
		{"87", "07"},
		{"87", "07"},
		{"81", "01"},
		{"82", "02"},
		{"8A", "0A"},
		{"FF", "7F"},
		{"ZZ", "ZZ"}, // unparsable: uppercased as-is, never matches 0A/07
		{"", ""},
	}
	for _, c := range cases {
		if got := normalizeProcNetState(c.in); got != c.want {
			t.Errorf("normalizeProcNetState(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// ParseProcNet applies the normalisation so every consumer (listeners, probe,
// panel port check) compares the same canonical state.
func TestParseProcNetNormalisesVendorState(t *testing.T) {
	table := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   0: 0100007F:1ED5 00000000:0000 8a 00000000:00000000 00:00000000 00000000     0        0 2001 1 0000000000000000 100 0 0 10 0\n" +
		"   1: 0100007F:1ED5 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2002 1 0000000000000000 100 0 0 10 0\n"
	ls := ParseProcNet(table, "tcp")
	if len(ls) != 2 {
		t.Fatalf("解析出 %d 条，应为 2 条", len(ls))
	}
	for i, l := range ls {
		if l.State != "0A" {
			t.Errorf("第 %d 行 State=%q，应为 0A（高位标志应被剥离）", i, l.State)
		}
	}
	u := ParseProcNet("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"+
		"   0: 0100007F:1ED5 00000000:0000 87 00000000:00000000 00:00000000 00000000     0        0 2003 1 0000000000000000 100 0 0 10 0\n", "udp")
	if len(u) != 1 || u[0].State != "07" {
		t.Fatalf("UDP 87 应归一为 07: %+v", u)
	}
}

// oplusProcRoot is the exact table layout captured on the OPLUS device in
// hybrid mode: IPv4 REDIRECT 7892 has no IP_TRANSPARENT (state 0A), every
// TPROXY socket carries the 0x80 flag (87/8A).
func oplusProcRoot(t *testing.T) string {
	t.Helper()
	return procRootNet(t, map[string]string{
		"net/tcp":  procTable(procRow{addr: v4Addr("127.0.0.1", RedirectPort), state: "0A", inode: fakeTCPInode}),
		"net/udp":  procTable(procRow{addr: v4Addr("127.0.0.1", TProxyPort), state: "87", inode: fakeUDPInode}),
		"net/tcp6": procTable(procRow{addr: v6LoopAddr(TProxyPort), state: "8A", inode: fakeTCP6Inode}),
		"net/udp6": procTable(procRow{addr: v6LoopAddr(TProxyPort), state: "87", inode: fakeUDP6Inode}),
	})
}

func TestOplusHighBitListenerStates(t *testing.T) {
	f := newFake()
	m, _ := newHybridManagerWithRoot(t, f, oplusProcRoot(t))
	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("OPLUS 高位状态字节下 Apply 应成功: %v", err)
	}
	if !m.OwnedReady(true, true) {
		t.Fatal("OwnedReady 应把 87/8A 识别为监听")
	}
	st, err := m.Status(ctx())
	if err != nil || !st.Up() {
		t.Fatalf("Status 应为 up: state=%s problem=%s detail=%v err=%v", st.State, st.Problem, st.Detail, err)
	}
	if st.V4.Listener.Ownership != OwnerCore || st.V6.Listener.Ownership != OwnerCore {
		t.Fatalf("双栈监听归属应为核心: v4=%+v v6=%+v", st.V4.Listener, st.V6.Listener)
	}
	for ver, l := range map[int]listenerReport{4: st.V4.Listener, 6: st.V6.Listener} {
		if l.TCP != true || l.UDP != true || l.TCPOwned != true || l.UDPOwned != true {
			t.Errorf("v%d 监听明细不符合预期: %+v", ver, l)
		}
	}
}

// The same high bit on a non-listening state must not be mistaken for 0A/07:
// 0x81 = 0x01|0x80 (ESTABLISHED) stays 01 after normalisation.
func TestOplusHighBitNonListeningStateStaysClosed(t *testing.T) {
	root := procRootNet(t, map[string]string{
		"net/tcp":  procTable(procRow{addr: v4Addr("127.0.0.1", RedirectPort), state: "0A", inode: fakeTCPInode}),
		"net/udp":  procTable(procRow{addr: v4Addr("127.0.0.1", TProxyPort), state: "81", inode: fakeUDPInode}),
		"net/tcp6": procTable(procRow{addr: v6LoopAddr(TProxyPort), state: "0A", inode: fakeTCP6Inode}),
		"net/udp6": procTable(procRow{addr: v6LoopAddr(TProxyPort), state: "87", inode: fakeUDP6Inode}),
	})
	f := newFake()
	m, _ := newHybridManagerWithRoot(t, f, root)
	if m.OwnedReady(true, true) {
		t.Fatal("UDP 状态 81 不是监听态，OwnedReady 必须为 false")
	}
	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err == nil {
		t.Fatal("缺少 IPv4 UDP 监听时 Apply 必须拒绝")
	}
	if w := f.writeCommands(); len(w) != 0 {
		t.Fatalf("监听不完整时不得写入: %v", w)
	}
}

// ListenerSummary is the text written to the core log on a startup timeout.
func TestListenerSummaryNamesBothFamilies(t *testing.T) {
	f := newFake()
	m, _ := newHybridManagerWithRoot(t, f, oplusProcRoot(t))
	if err := m.Apply(ctx(), Scope{Kind: ScopeAll}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	sum := m.ListenerSummary(true, true)
	if !strings.Contains(sum, "v4:") || !strings.Contains(sum, "v6:") {
		t.Fatalf("摘要应包含双栈: %q", sum)
	}
	if !strings.Contains(sum, OwnerCore) {
		t.Fatalf("监听正常时摘要应体现归属: %q", sum)
	}

	root := procRootNet(t, map[string]string{
		"net/tcp":  procTable(procRow{addr: v4Addr("127.0.0.1", RedirectPort), state: "0A", inode: fakeTCPInode}),
		"net/udp":  procTable(procRow{addr: v4Addr("127.0.0.1", TProxyPort), state: "07", inode: fakeUDPInode}),
		"net/tcp6": procTable(procRow{addr: v6LoopAddr(TProxyPort), state: "0A", inode: fakeTCP6Inode}),
		"net/udp6": procTable(procRow{addr: v6LoopAddr(TProxyPort), state: "81", inode: fakeUDP6Inode}),
	})
	m2, _ := newHybridManagerWithRoot(t, newFake(), root)
	sum2 := m2.ListenerSummary(true, true)
	if !strings.Contains(sum2, "v6:") || !strings.Contains(sum2, "未发现透明监听") {
		t.Fatalf("缺失监听时摘要应指明协议族与原因: %q", sum2)
	}
}
