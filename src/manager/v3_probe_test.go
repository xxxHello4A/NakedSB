package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"nakedsb.local/manager/internal/config"
)

// cannedConn is a net.Conn with a fixed read buffer and a discarded write side,
// so the proxy handshake can be exercised without a socket.
type cannedConn struct {
	r      *bytes.Reader
	closed bool
}

func newCannedConn(response string) *cannedConn {
	return &cannedConn{r: bytes.NewReader([]byte(response))}
}

func (c *cannedConn) Read(p []byte) (int, error)       { return c.r.Read(p) }
func (c *cannedConn) Write(p []byte) (int, error)      { return len(p), nil }
func (c *cannedConn) Close() error                     { c.closed = true; return nil }
func (c *cannedConn) LocalAddr() net.Addr              { return probeAddr("local") }
func (c *cannedConn) RemoteAddr() net.Addr             { return probeAddr("remote") }
func (c *cannedConn) SetDeadline(time.Time) error      { return nil }
func (c *cannedConn) SetReadDeadline(time.Time) error  { return nil }
func (c *cannedConn) SetWriteDeadline(time.Time) error { return nil }

type probeAddr string

func (a probeAddr) Network() string { return "tcp" }
func (a probeAddr) String() string  { return string(a) }

// writeProcNet writes a fake kernel socket table with one bound socket.
func writeProcNet(t *testing.T, procRoot, table, localAddr, state string) {
	t.Helper()
	dir := filepath.Join(procRoot, "net")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	line := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   0: " + localAddr + " 00000000:0000 " + state + " 00000000:00000000 00:00000000 00000000     0        0 12345 1 0000000000000000 100 0 0 10 0\n"
	if err := os.WriteFile(filepath.Join(dir, table), []byte(line), 0o644); err != nil {
		t.Fatal(err)
	}
}

// bothListeners prepares a proc root in which the transparent port listens on
// TCP and UDP.
func bothListeners(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	portHex := fmt.Sprintf("0100007F:%04X", config.TProxyPort)
	writeProcNet(t, root, "tcp", portHex, "0A")
	writeProcNet(t, root, "udp", portHex, "07")
	return root
}

func TestProbeFixedDocumentAndSuccess(t *testing.T) {
	var mu sync.Mutex
	var dialed []string
	env := probeEnv{
		procRoot: bothListeners(t),
		dial: func(ctx context.Context, addr string) (net.Conn, error) {
			mu.Lock()
			dialed = append(dialed, addr)
			mu.Unlock()
			if addr == "127.0.0.1:7890" {
				return newCannedConn("HTTP/1.1 200 Connection established\r\n\r\n"), nil
			}
			return newCannedConn(""), nil
		},
		lookup: func(ctx context.Context, host string) ([]string, error) {
			if host != "www.gstatic.com" {
				t.Errorf("固定目标域名不符: %q", host)
			}
			return []string{"203.0.113.7", "203.0.113.7", "2001:db8::1"}, nil
		},
		now: func() time.Time { return time.Unix(1700000000, 0) },
	}
	doc := runProbe(env)
	if !doc.OK {
		t.Fatalf("四项都应成功: %+v", doc)
	}
	if doc.TestedAt != 1700000000 {
		t.Errorf("tested_at 不符: %d", doc.TestedAt)
	}
	for name, item := range map[string]ProbeResult{"ingress": doc.Ingress, "dns": doc.DNS, "direct": doc.Direct, "proxy": doc.Proxy} {
		if !item.OK || item.Detail == "" || item.MS < 0 {
			t.Errorf("%s 结果不完整: %+v", name, item)
		}
	}
	if !strings.Contains(doc.Ingress.Detail, fmt.Sprintf("透明端口 %d TCP/UDP 均已监听", config.TProxyPort)) {
		t.Errorf("入口详情应说明透明端口监听: %q", doc.Ingress.Detail)
	}
	if !strings.Contains(doc.DNS.Detail, "2 条记录") {
		t.Errorf("DNS 只应报告条数: %q", doc.DNS.Detail)
	}
	if !strings.Contains(doc.Direct.Detail, "直连固定国内目标 443 成功") {
		t.Errorf("直连详情应说明固定国内目标端口: %q", doc.Direct.Detail)
	}
	if !strings.Contains(doc.Proxy.Detail, "CONNECT 固定目标 443 成功") {
		t.Errorf("代理详情应说明固定目标端口: %q", doc.Proxy.Detail)
	}
	text := probeText(doc)
	// No address, no host name, no credential may appear anywhere — including
	// the fixed domestic IPv4 literal used by the direct measurement.
	for _, secret := range []string{"203.0.113.7", "2001:db8::1", "223.5.5.5", "gstatic", "http://", "https://"} {
		if strings.Contains(text, secret) {
			t.Errorf("probe 输出泄漏地址/域名 %q: %q", secret, text)
		}
	}
	// The direct item dials the fixed domestic IPv4 literal (no name, no
	// resolver); the overseas name is only used by DNS and the proxy tunnel.
	if probeDirectTarget != "223.5.5.5:443" {
		t.Fatalf("直连目标必须是固定国内 IPv4，实际 %q", probeDirectTarget)
	}
	mu.Lock()
	joined := strings.Join(dialed, ",")
	mu.Unlock()
	for _, want := range []string{"127.0.0.1:7890", probeDirectTarget} {
		if !strings.Contains(joined, want) {
			t.Errorf("探测未连接 %q: %s", want, joined)
		}
	}
	if strings.Contains(joined, "www.gstatic.com") {
		t.Errorf("直连探测不得再连海外域名: %s", joined)
	}

	// The JSON document must carry exactly the contract fields.
	js, err := marshalJSON(doc)
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(js, &raw); err != nil {
		t.Fatal(err)
	}
	if len(raw) != 6 {
		t.Fatalf("顶层字段必须严格为 6 个: %v", keysOf(raw))
	}
	for _, k := range []string{"ok", "tested_at", "ingress", "dns", "direct", "proxy"} {
		if _, ok := raw[k]; !ok {
			t.Fatalf("缺少字段 %q: %v", k, keysOf(raw))
		}
	}
	var item map[string]json.RawMessage
	if err := json.Unmarshal(raw["proxy"], &item); err != nil {
		t.Fatal(err)
	}
	if len(item) != 3 {
		t.Fatalf("单项字段必须严格为 ok/ms/detail: %v", keysOf(item))
	}
	for _, k := range []string{"ok", "ms", "detail"} {
		if _, ok := item[k]; !ok {
			t.Fatalf("单项缺少 %q", k)
		}
	}
}

func keysOf(m map[string]json.RawMessage) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// Every failure is a fixed Chinese reason: resolver and dialer messages (which
// carry addresses) never reach the document.
func TestProbeFailuresAreDesensitised(t *testing.T) {
	refused := &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}
	env := probeEnv{
		procRoot: t.TempDir(), // no listener tables: listening is reported as absent
		dial: func(ctx context.Context, addr string) (net.Conn, error) {
			if addr == "127.0.0.1:7890" {
				return nil, refused
			}
			return nil, fmt.Errorf("dial tcp 198.51.100.9:443: i/o timeout: %w", context.DeadlineExceeded)
		},
		lookup: func(ctx context.Context, host string) ([]string, error) {
			return nil, fmt.Errorf("lookup %s on 10.9.8.7:53: no such host", host)
		},
		now: time.Now,
	}
	doc := runProbe(env)
	if doc.OK {
		t.Fatal("全部失败时 ok 必须为 false")
	}
	if doc.Ingress.OK || doc.DNS.OK || doc.Direct.OK || doc.Proxy.OK {
		t.Fatalf("失败项不得报告成功: %+v", doc)
	}
	if !strings.Contains(doc.Ingress.Detail, "连接被拒绝") {
		t.Errorf("入口拒绝应给出固定原因: %q", doc.Ingress.Detail)
	}
	if !strings.Contains(doc.Direct.Detail, "超时（3 秒）") || !strings.Contains(doc.Direct.Detail, "直连固定国内目标 443 失败") {
		t.Errorf("直连超时应给出固定原因: %q", doc.Direct.Detail)
	}
	if !strings.Contains(doc.Proxy.Detail, "连接被拒绝") {
		t.Errorf("代理失败应给出固定原因: %q", doc.Proxy.Detail)
	}
	text := probeText(doc)
	for _, leak := range []string{"198.51.100.9", "10.9.8.7", "223.5.5.5", "no such host", "i/o timeout", "gstatic", "dial tcp", "lookup"} {
		if strings.Contains(text, leak) {
			t.Errorf("失败原因泄漏底层信息 %q: %q", leak, text)
		}
	}
	if !strings.Contains(doc.DNS.Detail, "解析固定目标失败") {
		t.Errorf("DNS 失败原因不符: %q", doc.DNS.Detail)
	}
}

// A proxy that answers with a non-200 status is reported with the status code
// only, and an unparsable answer never echoes the payload.
func TestProbeProxyStatusHandling(t *testing.T) {
	cases := []struct {
		response string
		want     string
		ok       bool
	}{
		{"HTTP/1.1 200 Connection established\r\n\r\n", "CONNECT 固定目标 443 成功", true},
		{"HTTP/1.1 403 Forbidden\r\n\r\n", "状态码 403", false},
		{"HTTP/1.0 502 Bad Gateway\r\n\r\n", "状态码 502", false},
		{"SSH-2.0-OpenSSH_9.0\r\n", "无法解析", false},
		{"", "未收到 CONNECT 响应", false},
	}
	for _, tc := range cases {
		env := probeEnv{
			procRoot: t.TempDir(),
			dial: func(ctx context.Context, addr string) (net.Conn, error) {
				return newCannedConn(tc.response), nil
			},
			lookup: func(ctx context.Context, host string) ([]string, error) { return []string{"203.0.113.1"}, nil },
			now:    time.Now,
		}
		doc := runProbe(env)
		if doc.Proxy.OK != tc.ok {
			t.Errorf("响应 %q 的判定不符: %+v", tc.response, doc.Proxy)
		}
		if !strings.Contains(doc.Proxy.Detail, tc.want) {
			t.Errorf("响应 %q 的详情应包含 %q: %q", tc.response, tc.want, doc.Proxy.Detail)
		}
		if strings.Contains(doc.Proxy.Detail, "Forbidden") || strings.Contains(doc.Proxy.Detail, "Gateway") || strings.Contains(doc.Proxy.Detail, "OpenSSH") {
			t.Errorf("不得回显代理响应文本: %q", doc.Proxy.Detail)
		}
	}
}

// Each measurement is bounded by its fixed timeout, and they run concurrently:
// a black-holed network costs the longest timeout, not the sum.
func TestProbeTimeoutsAreBoundedAndConcurrent(t *testing.T) {
	block := func(ctx context.Context, _ string) (net.Conn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	env := probeEnv{
		procRoot: t.TempDir(),
		dial:     block,
		lookup: func(ctx context.Context, _ string) ([]string, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		},
		now: time.Now,
	}
	start := time.Now()
	doc := runProbe(env)
	elapsed := time.Since(start)
	if doc.OK {
		t.Fatal("全部超时不得报告成功")
	}
	if elapsed > 6*time.Second {
		t.Fatalf("四项应并发且受固定超时约束，实际耗时 %s", elapsed)
	}
	if elapsed < 3500*time.Millisecond {
		t.Fatalf("代理超时（4s）不应被提前判失败: %s", elapsed)
	}
	wants := map[string]struct {
		item ProbeResult
		min  int
		text string
	}{
		"ingress": {doc.Ingress, 1800, "超时（2 秒）"},
		"dns":     {doc.DNS, 2800, "超时（3 秒）"},
		"direct":  {doc.Direct, 2800, "超时（3 秒）"},
		"proxy":   {doc.Proxy, 3800, "超时（4 秒）"},
	}
	for name, w := range wants {
		if !strings.Contains(w.item.Detail, w.text) {
			t.Errorf("%s 的详情应报固定超时原因 %q: %q", name, w.text, w.item.Detail)
		}
		if w.item.MS < w.min || w.item.MS > 6000 {
			t.Errorf("%s 的耗时应在超时附近: %d ms", name, w.item.MS)
		}
	}
}

// The CLI serves probe without a daemon, writes nothing and emits the contract
// JSON with --json.
func TestProbeOfflineCLIWritesNothing(t *testing.T) {
	p := testPaths(t)
	origEnv := newProbeEnv
	t.Cleanup(func() { newProbeEnv = origEnv })
	newProbeEnv = func(p config.Paths) probeEnv {
		return probeEnv{
			procRoot: bothListeners(t),
			dial: func(ctx context.Context, addr string) (net.Conn, error) {
				if addr == "127.0.0.1:7890" {
					return newCannedConn("HTTP/1.1 200 Connection established\r\n\r\n"), nil
				}
				return newCannedConn(""), nil
			},
			lookup: func(ctx context.Context, host string) ([]string, error) { return []string{"203.0.113.7"}, nil },
			now:    func() time.Time { return time.Unix(1700000001, 0) },
		}
	}
	code, out := capture(t, func() int { return runAt(p, []string{"probe", "--json"}) })
	if code != 0 {
		t.Fatalf("离线 probe 失败: %s", out)
	}
	var doc ProbeDoc
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("--json 输出不是 probe 文档: %v\n%s", err, out)
	}
	if !doc.OK || doc.TestedAt != 1700000001 || !doc.Proxy.OK {
		t.Fatalf("JSON 内容不符: %+v", doc)
	}
	if _, err := os.Stat(p.State); !os.IsNotExist(err) {
		t.Fatalf("probe 不得写状态文件: %v", err)
	}

	code, out = capture(t, func() int { return runAt(p, []string{"probe"}) })
	if code != 0 || !strings.Contains(out, "probe.ok=true") || !strings.Contains(out, "ingress.detail=") {
		t.Fatalf("文本输出不符: %s", out)
	}
}
