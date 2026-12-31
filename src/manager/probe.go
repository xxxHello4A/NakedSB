// Read-only, on-demand connectivity probe (`sb probe [--json]`).
//
// It measures four things and nothing else: the local mixed-port ingress, name
// resolution by the Go resolver, a plain TCP connection to a fixed domestic IPv4
// target (the direct item) and an HTTP CONNECT tunnel through the local proxy to
// the fixed public name used by DNS. Every measurement is bounded by a fixed
// timeout, runs only when the user asks and never writes state, rules or logs.
// Failures are reported as fixed Chinese reasons: no address, URL, credential or
// resolver message ever reaches the output.
//
// Semantics of the four items, so nobody reads more into them than they prove:
//   - ingress: the core is accepting connections on the local mixed port and the
//     transparent listener sockets exist; traffic never leaves the device.
//   - dns: the Go resolver returns at least one record for the fixed name.
//   - direct: a TCP handshake to a fixed domestic IPv4 target succeeds. The
//     target needs no name resolution and answers reliably from mainland
//     networks. When network takeover is enabled the device routing may redirect
//     this dial as well, so "direct" proves the fixed target is reachable, not
//     that the dial bypassed the proxy.
//   - proxy: the local mixed-port inbound answers and accepts a CONNECT tunnel to
//     the fixed target; carried traffic is not verified.
//
// The document's top-level "ok" stays the conjunction of all four items; keeping
// the shape (four fixed items, three fields each) is the contract.
package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"nakedsb.local/manager/internal/config"
	"nakedsb.local/manager/internal/netrules"
)

// Fixed probe parameters. The name is resolved through the Go resolver and is
// never printed; the direct item dials a fixed address instead (see
// probeDirectTarget), so it needs no resolver and no external proxy.
const (
	probeTargetHost = "www.gstatic.com"
	probeTargetPort = "443"

	// probeDirectTarget is the fixed IPv4 target of the direct TCP measurement:
	// 223.5.5.5 is a public mainland-China resolver that also serves HTTPS on 443,
	// so the handshake is stable from domestic networks without a proxy — the
	// previous overseas name failed by design there even on a healthy device.
	// Being a literal address it also removes DNS from this measurement.
	probeDirectTarget = "223.5.5.5:443"

	probeIngressTimeout = 2 * time.Second
	probeDNSTimeout     = 3 * time.Second
	probeDirectTimeout  = 3 * time.Second
	probeProxyTimeout   = 4 * time.Second
)

// ProbeResult is one measured item of the probe document.
type ProbeResult struct {
	OK     bool   `json:"ok"`
	MS     int    `json:"ms"`
	Detail string `json:"detail"`
}

// ProbeDoc is the `sb probe --json` document.
type ProbeDoc struct {
	OK       bool        `json:"ok"`
	TestedAt int64       `json:"tested_at"`
	Ingress  ProbeResult `json:"ingress"`
	DNS      ProbeResult `json:"dns"`
	Direct   ProbeResult `json:"direct"`
	Proxy    ProbeResult `json:"proxy"`
}

// probeEnv carries the injectable dependencies: the proc root used to read the
// listening-socket tables, the TCP dialer and the name resolver. Tests replace
// them so no test ever touches a real network.
type probeEnv struct {
	procRoot string
	dial     func(ctx context.Context, addr string) (net.Conn, error)
	lookup   func(ctx context.Context, host string) ([]string, error)
	now      func() time.Time
}

// defaultProbeDial is a plain Go TCP dialer. The context deadline bounds it.
func defaultProbeDial(ctx context.Context, addr string) (net.Conn, error) {
	d := &net.Dialer{}
	return d.DialContext(ctx, "tcp", addr)
}

// probeDNSServer is the DNS server queried by the dns probe. Android has no
// /etc/resolv.conf, so the pure-Go default resolver falls back to 127.0.0.1:53
// where nothing listens; an explicit domestic server works both with and
// without transparent takeover (under takeover, UDP/53 is hijacked by NSB_OUT
// into the local sing-box DNS path).
const probeDNSServer = "223.5.5.5:53"

// newProbeResolver builds a resolver whose Dial always targets probeDNSServer.
// Tests inject the dial function to inspect the target without a network.
func newProbeResolver(dial func(ctx context.Context, network, addr string) (net.Conn, error)) *net.Resolver {
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dial(ctx, network, probeDNSServer)
		},
	}
}

// defaultProbeLookup uses an explicit Go resolver (never a shell command and
// never /etc/resolv.conf).
func defaultProbeLookup(ctx context.Context, host string) ([]string, error) {
	r := newProbeResolver(func(ctx context.Context, network, addr string) (net.Conn, error) {
		d := &net.Dialer{}
		return d.DialContext(ctx, network, addr)
	})
	return r.LookupHost(ctx, host)
}

func (e probeEnv) normalized() probeEnv {
	if e.dial == nil {
		e.dial = defaultProbeDial
	}
	if e.lookup == nil {
		e.lookup = defaultProbeLookup
	}
	if e.now == nil {
		e.now = time.Now
	}
	return e
}

// runProbe measures the four items concurrently; each one is independently
// bounded, so a black-holed network costs at most the longest timeout.
func runProbe(env probeEnv) ProbeDoc {
	env = env.normalized()
	doc := ProbeDoc{TestedAt: env.now().Unix()}
	var wg sync.WaitGroup
	wg.Add(4)
	go func() { defer wg.Done(); doc.Ingress = probeIngress(env) }()
	go func() { defer wg.Done(); doc.DNS = probeDNS(env) }()
	go func() { defer wg.Done(); doc.Direct = probeDirect(env) }()
	go func() { defer wg.Done(); doc.Proxy = probeProxy(env) }()
	wg.Wait()
	doc.OK = doc.Ingress.OK && doc.DNS.OK && doc.Direct.OK && doc.Proxy.OK
	return doc
}

func elapsedMS(start time.Time) int {
	ms := int(time.Since(start) / time.Millisecond)
	if ms < 0 {
		return 0
	}
	return ms
}

// probeReason maps any failure to a fixed Chinese reason. The underlying error
// text is never used: it can carry addresses, and this output is shown as is.
func probeReason(err error, timeout time.Duration) string {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
		return timeoutReason(timeout)
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return timeoutReason(timeout)
	}
	var de *net.DNSError
	if errors.As(err, &de) {
		if de.IsNotFound {
			return "域名无解析记录"
		}
		return "解析失败"
	}
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return "连接被拒绝"
	case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH):
		return "网络不可达"
	case errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.EPIPE):
		return "连接被重置"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "对端提前关闭连接"
	}
	return "未知错误"
}

func timeoutReason(d time.Duration) string {
	return fmt.Sprintf("超时（%d 秒）", int(d/time.Second))
}

// probeListening reports whether a socket of the given protocol is bound to the
// port, reading the kernel table under procRoot (v4 and v6). It only reads:
// nothing is connected to.
func probeListening(procRoot string, port int, proto string) bool {
	for _, table := range []string{proto, proto + "6"} {
		data, err := os.ReadFile(filepath.Join(procRoot, "net", table))
		if err != nil {
			continue
		}
		for _, l := range netrules.ParseProcNet(string(data), table) {
			if l.Port != port {
				continue
			}
			// 0A = LISTEN for TCP; UDP sockets are reported in state 07/01.
			if proto == "tcp" && l.State != "0A" {
				continue
			}
			return true
		}
	}
	return false
}

// tproxySummary renders the transparent-listener part of the ingress detail.
func tproxySummary(tcp, udp bool) string {
	port := config.TProxyPort
	switch {
	case tcp && udp:
		return fmt.Sprintf("透明端口 %d TCP/UDP 均已监听", port)
	case tcp:
		return fmt.Sprintf("透明端口 %d 仅 TCP 监听，UDP 未监听", port)
	case udp:
		return fmt.Sprintf("透明端口 %d 仅 UDP 监听，TCP 未监听", port)
	}
	return fmt.Sprintf("透明端口 %d 未监听", port)
}

// probeIngress measures the local mixed-port TCP handshake and reports whether
// the transparent listener sockets exist. "up" here only means the core is
// accepting connections, never that traffic leaves the device.
func probeIngress(env probeEnv) ProbeResult {
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(config.MixedPort))
	ctx, cancel := context.WithTimeout(context.Background(), probeIngressTimeout)
	defer cancel()
	start := time.Now()
	conn, err := env.dial(ctx, addr)
	ms := elapsedMS(start)
	if err != nil {
		return ProbeResult{MS: ms, Detail: fmt.Sprintf("本地入口 %s 不可连接：%s", addr, probeReason(err, probeIngressTimeout))}
	}
	_ = conn.Close()
	tcp := probeListening(env.procRoot, config.TProxyPort, "tcp")
	udp := probeListening(env.procRoot, config.TProxyPort, "udp")
	return ProbeResult{OK: true, MS: ms, Detail: fmt.Sprintf("本地入口 %s 可连接；%s", addr, tproxySummary(tcp, udp))}
}

// probeDNS resolves the fixed target name through the Go resolver within 3s and
// reports only how many records came back.
func probeDNS(env probeEnv) ProbeResult {
	ctx, cancel := context.WithTimeout(context.Background(), probeDNSTimeout)
	defer cancel()
	start := time.Now()
	hosts, err := env.lookup(ctx, probeTargetHost)
	ms := elapsedMS(start)
	if err != nil {
		if probeTimedOut(ctx, err) {
			return ProbeResult{MS: ms, Detail: "解析固定目标失败：" + timeoutReason(probeDNSTimeout)}
		}
		return ProbeResult{MS: ms, Detail: "解析固定目标失败：" + probeReason(err, probeDNSTimeout)}
	}
	seen := map[string]bool{}
	for _, h := range hosts {
		if h != "" {
			seen[h] = true
		}
	}
	if len(seen) == 0 {
		return ProbeResult{MS: ms, Detail: "解析固定目标未返回记录"}
	}
	return ProbeResult{OK: true, MS: ms, Detail: fmt.Sprintf("解析固定目标成功，返回 %d 条记录", len(seen))}
}

func probeTimedOut(ctx context.Context, err error) bool {
	if errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// probeDirect connects straight to the fixed domestic IPv4 target within 3s: no
// proxy, no name resolution. The detail only names the target port, never the
// address. With network takeover enabled the device routing may still redirect
// this dial, so success proves reachability of the fixed target, nothing more.
func probeDirect(env probeEnv) ProbeResult {
	ctx, cancel := context.WithTimeout(context.Background(), probeDirectTimeout)
	defer cancel()
	start := time.Now()
	conn, err := env.dial(ctx, probeDirectTarget)
	ms := elapsedMS(start)
	if err != nil {
		return ProbeResult{MS: ms, Detail: "直连固定国内目标 " + probeTargetPort + " 失败：" + probeReason(err, probeDirectTimeout)}
	}
	_ = conn.Close()
	return ProbeResult{OK: true, MS: ms, Detail: "直连固定国内目标 " + probeTargetPort + " 成功"}
}

// probeProxy opens an HTTP CONNECT tunnel through the local mixed-port inbound
// to the fixed target within 4s. It proves the proxy answers and accepts the
// tunnel; carried traffic is not verified.
func probeProxy(env probeEnv) ProbeResult {
	proxy := net.JoinHostPort("127.0.0.1", strconv.Itoa(config.MixedPort))
	target := net.JoinHostPort(probeTargetHost, probeTargetPort)
	ctx, cancel := context.WithTimeout(context.Background(), probeProxyTimeout)
	defer cancel()
	start := time.Now()
	conn, err := env.dial(ctx, proxy)
	if err != nil {
		return ProbeResult{MS: elapsedMS(start), Detail: "经本地代理失败：无法连接 " + proxy + "（" + probeReason(err, probeProxyTimeout) + "）"}
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	req := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n"
	if _, err := io.WriteString(conn, req); err != nil {
		return ProbeResult{MS: elapsedMS(start), Detail: "经本地代理失败：无法发送 CONNECT（" + probeReason(err, probeProxyTimeout) + "）"}
	}
	br := bufio.NewReader(io.LimitReader(conn, 4096))
	line, err := br.ReadString('\n')
	if err != nil {
		return ProbeResult{MS: elapsedMS(start), Detail: "经本地代理失败：未收到 CONNECT 响应（" + probeReason(err, probeProxyTimeout) + "）"}
	}
	code := proxyStatusCode(line)
	if code == 0 {
		return ProbeResult{MS: elapsedMS(start), Detail: "经本地代理失败：CONNECT 响应无法解析"}
	}
	if code != 200 {
		return ProbeResult{MS: elapsedMS(start), Detail: fmt.Sprintf("经本地代理失败：CONNECT 返回状态码 %d", code)}
	}
	return ProbeResult{OK: true, MS: elapsedMS(start), Detail: "经本地代理 CONNECT 固定目标 " + probeTargetPort + " 成功"}
}

// proxyStatusCode parses "HTTP/1.x <code> ..." without keeping the reason text.
func proxyStatusCode(line string) int {
	fields := strings.Fields(strings.TrimSpace(line))
	if len(fields) < 2 || !strings.HasPrefix(fields[0], "HTTP/") {
		return 0
	}
	code, err := strconv.Atoi(fields[1])
	if err != nil || code < 100 || code > 999 {
		return 0
	}
	return code
}

// probeText renders the probe document as key=value lines.
func probeText(doc ProbeDoc) string {
	var b strings.Builder
	fmt.Fprintf(&b, "probe.ok=%t\n", doc.OK)
	fmt.Fprintf(&b, "tested_at=%d\n", doc.TestedAt)
	for _, it := range []struct {
		name string
		r    ProbeResult
	}{
		{"ingress", doc.Ingress}, {"dns", doc.DNS}, {"direct", doc.Direct}, {"proxy", doc.Proxy},
	} {
		fmt.Fprintf(&b, "%s.ok=%t\n", it.name, it.r.OK)
		fmt.Fprintf(&b, "%s.ms=%d\n", it.name, it.r.MS)
		fmt.Fprintf(&b, "%s.detail=%s\n", it.name, it.r.Detail)
	}
	return b.String()
}

// newProbeEnv builds the probe environment of one installation. Tests replace
// it to inject a dialer, a resolver and a proc root; production uses the real
// Go dialer and resolver.
var newProbeEnv = func(p config.Paths) probeEnv {
	return probeEnv{procRoot: p.ProcDir}
}

// probeResponse renders the probe for both the daemon and the offline path.
func probeResponse(p config.Paths, wantJSON bool) *Response {
	doc := runProbe(newProbeEnv(p))
	js, err := marshalJSON(doc)
	if err != nil {
		return &Response{OK: false, Error: &ErrorInfo{Stage: "probe", Cause: "诊断结果无法序列化", Retryable: false}}
	}
	out := probeText(doc)
	if wantJSON {
		return &Response{OK: true, JSON: js, Output: out}
	}
	return &Response{OK: true, Output: out, JSON: js}
}
