package config

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestDownloadDNSFallbackAfterNetdFailure is the fixed dnsproxyd contract: when
// netd is present but fails, the local resolver is used instead of failing the
// download.
func TestDownloadDNSFallbackAfterNetdFailure(t *testing.T) {
	ca := newTestCA(t, "test-root")
	srv := startTestTLS(t, ca.issue(t, subHost), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("fallback-ok"))
	}))
	var netdCalls, lookupCalls int32
	netd := func(context.Context, string, int) ([]string, error) {
		atomic.AddInt32(&netdCalls, 1)
		return nil, errors.New("netd unavailable")
	}
	lookup := func(context.Context, string) ([]net.IP, error) {
		atomic.AddInt32(&lookupCalls, 1)
		return []net.IP{net.ParseIP(publicIP)}, nil
	}
	rec := &dialRecorder{target: srv}
	env := testEnv(ca, lookup, netd, socketPath(t, true), rec.dial)

	body, err := downloadWith(context.Background(), "https://"+subHost+"/sub?token=secret", 0, env)
	if err != nil || string(body) != "fallback-ok" {
		t.Fatalf("netd 失败后应回退本地解析: body=%q err=%v", body, err)
	}
	if got := atomic.LoadInt32(&netdCalls); got != 2 {
		t.Errorf("应对 A/AAAA 各询问一次 netd，实际 %d 次", got)
	}
	if got := atomic.LoadInt32(&lookupCalls); got != 1 {
		t.Errorf("应回退本地解析一次，实际 %d 次", got)
	}
	if asked := rec.asked(); len(asked) != 1 || asked[0] != publicIP+":443" {
		t.Errorf("应连接回退解析出的地址: %v", asked)
	}
}

// TestDownloadDNSFallbackWhenSocketMissing checks a device without the socket:
// the local resolver is used and netd is never consulted.
func TestDownloadDNSFallbackWhenSocketMissing(t *testing.T) {
	ca := newTestCA(t, "test-root")
	srv := startTestTLS(t, ca.issue(t, subHost), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("no-socket-ok"))
	}))
	var lookupCalls int32
	lookup := func(context.Context, string) ([]net.IP, error) {
		atomic.AddInt32(&lookupCalls, 1)
		return []net.IP{net.ParseIP(publicIP2)}, nil
	}
	netd := func(context.Context, string, int) ([]string, error) {
		t.Error("socket 不存在时不应调用 netd")
		return nil, nil
	}
	rec := &dialRecorder{target: srv}
	env := testEnv(ca, lookup, netd, socketPath(t, false), rec.dial)
	if body, err := downloadWith(context.Background(), "https://"+subHost+"/sub", 0, env); err != nil || string(body) != "no-socket-ok" {
		t.Fatalf("无 socket 时应直接本地解析: body=%q err=%v", body, err)
	}
	if got := atomic.LoadInt32(&lookupCalls); got != 1 {
		t.Errorf("本地解析应被调用一次，实际 %d 次", got)
	}
	if asked := rec.asked(); len(asked) != 1 || asked[0] != publicIP2+":443" {
		t.Errorf("应连接本地解析结果: %v", asked)
	}
}

// TestDownloadPrefersNetdWhenAvailable checks the primary path: netd answers and
// the local fallback stays unused.
func TestDownloadPrefersNetdWhenAvailable(t *testing.T) {
	ca := newTestCA(t, "test-root")
	srv := startTestTLS(t, ca.issue(t, subHost), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("netd-ok"))
	}))
	lookup := func(context.Context, string) ([]net.IP, error) {
		t.Error("netd 已给出地址时不应再走本地解析")
		return nil, errors.New("unexpected")
	}
	rec := &dialRecorder{target: srv}
	env := testEnv(ca, lookup, netdAnswer(publicIP), socketPath(t, true), rec.dial)
	if body, err := downloadWith(context.Background(), "https://"+subHost+"/sub", 0, env); err != nil || string(body) != "netd-ok" {
		t.Fatalf("netd 可用时应直接使用其答案: body=%q err=%v", body, err)
	}
	if asked := rec.asked(); len(asked) != 1 || asked[0] != publicIP+":443" {
		t.Errorf("应连接 netd 给出的地址: %v", asked)
	}
}

// TestDownloadDNSUnavailableIsClassified covers the fail-closed case: both
// resolvers fail, so the download stops with class "dns" and no socket is
// opened (no hardcoded external DNS, no insecure fallback).
func TestDownloadDNSUnavailableIsClassified(t *testing.T) {
	ca := newTestCA(t, "test-root")
	srv := startTestTLS(t, ca.issue(t, subHost), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("never"))
	}))
	rec := &dialRecorder{target: srv}
	env := testEnv(ca, failingLookup(), netdFail, socketPath(t, true), rec.dial)
	_, err := downloadWith(context.Background(), "https://"+subHost+"/sub?token=secret", 0, env)
	if err == nil {
		t.Fatal("两条解析路径都失败时必须报错")
	}
	if !errors.Is(err, ErrDownload) {
		t.Errorf("必须保持 errors.Is(err, ErrDownload): %v", err)
	}
	if got := DownloadClass(err); got != DownloadClassDNS {
		t.Errorf("分类应为 %s，实际 %q (%v)", DownloadClassDNS, got, err)
	}
	if !strings.Contains(err.Error(), "DNS 解析失败") {
		t.Errorf("错误文本应说明 DNS 解析失败: %v", err)
	}
	if asked := rec.asked(); len(asked) != 0 {
		t.Errorf("解析失败时不得建立连接: %v", asked)
	}
	assertNoLeak(t, err)
}

// TestDownloadCanceledIsClassified covers caller cancellation.
func TestDownloadCanceledIsClassified(t *testing.T) {
	ca := newTestCA(t, "test-root")
	rec := &dialRecorder{target: "127.0.0.1:1"}
	env := testEnv(ca, staticLookup(publicIP), netdFail, socketPath(t, true), rec.dial)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := downloadWith(ctx, "https://"+subHost+"/sub", 0, env)
	if err == nil || DownloadClass(err) != DownloadClassCanceled {
		t.Fatalf("取消应归类为 %s: %v", DownloadClassCanceled, err)
	}
	if !errors.Is(err, ErrDownload) {
		t.Errorf("必须保持 errors.Is(err, ErrDownload): %v", err)
	}
	assertNoLeak(t, err)
}

// timeoutErr is a synthetic net.Error that only reports a timeout.
type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

// TestClassifyTransportErrorNeverLeaks drives the classifier with synthetic
// transport errors that embed a sensitive URL, and checks class plus redaction.
func TestClassifyTransportErrorNeverLeaks(t *testing.T) {
	const leak = "https://leak.example.test/sub?token=abc123"
	wrap := func(err error) error {
		return &url.Error{Op: "Get", URL: leak, Err: err}
	}
	cases := []struct {
		name   string
		err    error
		class  string
		detail string
	}{
		{"dns", wrap(&net.DNSError{Err: "no such host", Name: "leak.example.test"}), DownloadClassDNS, "DNS 解析失败"},
		{"deadline", wrap(context.DeadlineExceeded), DownloadClassTimeout, "请求超时"},
		{"net timeout", wrap(timeoutErr{}), DownloadClassTimeout, "请求超时"},
		{"canceled", wrap(context.Canceled), DownloadClassCanceled, "下载已取消"},
		{"unknown authority", wrap(x509.UnknownAuthorityError{}), DownloadClassTLS, "TLS 证书不受信任"},
		{"hostname", wrap(x509.HostnameError{Host: "leak.example.test"}), DownloadClassTLS, "TLS 证书与目标域名不匹配"},
		{"certificate invalid", wrap(x509.CertificateInvalidError{}), DownloadClassTLS, "TLS 证书不受信任"},
		{"record header", wrap(tls.RecordHeaderError{RecordHeader: [5]byte{'h', 't', 't', 'p', '/'}}), DownloadClassTLS, "TLS 握手失败"},
		{"alert", wrap(tls.AlertError(40)), DownloadClassTLS, "TLS 握手失败"},
		{"dial refused", wrap(&net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}), DownloadClassNetwork, "无法连接目标服务器"},
		{"reset", wrap(errors.New("connection reset by peer")), DownloadClassNetwork, "无法连接目标服务器"},
		{"already classified", wrap(dlErrf(DownloadClassPolicy, "目标地址不可用（内网或回环被拒绝）")), DownloadClassPolicy, "内网或回环被拒绝"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := classifyTransportError(tc.err)
			if err == nil {
				t.Fatal("必须返回分类错误")
			}
			if !errors.Is(err, ErrDownload) {
				t.Errorf("必须保持 errors.Is(err, ErrDownload): %v", err)
			}
			if got := DownloadClass(err); got != tc.class {
				t.Errorf("分类应为 %s，实际 %q (%v)", tc.class, got, err)
			}
			if !strings.Contains(err.Error(), tc.detail) {
				t.Errorf("错误文本应包含 %q: %v", tc.detail, err)
			}
			for _, bad := range []string{"leak.example.test", "token", "abc123", "://"} {
				if strings.Contains(err.Error(), bad) {
					t.Errorf("错误文本泄漏了 %q: %v", bad, err)
				}
			}
		})
	}
}

// TestIsNonPublicIP pins the address policy predicates.
func TestIsNonPublicIP(t *testing.T) {
	cases := map[string]bool{
		publicIP:        false,
		publicIP2:       false,
		"8.8.8.8":       false,
		"2001:db8::1":   false,
		"192.168.1.10":  true,
		"172.16.0.1":    true,
		privateIP:       true,
		"127.0.0.1":     true,
		"169.254.1.1":   true,
		"100.64.0.1":    true,
		"100.127.255.1": true,
		"0.0.0.0":       true,
		"240.0.0.1":     true,
		"192.0.0.8":     true,
		"198.18.0.1":    true,
		"224.0.0.1":     true,
		"::1":           true,
		"fd00::1":       true,
		"fe80::1":       true,
		"ff02::1":       true,
	}
	for addr, want := range cases {
		if got := isNonPublicIP(net.ParseIP(addr)); got != want {
			t.Errorf("isNonPublicIP(%s) = %v，应为 %v", addr, got, want)
		}
	}
	if !isNonPublicIP(nil) {
		t.Error("nil 地址必须被拒绝")
	}
}

// TestIPAllowedTrustsOnlyTheConfiguredHost pins the documented exception: only
// the host of the saved link may be private; every other host must be public
// and no host may be unspecified or multicast.
func TestIPAllowedTrustsOnlyTheConfiguredHost(t *testing.T) {
	d := &downloadDialer{userHost: "nas.local.test"}
	cases := []struct {
		host string
		ip   net.IP
		want bool
	}{
		{"nas.local.test", net.ParseIP("10.0.0.9"), true},
		{"NAS.local.test", net.ParseIP("10.0.0.9"), true},
		{"nas.local.test", net.ParseIP("127.0.0.1"), true},
		{"other.example.test", net.ParseIP("10.0.0.9"), false},
		{"other.example.test", net.ParseIP(publicIP), true},
		{"nas.local.test", net.ParseIP("0.0.0.0"), false},
		{"nas.local.test", net.ParseIP("224.0.0.1"), false},
		{"other.example.test", net.ParseIP("ff02::1"), false},
		{"other.example.test", nil, false},
	}
	for _, tc := range cases {
		if got := d.ipAllowed(tc.host, tc.ip); got != tc.want {
			t.Errorf("ipAllowed(%s, %v) = %v，应为 %v", tc.host, tc.ip, got, tc.want)
		}
	}
}

// TestSystemLookupIsLocalOnly makes sure the production fallback resolves an IP
// literal through the local resolver without any query leaving the device.
func TestSystemLookupIsLocalOnly(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	ips, err := systemLookup(ctx, "127.0.0.1")
	if err != nil {
		t.Skipf("本机解析器不可用，跳过：%v", err)
	}
	found := false
	for _, ip := range ips {
		if ip.String() == "127.0.0.1" {
			found = true
		}
	}
	if !found {
		t.Fatalf("本地解析应返回 127.0.0.1: %v", ips)
	}
}
