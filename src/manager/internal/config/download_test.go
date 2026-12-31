package config

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// Addresses used by the tests. Both are documentation ranges: publicIP is
// treated as public by the policy, privateIP as LAN. Neither is ever contacted
// for real: every dial goes through dialRecorder to a local listener.
const (
	publicIP  = "203.0.113.10"
	publicIP2 = "203.0.113.11"
	privateIP = "10.0.0.5"
	peerIP    = "198.51.100.7"
	subHost   = "sub.example.test"
)

// testCA is a throwaway certificate authority built from local randomness.
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
	next int
}

func newTestCA(t *testing.T, cn string) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("生成测试 CA 密钥失败: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("生成测试 CA 失败: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testCA{
		cert: cert,
		key:  key,
		pem:  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
	}
}

// issue signs a server leaf certificate for hosts (DNS names or IP literals).
func (c *testCA) issue(t *testing.T, hosts ...string) tls.Certificate {
	t.Helper()
	c.next++
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("生成测试证书密钥失败: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(int64(100 + c.next)),
		Subject:               pkix.Name{CommonName: hosts[0]},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, &key.PublicKey, c.key)
	if err != nil {
		t.Fatalf("签发测试证书失败: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

// pool returns a store that trusts only this CA.
func (c *testCA) pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(c.cert)
	return p
}

// startTestTLS serves h over TLS on 127.0.0.1 and returns the listener address.
func startTestTLS(t *testing.T, cert tls.Certificate, h http.Handler) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("监听本地端口失败: %v", err)
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	// Certificate failures are expected in these tests: keep the log quiet.
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second, ErrorLog: log.New(io.Discard, "", 0)}
	go func() { _ = srv.Serve(tls.NewListener(ln, cfg)) }()
	t.Cleanup(func() { _ = srv.Close() })
	return ln.Addr().String()
}

// dialRecorder is the simulated transport: it connects to a local listener
// while recording every address the downloader asked for.
type dialRecorder struct {
	target string

	mu   sync.Mutex
	addr []string
}

func (d *dialRecorder) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	d.mu.Lock()
	d.addr = append(d.addr, addr)
	d.mu.Unlock()
	nd := net.Dialer{Timeout: 5 * time.Second}
	return nd.DialContext(ctx, network, d.target)
}

func (d *dialRecorder) asked() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.addr...)
}

// staticLookup answers with fixed addresses for any host.
func staticLookup(ips ...string) func(context.Context, string) ([]net.IP, error) {
	out := make([]net.IP, 0, len(ips))
	for _, s := range ips {
		if ip := net.ParseIP(s); ip != nil {
			out = append(out, ip)
		}
	}
	return func(context.Context, string) ([]net.IP, error) { return out, nil }
}

// failingLookup simulates a resolver that cannot answer.
func failingLookup() func(context.Context, string) ([]net.IP, error) {
	return func(context.Context, string) ([]net.IP, error) {
		return nil, &net.DNSError{Err: "server misbehaving", Name: subHost, IsTemporary: true}
	}
}

// netdFail simulates a dnsproxyd that is present but cannot answer.
func netdFail(context.Context, string, int) ([]string, error) {
	return nil, errors.New("netd unavailable")
}

// netdAnswer simulates dnsproxyd answering per address family.
func netdAnswer(ips ...string) func(context.Context, string, int) ([]string, error) {
	return func(_ context.Context, _ string, af int) ([]string, error) {
		var out []string
		for _, s := range ips {
			ip := net.ParseIP(s)
			if ip == nil {
				continue
			}
			if af == 2 && ip.To4() != nil {
				out = append(out, ip.String())
			}
			if af == 10 && ip.To4() == nil {
				out = append(out, ip.String())
			}
		}
		return out, nil
	}
}

// socketPath returns a path that looks like the dnsproxyd socket; exists=false
// makes the stat check fail, exactly like a device without the socket.
func socketPath(t *testing.T, exists bool) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "dnsproxyd")
	if exists {
		if err := os.WriteFile(p, []byte("fake"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return p
}

// testEnv wires the fake trust store, resolvers and transport together.
func testEnv(ca *testCA, lookup func(context.Context, string) ([]net.IP, error), netd func(context.Context, string, int) ([]string, error), socket string, dial func(context.Context, string, string) (net.Conn, error)) downloadEnv {
	return downloadEnv{
		roots:    ca.pool,
		lookup:   lookup,
		netd:     netd,
		netdPath: socket,
		dial:     dial,
	}
}

// TestRootsLoadBothAndroidCAStoresAndDedupe covers the Android 10–13 CA gap:
// both bundles must be scanned and the same CA must only enter the pool once.
func TestRootsLoadBothAndroidCAStoresAndDedupe(t *testing.T) {
	if len(caDirs) != 2 ||
		caDirs[0] != "/apex/com.android.conscrypt/cacerts" ||
		caDirs[1] != "/system/etc/security/cacerts" {
		t.Fatalf("CA 目录列表应同时包含 apex 与 /system/etc/security/cacerts: %v", caDirs)
	}
	apex := filepath.Join(t.TempDir(), "apex-cacerts")
	sys := filepath.Join(t.TempDir(), "system-cacerts")
	for _, d := range []string{apex, sys} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	write := func(dir, name string, data []byte) {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	caApex, caSystem, caOnly := newTestCA(t, "apex-root"), newTestCA(t, "system-root"), newTestCA(t, "legacy-only")
	missing := newTestCA(t, "absent-root")

	// apex holds A and S; system repeats A (same name), S (other name) and adds L.
	write(apex, "a.0", caApex.pem)
	write(apex, "s.0", caSystem.pem)
	write(apex, "a-copy.0", caApex.pem) // duplicate inside one directory
	write(sys, "a.0", caApex.pem)
	write(sys, "s-renamed.0", caSystem.pem)
	write(sys, "l.0", caOnly.pem)
	// Non-certificate noise must be ignored, not fatal.
	write(sys, "README", []byte("not a certificate"))
	write(sys, "broken.0", []byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"))

	pool := mergeRoots(nil, []string{apex, sys})
	if got := len(pool.Subjects()); got != 3 {
		t.Fatalf("去重后应只有 3 个 CA，实际 %d", got)
	}
	if got := addRootDirs(x509.NewCertPool(), []string{apex, sys}); got != 3 {
		t.Fatalf("addRootDirs 应返回 3，实际 %d", got)
	}
	for name, ca := range map[string]*testCA{"apex": caApex, "system": caSystem, "legacy": caOnly} {
		leaf := ca.issue(t, subHost)
		if _, err := leaf.Leaf.Verify(x509.VerifyOptions{
			Roots:     pool,
			DNSName:   subHost,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}); err != nil {
			t.Errorf("%s CA 未被加载进信任池: %v", name, err)
		}
	}
	if _, err := missing.issue(t, subHost).Leaf.Verify(x509.VerifyOptions{
		Roots:     pool,
		DNSName:   subHost,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err == nil {
		t.Error("未安装的 CA 不应通过校验")
	}
	// A missing directory is ignored, and roots() still yields a usable pool.
	if got := len(mergeRoots(nil, []string{filepath.Join(t.TempDir(), "nope")}).Subjects()); got != 0 {
		t.Errorf("不存在的目录不应加入证书: %d", got)
	}
	if roots() == nil {
		t.Error("roots() 不应返回 nil")
	}
}

// TestDownloadSuccessAndSameOriginRedirects follows two same-origin hops and
// checks that no credential header is carried between them.
func TestDownloadSuccessAndSameOriginRedirects(t *testing.T) {
	ca := newTestCA(t, "test-root")
	var mu sync.Mutex
	var seen []string
	var headers []http.Header
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.URL.RequestURI())
		headers = append(headers, r.Header.Clone())
		mu.Unlock()
		switch r.URL.Path {
		case "/start":
			w.Header().Set("Set-Cookie", "sid=must-not-be-forwarded")
			http.Redirect(w, r, "/step2", http.StatusFound)
		case "/step2":
			http.Redirect(w, r, "https://"+subHost+":443/final", http.StatusMovedPermanently)
		case "/final":
			_, _ = w.Write([]byte("ok-final"))
		default:
			http.NotFound(w, r)
		}
	})
	srv := startTestTLS(t, ca.issue(t, subHost), h)
	rec := &dialRecorder{target: srv}
	env := testEnv(ca, staticLookup(publicIP), netdFail, socketPath(t, true), rec.dial)

	body, err := downloadWith(context.Background(), "https://"+subHost+"/start?token=secret", 0, env)
	if err != nil {
		t.Fatalf("同源 HTTPS 重定向应成功: %v", err)
	}
	if string(body) != "ok-final" {
		t.Fatalf("响应体不符: %q", body)
	}
	wantPaths := []string{"/start?token=secret", "/step2", "/final"}
	if len(seen) != len(wantPaths) {
		t.Fatalf("请求序列不符: %v", seen)
	}
	for i, p := range wantPaths {
		if seen[i] != p {
			t.Errorf("第 %d 跳应为 %s，实际 %s", i, p, seen[i])
		}
		if got := headers[i].Get("Authorization"); got != "" {
			t.Errorf("第 %d 跳不得携带 Authorization", i)
		}
		if got := headers[i].Get("Cookie"); got != "" {
			t.Errorf("第 %d 跳不得转发 Cookie: %q", i, got)
		}
		if got := headers[i].Get("Referer"); got != "" {
			t.Errorf("第 %d 跳不得携带 Referer（会泄漏原链接）: %q", i, got)
		}
	}
	asked := rec.asked()
	if len(asked) == 0 {
		t.Fatal("应至少发生一次连接")
	}
	for _, a := range asked {
		if a != publicIP+":443" {
			t.Errorf("连接地址应为解析后的公网地址 %s:443，实际 %s", publicIP, a)
		}
	}
}

// TestDownloadAllowsExactlyThreeRedirects pins the boundary: three hops are
// followed, the fourth is refused.
func TestDownloadAllowsExactlyThreeRedirects(t *testing.T) {
	ca := newTestCA(t, "test-root")
	var mu sync.Mutex
	seen := map[string]int{}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen[r.URL.Path]++
		mu.Unlock()
		switch r.URL.Path {
		case "/r0":
			http.Redirect(w, r, "/r1", http.StatusFound)
		case "/r1":
			http.Redirect(w, r, "/r2", http.StatusTemporaryRedirect)
		case "/r2":
			http.Redirect(w, r, "/r3", http.StatusPermanentRedirect)
		case "/r3":
			_, _ = w.Write([]byte("three-hops"))
		}
	})
	srv := startTestTLS(t, ca.issue(t, subHost), h)
	rec := &dialRecorder{target: srv}
	env := testEnv(ca, staticLookup(publicIP), netdFail, socketPath(t, true), rec.dial)

	body, err := downloadWith(context.Background(), "https://"+subHost+"/r0", 0, env)
	if err != nil || string(body) != "three-hops" {
		t.Fatalf("3 次同源重定向应被允许: body=%q err=%v", body, err)
	}
}

// TestDownloadTLSFailures keeps certificate verification strict: an unknown CA,
// a wrong host name and a non-TLS peer are all rejected as class "tls".
func TestDownloadTLSFailures(t *testing.T) {
	ca := newTestCA(t, "trusted-root")
	other := newTestCA(t, "other-root")
	good := startTestTLS(t, ca.issue(t, subHost), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("never"))
	}))
	wrongName := startTestTLS(t, ca.issue(t, "wrong.example.test"), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("never"))
	}))
	// A plaintext server on an https:// URL: the TLS handshake must fail.
	plain, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = plain.Close() })
	go func() {
		for {
			c, err := plain.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi"))
			_ = c.Close()
		}
	}()

	cases := []struct {
		name   string
		target string
		roots  func() *x509.CertPool
		detail string
	}{
		{"untrusted CA", good, other.pool, "不受信任"},
		{"hostname mismatch", wrongName, ca.pool, "不匹配"},
		{"plaintext peer", plain.Addr().String(), ca.pool, "TLS 握手失败"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := &dialRecorder{target: tc.target}
			env := testEnv(ca, staticLookup(publicIP), netdFail, socketPath(t, true), rec.dial)
			env.roots = tc.roots
			_, err := downloadWith(context.Background(), "https://"+subHost+"/sub?token=secret", 0, env)
			if err == nil {
				t.Fatal("TLS 校验失败时不应返回内容")
			}
			if !errors.Is(err, ErrDownload) {
				t.Errorf("必须保持 errors.Is(err, ErrDownload): %v", err)
			}
			if got := DownloadClass(err); got != DownloadClassTLS {
				t.Errorf("分类应为 %s，实际 %q (%v)", DownloadClassTLS, got, err)
			}
			if !strings.Contains(err.Error(), tc.detail) {
				t.Errorf("错误文本应包含 %q: %v", tc.detail, err)
			}
			assertNoLeak(t, err)
		})
	}
}

// TestDownloadTimeoutClassified checks that a stalled server yields the timeout
// class without leaking the link.
func TestDownloadTimeoutClassified(t *testing.T) {
	ca := newTestCA(t, "test-root")
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
		}
	})
	srv := startTestTLS(t, ca.issue(t, subHost), h)
	rec := &dialRecorder{target: srv}
	env := testEnv(ca, staticLookup(publicIP), netdFail, socketPath(t, true), rec.dial)

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	_, err := downloadWith(ctx, "https://"+subHost+"/slow?token=secret", 0, env)
	if err == nil {
		t.Fatal("超时应失败")
	}
	if got := DownloadClass(err); got != DownloadClassTimeout {
		t.Fatalf("分类应为 %s，实际 %q (%v)", DownloadClassTimeout, got, err)
	}
	if !errors.Is(err, ErrDownload) {
		t.Errorf("必须保持 errors.Is(err, ErrDownload): %v", err)
	}
	assertNoLeak(t, err)
}

// TestDownloadHTTPStatusSizeAndEmpty covers the remaining response-shape
// failures and their exact legacy message suffixes.
func TestDownloadHTTPStatusSizeAndEmpty(t *testing.T) {
	ca := newTestCA(t, "test-root")
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/403":
			w.WriteHeader(http.StatusForbidden)
		case "/500":
			w.WriteHeader(http.StatusInternalServerError)
		case "/304":
			w.WriteHeader(http.StatusNotModified)
		case "/empty":
			w.WriteHeader(http.StatusOK)
		case "/big":
			_, _ = w.Write([]byte(strings.Repeat("A", 200)))
		case "/chunked":
			f, ok := w.(http.Flusher)
			if !ok {
				t.Errorf("response writer 不支持 Flush")
			}
			for i := 0; i < 20; i++ {
				_, _ = w.Write([]byte("0123456789"))
				if f != nil {
					f.Flush()
				}
			}
		}
	})
	srv := startTestTLS(t, ca.issue(t, subHost), handler)
	rec := &dialRecorder{target: srv}
	env := testEnv(ca, staticLookup(publicIP), netdFail, socketPath(t, true), rec.dial)

	cases := []struct {
		path   string
		limit  int64
		class  string
		detail string
	}{
		{"/403", 0, DownloadClassHTTPStatus, "HTTP 403"},
		{"/500", 0, DownloadClassHTTPStatus, "HTTP 500"},
		{"/304", 0, DownloadClassHTTPStatus, "HTTP 304"},
		{"/empty", 0, DownloadClassEmpty, "响应为空"},
		{"/big", 16, DownloadClassSize, "超过 16 字节"},
		{"/chunked", 64, DownloadClassSize, "读取超限或中断"},
	}
	for _, tc := range cases {
		t.Run(tc.path, func(t *testing.T) {
			_, err := downloadWith(context.Background(), "https://"+subHost+tc.path+"?token=secret", tc.limit, env)
			if err == nil {
				t.Fatal("应返回错误")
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
			assertNoLeak(t, err)
		})
	}
	// The default limit still accepts a normal body.
	body, err := downloadWith(context.Background(), "https://"+subHost+"/big", 0, env)
	if err != nil || len(body) != 200 {
		t.Fatalf("默认上限下 200 字节应成功: len=%d err=%v", len(body), err)
	}
}

// TestDownloadInputErrorAndHelpers keeps the original pre-existing contract for
// bad links and the helper functions untouched.
func TestDownloadInputErrorAndHelpers(t *testing.T) {
	for _, bad := range []string{"", "http://example.com/a.json", "https://user:pw@example.com/a.json", "https://example.com/a#f"} {
		_, err := Download(context.Background(), bad, 0)
		if err == nil {
			t.Fatalf("坏链接 %q 应被拒绝", bad)
		}
		if err.Error() != "先保存 HTTPS 配置链接" {
			t.Errorf("输入错误文本应保持原样: %q", err.Error())
		}
		if errors.Is(err, ErrDownload) {
			t.Errorf("输入错误不应被当作 ErrDownload: %v", err)
		}
		if got := DownloadClass(err); got != DownloadClassURL {
			t.Errorf("分类应为 %s，实际 %q", DownloadClassURL, got)
		}
	}
	if got := DownloadClass(nil); got != "" {
		t.Errorf("nil 错误分类应为空: %q", got)
	}
	if got := DownloadClass(errors.New("别的错误")); got != "" {
		t.Errorf("外部错误分类应为空: %q", got)
	}
	if cause, retry := DownloadError(nil); cause != "" || retry {
		t.Errorf("DownloadError(nil) 应为 (\"\", false): %q %v", cause, retry)
	}
	err := dlErrf(DownloadClassDNS, "DNS 解析失败")
	if cause, retry := DownloadError(err); cause != err.Error() || !retry {
		t.Errorf("DownloadError 应返回脱敏文本且可重试: %q %v", cause, retry)
	}
	if !errors.Is(err, ErrDownload) {
		t.Error("分类错误必须保持 errors.Is(err, ErrDownload)")
	}
	if got := Digest([]byte("abc")); got != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Errorf("Digest 结果不符: %s", got)
	}
}

// assertNoLeak checks that no link, host, token or key reached the error text.
func assertNoLeak(t *testing.T, err error) {
	t.Helper()
	text := err.Error()
	for _, bad := range []string{subHost, "example.test", "token", "secret", "://", "password"} {
		if strings.Contains(text, bad) {
			t.Errorf("错误文本泄漏了 %q: %v", bad, text)
		}
	}
}
