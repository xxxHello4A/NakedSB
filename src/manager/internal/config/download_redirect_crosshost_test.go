package config

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// Cross-host hosts used by the redirect tests. None of them is the saved host
// (subHost); every one of them is only reachable through a redirect.
const (
	cdnHost    = "cdn.example.test"
	mirrorHost = "mirror.example.test"
	hop1Host   = "h1.example.test"
	hop2Host   = "h2.example.test"
	hop3Host   = "h3.example.test"
	hop4Host   = "h4.example.test"
)

// mapLookup answers with per-host addresses (a comma separated list allows a
// mixed answer) and falls back to publicIP for any host the map does not name.
func mapLookup(byHost map[string]string) func(context.Context, string) ([]net.IP, error) {
	return func(_ context.Context, host string) ([]net.IP, error) {
		s, ok := byHost[strings.ToLower(host)]
		if !ok {
			s = publicIP
		}
		var out []net.IP
		for _, one := range strings.Split(s, ",") {
			if ip := net.ParseIP(strings.TrimSpace(one)); ip != nil {
				out = append(out, ip)
			}
		}
		return out, nil
	}
}

// TestDownloadCrossHostHTTPSRedirectsSucceed locks the relaxed policy: a public
// HTTPS hop may move to another host (airport short link, Sub-Store reverse
// proxy, CDN 302) or to another port of the same host, and it stays a normal
// success. No credential header may be carried between hops.
func TestDownloadCrossHostHTTPSRedirectsSucceed(t *testing.T) {
	ca := newTestCA(t, "test-root")
	cert := ca.issue(t, subHost, cdnHost, mirrorHost)

	t.Run("two cross-host hops", func(t *testing.T) {
		var mu sync.Mutex
		var seen []string
		var headers []http.Header
		h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			seen = append(seen, r.Host+r.URL.RequestURI())
			headers = append(headers, r.Header.Clone())
			mu.Unlock()
			switch r.URL.Path {
			case "/start":
				w.Header().Set("Set-Cookie", "sid=must-not-be-forwarded")
				w.Header().Set("Location", "https://"+cdnHost+"/step2")
				w.WriteHeader(http.StatusFound)
			case "/step2":
				w.Header().Set("Location", "https://"+mirrorHost+"/final")
				w.WriteHeader(http.StatusMovedPermanently)
			case "/final":
				_, _ = w.Write([]byte("cross-host-ok"))
			default:
				http.NotFound(w, r)
			}
		})
		srv := startTestTLS(t, cert, h)
		rec := &dialRecorder{target: srv}
		lookup := mapLookup(map[string]string{subHost: publicIP, cdnHost: publicIP2, mirrorHost: peerIP})
		env := testEnv(ca, lookup, netdFail, socketPath(t, true), rec.dial)

		body, err := downloadWith(context.Background(), "https://"+subHost+"/start?token=secret", 0, env)
		if err != nil {
			t.Fatalf("跨主机 HTTPS 重定向应成功: %v", err)
		}
		if string(body) != "cross-host-ok" {
			t.Fatalf("响应体不符: %q", body)
		}
		wantSeen := []string{subHost + "/start?token=secret", cdnHost + "/step2", mirrorHost + "/final"}
		if len(seen) != len(wantSeen) {
			t.Fatalf("请求序列不符: %v", seen)
		}
		for i, w := range wantSeen {
			if seen[i] != w {
				t.Errorf("第 %d 跳应为 %s，实际 %s", i, w, seen[i])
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
		wantAsked := []string{publicIP + ":443", publicIP2 + ":443", peerIP + ":443"}
		asked := rec.asked()
		if len(asked) != len(wantAsked) {
			t.Fatalf("连接序列不符: %v", asked)
		}
		for i, a := range wantAsked {
			if asked[i] != a {
				t.Errorf("第 %d 跳应连接 %s，实际 %s", i, a, asked[i])
			}
		}
	})

	t.Run("protocol relative to another host", func(t *testing.T) {
		h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/start" {
				w.Header().Set("Location", "//"+cdnHost+"/final")
				w.WriteHeader(http.StatusFound)
				return
			}
			if r.Host != cdnHost {
				t.Errorf("第二跳应在 %s 上，实际 %s", cdnHost, r.Host)
			}
			_, _ = w.Write([]byte("relative-ok"))
		})
		srv := startTestTLS(t, cert, h)
		rec := &dialRecorder{target: srv}
		lookup := mapLookup(map[string]string{subHost: publicIP, cdnHost: publicIP2})
		env := testEnv(ca, lookup, netdFail, socketPath(t, true), rec.dial)

		body, err := downloadWith(context.Background(), "https://"+subHost+"/start", 0, env)
		if err != nil || string(body) != "relative-ok" {
			t.Fatalf("协议相对地址应解析为 https 并放行: body=%q err=%v", body, err)
		}
		for _, a := range rec.asked() {
			if a != publicIP+":443" && a != publicIP2+":443" {
				t.Errorf("连接地址不符: %s", a)
			}
		}
	})

	t.Run("same host other port", func(t *testing.T) {
		h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/start" {
				w.Header().Set("Location", "https://"+subHost+":8443/final")
				w.WriteHeader(http.StatusFound)
				return
			}
			_, _ = w.Write([]byte("port-ok"))
		})
		srv := startTestTLS(t, cert, h)
		rec := &dialRecorder{target: srv}
		env := testEnv(ca, staticLookup(publicIP), netdFail, socketPath(t, true), rec.dial)

		body, err := downloadWith(context.Background(), "https://"+subHost+"/start", 0, env)
		if err != nil || string(body) != "port-ok" {
			t.Fatalf("同主机换端口的 HTTPS 跳转应放行: body=%q err=%v", body, err)
		}
		want := []string{publicIP + ":443", publicIP + ":8443"}
		asked := rec.asked()
		if len(asked) != len(want) {
			t.Fatalf("连接序列不符: %v", asked)
		}
		for i, a := range want {
			if asked[i] != a {
				t.Errorf("第 %d 跳应连接 %s，实际 %s", i, a, asked[i])
			}
		}
	})
}

// TestDownloadCrossHostHopToNonPublicRejected is the SSRF boundary of the
// relaxed policy: a hop to another host is only allowed while that host is
// public unicast. A private/loopback literal is refused at hop validation, and
// a host name that resolves to a non-public address is refused by the dialer
// before a socket is opened. The saved host keeps its deliberate exception.
func TestDownloadCrossHostHopToNonPublicRejected(t *testing.T) {
	ca := newTestCA(t, "test-root")
	cert := ca.issue(t, subHost, cdnHost)

	cases := []struct {
		name   string
		loc    string
		lookup map[string]string
	}{
		{"private literal", "https://10.0.0.5/final", nil},
		{"loopback literal", "https://127.0.0.1/final", nil},
		{"cgnat literal", "https://100.64.0.1/final", nil},
		{"link-local literal", "https://169.254.169.254/latest/meta-data", nil},
		{"ipv6 ula literal", "https://[fd00::1]/final", nil},
		{"ipv6 loopback literal", "https://[::1]/final", nil},
		{"host resolving to rfc1918", "https://" + cdnHost + "/final", map[string]string{cdnHost: "10.0.0.9"}},
		{"host resolving to loopback", "https://" + cdnHost + "/final", map[string]string{cdnHost: "127.0.0.1"}},
		{"host resolving to cgnat", "https://" + cdnHost + "/final", map[string]string{cdnHost: "100.64.0.1"}},
		{"host resolving to link-local", "https://" + cdnHost + "/final", map[string]string{cdnHost: "169.254.1.1"}},
		{"host resolving to ula", "https://" + cdnHost + "/final", map[string]string{cdnHost: "fd00::1"}},
		{"host with mixed answer", "https://" + cdnHost + "/final", map[string]string{cdnHost: publicIP2 + "," + privateIP}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/start" {
					w.Header().Set("Location", tc.loc)
					w.WriteHeader(http.StatusFound)
					return
				}
				_, _ = w.Write([]byte("must-not-be-reached"))
			})
			srv := startTestTLS(t, cert, h)
			rec := &dialRecorder{target: srv}
			lookup := mapLookup(map[string]string{subHost: publicIP})
			if tc.lookup != nil {
				lookup = mapLookup(mergeHosts(map[string]string{subHost: publicIP}, tc.lookup))
			}
			env := testEnv(ca, lookup, netdFail, socketPath(t, true), rec.dial)

			body, err := downloadWith(context.Background(), "https://"+subHost+"/start", 0, env)
			if err == nil {
				t.Fatalf("跳到非公网地址必须被拒绝，却返回了 %q", body)
			}
			if !errors.Is(err, ErrDownload) {
				t.Errorf("必须保持 errors.Is(err, ErrDownload): %v", err)
			}
			if got := DownloadClass(err); got != DownloadClassPolicy {
				t.Errorf("分类应为 %s，实际 %q (%v)", DownloadClassPolicy, got, err)
			}
			if !strings.Contains(err.Error(), "内网或回环被拒绝") {
				t.Errorf("错误文本应说明内网被拒: %v", err)
			}
			assertNoLeak(t, err)
			asked := rec.asked()
			if len(asked) != 1 || asked[0] != publicIP+":443" {
				t.Errorf("只允许连接原链接主机一次，实际: %v", asked)
			}
		})
	}
}

// mergeHosts returns a copy of a with b's entries on top.
func mergeHosts(a, b map[string]string) map[string]string {
	out := make(map[string]string, len(a)+len(b))
	for k, v := range a {
		out[k] = v
	}
	for k, v := range b {
		out[k] = v
	}
	return out
}

// TestDownloadCrossHostHopLimit pins the hop budget on a cross-host chain:
// three cross-host hops still succeed, the fourth is refused.
func TestDownloadCrossHostHopLimit(t *testing.T) {
	ca := newTestCA(t, "test-root")
	cert := ca.issue(t, subHost, hop1Host, hop2Host, hop3Host, hop4Host)

	t.Run("three cross-host hops succeed", func(t *testing.T) {
		h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/r0":
				w.Header().Set("Location", "https://"+hop1Host+"/r1")
				w.WriteHeader(http.StatusFound)
			case "/r1":
				w.Header().Set("Location", "https://"+hop2Host+"/r2")
				w.WriteHeader(http.StatusTemporaryRedirect)
			case "/r2":
				w.Header().Set("Location", "https://"+hop3Host+"/r3")
				w.WriteHeader(http.StatusPermanentRedirect)
			case "/r3":
				_, _ = w.Write([]byte("three-cross-hops"))
			}
		})
		srv := startTestTLS(t, cert, h)
		rec := &dialRecorder{target: srv}
		lookup := mapLookup(map[string]string{subHost: publicIP, hop1Host: publicIP2, hop2Host: peerIP, hop3Host: publicIP})
		env := testEnv(ca, lookup, netdFail, socketPath(t, true), rec.dial)

		body, err := downloadWith(context.Background(), "https://"+subHost+"/r0", 0, env)
		if err != nil || string(body) != "three-cross-hops" {
			t.Fatalf("3 次跨主机 HTTPS 跳转应被允许: body=%q err=%v", body, err)
		}
	})

	t.Run("fourth cross-host hop refused", func(t *testing.T) {
		h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var n int
			_, _ = fmt.Sscanf(r.URL.Path, "/x%d", &n)
			next := []string{hop1Host, hop2Host, hop3Host, hop4Host}
			if n < len(next) {
				w.Header().Set("Location", "https://"+next[n]+fmt.Sprintf("/x%d", n+1))
			}
			w.WriteHeader(http.StatusFound)
		})
		srv := startTestTLS(t, cert, h)
		rec := &dialRecorder{target: srv}
		lookup := mapLookup(map[string]string{subHost: publicIP, hop1Host: publicIP2, hop2Host: peerIP, hop3Host: publicIP, hop4Host: publicIP2})
		env := testEnv(ca, lookup, netdFail, socketPath(t, true), rec.dial)

		_, err := downloadWith(context.Background(), "https://"+subHost+"/x0", 0, env)
		if err == nil {
			t.Fatal("第 4 次跨主机跳转必须被拒绝")
		}
		if !errors.Is(err, ErrDownload) {
			t.Errorf("必须保持 errors.Is(err, ErrDownload): %v", err)
		}
		if got := DownloadClass(err); got != DownloadClassRedirect {
			t.Errorf("分类应为 %s，实际 %q (%v)", DownloadClassRedirect, got, err)
		}
		if !strings.Contains(err.Error(), "超过 3 次") {
			t.Errorf("错误文本应说明超过跳转上限: %v", err)
		}
		assertNoLeak(t, err)
		asked := rec.asked()
		if len(asked) == 0 || len(asked) > maxRedirects+1 {
			t.Errorf("连接次数应在 1..%d 之间: %v", maxRedirects+1, asked)
		}
		for _, a := range asked {
			if !strings.HasSuffix(a, ":443") {
				t.Errorf("所有跳转都必须留在 https 的 443 端口: %s", a)
			}
		}
	})
}

// TestDownloadCrossHostDowngradeRejected keeps the no-downgrade rule for a hop
// to another host: plaintext and non-http schemes are refused before any
// connection to the target is made.
func TestDownloadCrossHostDowngradeRejected(t *testing.T) {
	ca := newTestCA(t, "test-root")
	cert := ca.issue(t, subHost, cdnHost)
	cases := []struct {
		name, loc, detail string
	}{
		{"http to other host", "http://" + cdnHost + "/final", "非 HTTPS"},
		{"http on port 443", "http://" + cdnHost + ":443/final", "非 HTTPS"},
		{"http to the saved host", "http://" + subHost + "/final", "非 HTTPS"},
		{"ftp scheme", "ftp://" + cdnHost + "/final", "非 HTTPS"},
		{"file scheme", "file:///data/adb/sing-box/config.json", "非 HTTPS"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/start" {
					w.Header().Set("Location", tc.loc)
					w.WriteHeader(http.StatusFound)
					return
				}
				_, _ = w.Write([]byte("must-not-be-reached"))
			})
			srv := startTestTLS(t, cert, h)
			rec := &dialRecorder{target: srv}
			lookup := mapLookup(map[string]string{subHost: publicIP, cdnHost: publicIP2})
			env := testEnv(ca, lookup, netdFail, socketPath(t, true), rec.dial)

			body, err := downloadWith(context.Background(), "https://"+subHost+"/start", 0, env)
			if err == nil {
				t.Fatalf("降级跳转必须被拒绝，却返回了 %q", body)
			}
			if !errors.Is(err, ErrDownload) {
				t.Errorf("必须保持 errors.Is(err, ErrDownload): %v", err)
			}
			if got := DownloadClass(err); got != DownloadClassRedirect {
				t.Errorf("分类应为 %s，实际 %q (%v)", DownloadClassRedirect, got, err)
			}
			if !strings.Contains(err.Error(), tc.detail) {
				t.Errorf("错误文本应包含 %q: %v", tc.detail, err)
			}
			assertNoLeak(t, err)
			asked := rec.asked()
			if len(asked) != 1 || asked[0] != publicIP+":443" {
				t.Errorf("不得连接降级后的目标: %v", asked)
			}
		})
	}
}

// TestDownloadCrossHostCredentialsOrFragmentRejected keeps the ValidURL check
// on every hop: a target carrying credentials or a fragment is refused, no
// matter which host it names.
func TestDownloadCrossHostCredentialsOrFragmentRejected(t *testing.T) {
	ca := newTestCA(t, "test-root")
	cert := ca.issue(t, subHost, cdnHost)
	cases := []struct {
		name, loc string
	}{
		{"credentials to other host", "https://user:pw@" + cdnHost + "/final"},
		{"credentials without password", "https://user@" + cdnHost + "/final"},
		{"empty credentials", "https://@" + cdnHost + "/final"},
		{"protocol relative credentials", "//user:pw@" + cdnHost + "/final"},
		{"fragment on other host", "https://" + cdnHost + "/final#frag"},
		{"relative fragment", "/final#frag"},
		{"fragment only", "#frag"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/start" {
					w.Header().Set("Location", tc.loc)
					w.WriteHeader(http.StatusFound)
					return
				}
				_, _ = w.Write([]byte("must-not-be-reached"))
			})
			srv := startTestTLS(t, cert, h)
			rec := &dialRecorder{target: srv}
			lookup := mapLookup(map[string]string{subHost: publicIP, cdnHost: publicIP2})
			env := testEnv(ca, lookup, netdFail, socketPath(t, true), rec.dial)

			body, err := downloadWith(context.Background(), "https://"+subHost+"/start", 0, env)
			if err == nil {
				t.Fatalf("带凭据或片段的重定向必须被拒绝，却返回了 %q", body)
			}
			if !errors.Is(err, ErrDownload) {
				t.Errorf("必须保持 errors.Is(err, ErrDownload): %v", err)
			}
			if got := DownloadClass(err); got != DownloadClassRedirect {
				t.Errorf("分类应为 %s，实际 %q (%v)", DownloadClassRedirect, got, err)
			}
			if !strings.Contains(err.Error(), "无效") {
				t.Errorf("错误文本应说明目标无效: %v", err)
			}
			assertNoLeak(t, err)
			asked := rec.asked()
			if len(asked) != 1 || asked[0] != publicIP+":443" {
				t.Errorf("不得连接非法目标: %v", asked)
			}
		})
	}
}

// TestDownloadCrossHostLoopRejected keeps loop detection across hosts: a chain
// that comes back to an already visited URL is refused.
func TestDownloadCrossHostLoopRejected(t *testing.T) {
	ca := newTestCA(t, "test-root")
	cert := ca.issue(t, subHost, cdnHost, mirrorHost)

	t.Run("back to the saved url", func(t *testing.T) {
		h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.Host + r.URL.Path {
			case subHost + "/a":
				w.Header().Set("Location", "https://"+cdnHost+"/b")
			case cdnHost + "/b":
				w.Header().Set("Location", "https://"+subHost+"/a")
			default:
				http.NotFound(w, r)
			}
			w.WriteHeader(http.StatusFound)
		})
		srv := startTestTLS(t, cert, h)
		rec := &dialRecorder{target: srv}
		lookup := mapLookup(map[string]string{subHost: publicIP, cdnHost: publicIP2})
		env := testEnv(ca, lookup, netdFail, socketPath(t, true), rec.dial)

		_, err := downloadWith(context.Background(), "https://"+subHost+"/a", 0, env)
		if err == nil {
			t.Fatal("跨主机回环必须被拒绝")
		}
		if !errors.Is(err, ErrDownload) {
			t.Errorf("必须保持 errors.Is(err, ErrDownload): %v", err)
		}
		if got := DownloadClass(err); got != DownloadClassRedirect {
			t.Errorf("分类应为 %s，实际 %q (%v)", DownloadClassRedirect, got, err)
		}
		if !strings.Contains(err.Error(), "回环") {
			t.Errorf("错误文本应说明形成回环: %v", err)
		}
		assertNoLeak(t, err)
		if asked := rec.asked(); len(asked) != 2 {
			t.Errorf("回环应在第 2 跳被识别: %v", asked)
		}
	})

	t.Run("cycle between two other hosts", func(t *testing.T) {
		h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.Host + r.URL.Path {
			case subHost + "/start":
				w.Header().Set("Location", "https://"+cdnHost+"/x")
			case cdnHost + "/x":
				w.Header().Set("Location", "https://"+mirrorHost+"/y")
			case mirrorHost + "/y":
				w.Header().Set("Location", "https://"+cdnHost+"/x")
			default:
				http.NotFound(w, r)
			}
			w.WriteHeader(http.StatusFound)
		})
		srv := startTestTLS(t, cert, h)
		rec := &dialRecorder{target: srv}
		lookup := mapLookup(map[string]string{subHost: publicIP, cdnHost: publicIP2, mirrorHost: peerIP})
		env := testEnv(ca, lookup, netdFail, socketPath(t, true), rec.dial)

		_, err := downloadWith(context.Background(), "https://"+subHost+"/start", 0, env)
		if err == nil || DownloadClass(err) != DownloadClassRedirect || !strings.Contains(err.Error(), "回环") {
			t.Fatalf("两台第三主机之间的回环必须被拒绝: %v", err)
		}
		assertNoLeak(t, err)
		if asked := rec.asked(); len(asked) != 3 {
			t.Errorf("回环应在第 3 跳被识别: %v", asked)
		}
	})
}

// TestDownloadCrossHostDNSRebindingPinned checks that the pinning survives the
// relaxed policy: every host of the chain is resolved once per download, so a
// later answer can never move a connection to a private address.
func TestDownloadCrossHostDNSRebindingPinned(t *testing.T) {
	ca := newTestCA(t, "test-root")
	cert := ca.issue(t, subHost, cdnHost)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Host + r.URL.Path {
		case subHost + "/a":
			w.Header().Set("Location", "https://"+cdnHost+"/b")
			w.WriteHeader(http.StatusFound)
		case cdnHost + "/b":
			w.Header().Set("Location", "https://"+cdnHost+"/c")
			w.WriteHeader(http.StatusFound)
		case cdnHost + "/c":
			_, _ = w.Write([]byte("pinned-cross-host"))
		default:
			http.NotFound(w, r)
		}
	})
	srv := startTestTLS(t, cert, h)

	var calls int32
	rebinding := func(_ context.Context, host string) ([]net.IP, error) {
		if strings.EqualFold(host, subHost) {
			return []net.IP{net.ParseIP(publicIP)}, nil
		}
		// The first answer for the redirect host is public; any later one is
		// private (a rebinding attempt).
		if atomic.AddInt32(&calls, 1) == 1 {
			return []net.IP{net.ParseIP(publicIP2)}, nil
		}
		return []net.IP{net.ParseIP(privateIP)}, nil
	}
	rec := &dialRecorder{target: srv}
	env := testEnv(ca, rebinding, netdFail, socketPath(t, true), rec.dial)

	body, err := downloadWith(context.Background(), "https://"+subHost+"/a", 0, env)
	if err != nil || string(body) != "pinned-cross-host" {
		t.Fatalf("跨主机跳转后同一主机的解析结果应被复用: body=%q err=%v", body, err)
	}
	if n := atomic.LoadInt32(&calls); n != 1 {
		t.Errorf("跳转主机在一次下载内只应解析一次，实际 %d 次", n)
	}
	for _, a := range rec.asked() {
		if a != publicIP+":443" && a != publicIP2+":443" {
			t.Errorf("重绑定后的地址不得被使用: %s", a)
		}
	}
}

// TestCrossHostHopValidationUnit exercises nextHop directly, so the scheme rule
// and the literal-address rule are pinned independently of the transport.
func TestCrossHostHopValidationUnit(t *testing.T) {
	cur, err := url.Parse("https://" + subHost + "/dir/start")
	if err != nil {
		t.Fatal(err)
	}
	ok := []struct {
		loc  string
		want string
	}{
		{"https://" + cdnHost + "/a", "https://" + cdnHost + "/a"},
		{"//" + cdnHost + "/a", "https://" + cdnHost + "/a"},
		{"https://" + cdnHost + ":8443/a?x=1", "https://" + cdnHost + ":8443/a?x=1"},
		{"https://" + subHost + ":8443/a", "https://" + subHost + ":8443/a"},
		{"/relative", "https://" + subHost + "/relative"},
		{"https://" + publicIP + "/a", "https://" + publicIP + "/a"},
		{"https://[2001:db8::1]/a", "https://[2001:db8::1]/a"},
	}
	for _, tc := range ok {
		got, err := nextHop(cur, tc.loc, subHost)
		if err != nil {
			t.Errorf("%q 应被接受: %v", tc.loc, err)
			continue
		}
		if got.String() != tc.want {
			t.Errorf("%q 应解析为 %s，实际 %s", tc.loc, tc.want, got.String())
		}
	}
	bad := []struct {
		loc   string
		class string
	}{
		{"http://" + cdnHost + "/a", DownloadClassRedirect},
		{"http://" + subHost + "/a", DownloadClassRedirect},
		{"ftp://" + cdnHost + "/a", DownloadClassRedirect},
		{"https://user:pw@" + cdnHost + "/a", DownloadClassRedirect},
		{"https://" + cdnHost + "/a#f", DownloadClassRedirect},
		{"https://" + privateIP + "/a", DownloadClassPolicy},
		{"https://127.0.0.1/a", DownloadClassPolicy},
		{"https://[::1]/a", DownloadClassPolicy},
		{"https://0.0.0.0/a", DownloadClassPolicy},
		{"https://169.254.169.254/a", DownloadClassPolicy},
		{"https://100.64.0.1/a", DownloadClassPolicy},
	}
	for _, tc := range bad {
		if _, err := nextHop(cur, tc.loc, subHost); err == nil {
			t.Errorf("%q 必须被拒绝", tc.loc)
		} else if got := DownloadClass(err); got != tc.class {
			t.Errorf("%q 分类应为 %s，实际 %q (%v)", tc.loc, tc.class, got, err)
		} else {
			assertNoLeak(t, err)
		}
	}
	// The saved host may be private, whatever its spelling.
	if u, err := url.Parse("https://10.0.0.9:8443/a"); err == nil {
		if _, err := nextHop(u, "https://10.0.0.9:8443/b", "10.0.0.9"); err != nil {
			t.Errorf("用户配置的私网主机自身应被允许: %v", err)
		}
	}
}
