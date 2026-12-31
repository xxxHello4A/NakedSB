package config

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

// TestDownloadRejectsUnsafeRedirects covers every redirect escape: a downgrade
// to plaintext, a non-http scheme, credentials, fragments, loops, the hop limit
// and a hop to a private literal address. None of them may reach a forbidden
// target. Host changes between hops are allowed for public HTTPS targets and
// are covered by TestDownloadCrossHostHTTPSRedirectsSucceed and friends.
func TestDownloadRejectsUnsafeRedirects(t *testing.T) {
	ca := newTestCA(t, "test-root")
	cert := ca.issue(t, subHost)

	redirect := func(status int, loc string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", loc)
			w.WriteHeader(status)
		}
	}
	cases := []struct {
		name    string
		path    string
		handler http.Handler
		class   string
		detail  string
		maxAsks int
	}{
		{
			name: "downgrade to http", path: "/start",
			handler: redirect(http.StatusFound, "http://"+subHost+"/final"),
			class:   DownloadClassRedirect, detail: "非 HTTPS", maxAsks: 1,
		},
		{
			name: "private literal target", path: "/start",
			handler: redirect(http.StatusFound, "https://"+privateIP+"/final"),
			class:   DownloadClassPolicy, detail: "内网或回环被拒绝", maxAsks: 1,
		},
		{
			name: "loopback target", path: "/start",
			handler: redirect(http.StatusFound, "https://127.0.0.1:443/final"),
			class:   DownloadClassPolicy, detail: "内网或回环被拒绝", maxAsks: 1,
		},
		{
			name: "credentials in target", path: "/start",
			handler: redirect(http.StatusFound, "https://user:pw@"+subHost+"/final"),
			class:   DownloadClassRedirect, detail: "无效", maxAsks: 1,
		},
		{
			name: "fragment in target", path: "/start",
			handler: redirect(http.StatusFound, "/final#frag"),
			class:   DownloadClassRedirect, detail: "无效", maxAsks: 1,
		},
		{
			name: "non-http scheme", path: "/start",
			handler: redirect(http.StatusFound, "file:///data/adb/sing-box/config.json"),
			class:   DownloadClassRedirect, detail: "非 HTTPS", maxAsks: 1,
		},
		{
			name: "missing location", path: "/start",
			handler: redirect(http.StatusFound, ""),
			class:   DownloadClassRedirect, detail: "缺少目标", maxAsks: 1,
		},
		{
			name: "loop", path: "/a",
			handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/a" {
					w.Header().Set("Location", "/b")
				} else {
					w.Header().Set("Location", "/a")
				}
				w.WriteHeader(http.StatusFound)
			}),
			class: DownloadClassRedirect, detail: "回环", maxAsks: 2,
		},
		{
			name: "fourth hop", path: "/x0",
			handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var n int
				_, _ = fmt.Sscanf(r.URL.Path, "/x%d", &n)
				w.Header().Set("Location", fmt.Sprintf("/x%d", n+1))
				w.WriteHeader(http.StatusFound)
			}),
			class: DownloadClassRedirect, detail: "超过 3 次", maxAsks: 4,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := startTestTLS(t, cert, tc.handler)
			rec := &dialRecorder{target: srv}
			env := testEnv(ca, staticLookup(publicIP), netdFail, socketPath(t, true), rec.dial)
			body, err := downloadWith(context.Background(), "https://"+subHost+tc.path+"?token=secret", 0, env)
			if err == nil {
				t.Fatalf("不安全重定向必须被拒绝，却返回了 %q", body)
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
			asked := rec.asked()
			if len(asked) == 0 || len(asked) > tc.maxAsks {
				t.Errorf("连接次数应在 1..%d 之间: %v", tc.maxAsks, asked)
			}
			for _, a := range asked {
				if a != publicIP+":443" {
					t.Errorf("不得连接原链接以外的地址: %s", a)
				}
			}
		})
	}
}

// TestDownloadDirectPrivateSubStoreURLAllowed documents and locks the deliberate
// exception: a saved link that points straight at a private HTTPS address (a
// LAN-side Sub-Store, or the device's own loopback listener) still downloads.
func TestDownloadDirectPrivateSubStoreURLAllowed(t *testing.T) {
	ca := newTestCA(t, "test-root")

	t.Run("LAN host name", func(t *testing.T) {
		const lanHost = "nas.local.test"
		srv := startTestTLS(t, ca.issue(t, lanHost), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/a" {
				http.Redirect(w, r, "/b", http.StatusFound)
				return
			}
			_, _ = w.Write([]byte("lan-ok"))
		}))
		rec := &dialRecorder{target: srv}
		env := testEnv(ca, staticLookup("10.0.0.9"), netdFail, socketPath(t, true), rec.dial)
		body, err := downloadWith(context.Background(), "https://"+lanHost+":8443/a", 0, env)
		if err != nil || string(body) != "lan-ok" {
			t.Fatalf("用户配置的私有 HTTPS Sub-Store 链接不应被拦截: body=%q err=%v", body, err)
		}
		for _, a := range rec.asked() {
			if a != "10.0.0.9:8443" {
				t.Errorf("应连接用户配置主机的解析地址，实际 %s", a)
			}
		}
	})

	t.Run("saved host resolving to loopback", func(t *testing.T) {
		const lanHost = "self.local.test"
		srv := startTestTLS(t, ca.issue(t, lanHost), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("self-ok"))
		}))
		rec := &dialRecorder{target: srv}
		env := testEnv(ca, staticLookup("127.0.0.1"), netdFail, socketPath(t, true), rec.dial)
		if body, err := downloadWith(context.Background(), "https://"+lanHost+"/sub", 0, env); err != nil || string(body) != "self-ok" {
			t.Fatalf("用户配置主机解析到回环不应被拦截: body=%q err=%v", body, err)
		}
	})

	t.Run("loopback literal", func(t *testing.T) {
		srv := startTestTLS(t, ca.issue(t, "127.0.0.1"), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("loopback-ok"))
		}))
		// Real dialer, real local listener, no network involved.
		env := testEnv(ca, staticLookup("127.0.0.1"), netdFail, socketPath(t, true), nil)
		body, err := downloadWith(context.Background(), "https://"+srv+"/sub?token=secret", 0, env)
		if err != nil || string(body) != "loopback-ok" {
			t.Fatalf("直达 127.0.0.1 的用户链接不应被拦截: body=%q err=%v", body, err)
		}
	})

	t.Run("private redirect cannot reach another private host", func(t *testing.T) {
		const lanHost = "nas.local.test"
		srv := startTestTLS(t, ca.issue(t, lanHost), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", "https://10.0.0.8/same")
			w.WriteHeader(http.StatusFound)
		}))
		rec := &dialRecorder{target: srv}
		env := testEnv(ca, staticLookup("10.0.0.9"), netdFail, socketPath(t, true), rec.dial)
		_, err := downloadWith(context.Background(), "https://"+lanHost+":8443/a", 0, env)
		if err == nil || DownloadClass(err) != DownloadClassPolicy {
			t.Fatalf("即使原链接是内网，重定向也不得跳到别的内网主机: %v", err)
		}
		assertNoLeak(t, err)
		if len(rec.asked()) != 1 {
			t.Errorf("不得发起第二跳: %v", rec.asked())
		}
	})

	t.Run("private host may redirect to a public host", func(t *testing.T) {
		const lanHost = "nas.local.test"
		const farHost = "sub.example.test"
		srv := startTestTLS(t, ca.issue(t, lanHost, farHost), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/a" {
				w.Header().Set("Location", "https://"+farHost+"/final")
				w.WriteHeader(http.StatusFound)
				return
			}
			_, _ = w.Write([]byte("proxied"))
		}))
		rec := &dialRecorder{target: srv}
		lookup := mapLookup(map[string]string{lanHost: "10.0.0.9", farHost: publicIP})
		env := testEnv(ca, lookup, netdFail, socketPath(t, true), rec.dial)
		body, err := downloadWith(context.Background(), "https://"+lanHost+":8443/a", 0, env)
		if err != nil || string(body) != "proxied" {
			t.Fatalf("内网反代跳到公网主站应放行: body=%q err=%v", body, err)
		}
		want := []string{"10.0.0.9:8443", publicIP + ":443"}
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

// TestDialerRejectsNonPublicAnswersForOtherHosts is the SSRF guard at the
// dialer: any host other than the one the user saved may only resolve to public
// unicast addresses, and a mixed answer is refused as a whole (fail closed)
// before a socket is opened.
func TestDialerRejectsNonPublicAnswersForOtherHosts(t *testing.T) {
	answers := map[string][]string{
		"rfc1918":       {"192.168.1.10"},
		"ten-slash-8":   {privateIP},
		"loopback":      {"127.0.0.1"},
		"cgnat":         {"100.64.0.1"},
		"link-local":    {"169.254.1.1"},
		"ula":           {"fd00::1"},
		"ipv6-loopback": {"::1"},
		"unspecified":   {"0.0.0.0"},
		"mixed answer":  {publicIP, privateIP},
		"mixed v6":      {"2001:db8::1", "fd00::2"},
	}
	for name, ips := range answers {
		t.Run(name, func(t *testing.T) {
			rec := &dialRecorder{target: "127.0.0.1:1"}
			d := &downloadDialer{
				userHost: subHost,
				netdPath: socketPath(t, true),
				netd:     netdFail,
				lookup:   staticLookup(ips...),
				dial:     rec.dial,
			}
			_, err := d.DialContext(context.Background(), "tcp", "other.example.test:443")
			if err == nil {
				t.Fatal("非用户配置主机解析到非公网地址时必须拒绝")
			}
			if !errors.Is(err, ErrDownload) {
				t.Errorf("必须保持 errors.Is(err, ErrDownload): %v", err)
			}
			if got := DownloadClass(err); got != DownloadClassPolicy {
				t.Errorf("分类应为 %s，实际 %q (%v)", DownloadClassPolicy, got, err)
			}
			if asked := rec.asked(); len(asked) != 0 {
				t.Errorf("策略拒绝前不得建立连接: %v", asked)
			}
			assertNoLeak(t, err)
		})
	}
	// The same holds when the addresses come from netd instead of the fallback.
	rec := &dialRecorder{target: "127.0.0.1:1"}
	d := &downloadDialer{
		userHost: subHost,
		netdPath: socketPath(t, true),
		netd:     netdAnswer(privateIP),
		lookup:   staticLookup(publicIP),
		dial:     rec.dial,
	}
	if _, err := d.DialContext(context.Background(), "tcp", "other.example.test:443"); DownloadClass(err) != DownloadClassPolicy {
		t.Errorf("netd 返回内网地址时同样必须拒绝: %v", err)
	}
	if len(rec.asked()) != 0 {
		t.Errorf("策略拒绝前不得建立连接: %v", rec.asked())
	}
}

// TestDownloadDNSRebindingPinned checks that a host is resolved once per
// download: a second, different answer can never move the connection.
func TestDownloadDNSRebindingPinned(t *testing.T) {
	ca := newTestCA(t, "test-root")
	srv := startTestTLS(t, ca.issue(t, subHost), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/a" {
			http.Redirect(w, r, "/b", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("pinned"))
	}))
	var calls int32
	rebinding := func(context.Context, string) ([]net.IP, error) {
		if atomic.AddInt32(&calls, 1) == 1 {
			return []net.IP{net.ParseIP(publicIP)}, nil
		}
		return []net.IP{net.ParseIP(privateIP)}, nil
	}
	rec := &dialRecorder{target: srv}
	env := testEnv(ca, rebinding, netdFail, socketPath(t, true), rec.dial)
	body, err := downloadWith(context.Background(), "https://"+subHost+"/a", 0, env)
	if err != nil || string(body) != "pinned" {
		t.Fatalf("首跳解析结果应被复用: body=%q err=%v", body, err)
	}
	if n := atomic.LoadInt32(&calls); n != 1 {
		t.Errorf("同一主机在一次下载内只应解析一次，实际 %d 次", n)
	}
	for _, a := range rec.asked() {
		if a != publicIP+":443" {
			t.Errorf("重绑定后的地址不得被使用: %s", a)
		}
	}
}
