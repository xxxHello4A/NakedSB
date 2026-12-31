package config

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
)

// TestDialerConnectFailuresClassified covers the dial layer: a timeout and a
// refused connection are separated, a canceled context is reported as canceled,
// and none of them leaks the address.
func TestDialerConnectFailuresClassified(t *testing.T) {
	cases := []struct {
		name   string
		err    error
		class  string
		detail string
	}{
		{"connect timeout", timeoutErr{}, DownloadClassTimeout, "连接超时"},
		{"connection refused", errors.New("connection refused"), DownloadClassNetwork, "无法连接目标服务器"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := &downloadDialer{
				userHost: subHost,
				netdPath: socketPath(t, true),
				netd:     netdFail,
				lookup:   staticLookup(publicIP),
				dial: func(context.Context, string, string) (net.Conn, error) {
					return nil, tc.err
				},
			}
			_, err := d.DialContext(context.Background(), "tcp", subHost+":443")
			if err == nil {
				t.Fatal("连接失败时必须返回错误")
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

	t.Run("canceled while dialing", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		dialed := false
		d := &downloadDialer{
			userHost: subHost,
			netdPath: socketPath(t, true),
			netd:     netdFail,
			lookup:   staticLookup(publicIP),
			dial: func(context.Context, string, string) (net.Conn, error) {
				dialed = true
				cancel()
				return nil, errors.New("interrupted")
			},
		}
		_, err := d.DialContext(ctx, "tcp", subHost+":443")
		if !dialed {
			t.Fatal("应先尝试连接一次")
		}
		if DownloadClass(err) != DownloadClassCanceled {
			t.Fatalf("取消应归类为 %s: %v", DownloadClassCanceled, err)
		}
	})
}

// TestDialerResolveFailureClasses covers the resolver branches: a local
// resolution that times out is a timeout, and an already canceled context never
// falls through to the local resolver.
func TestDialerResolveFailureClasses(t *testing.T) {
	t.Run("local resolve timeout", func(t *testing.T) {
		d := &downloadDialer{
			userHost: subHost,
			netdPath: socketPath(t, true),
			netd:     netdFail,
			lookup: func(context.Context, string) ([]net.IP, error) {
				return nil, context.DeadlineExceeded
			},
			dial: func(context.Context, string, string) (net.Conn, error) {
				t.Error("解析超时时不应连接")
				return nil, errors.New("unexpected")
			},
		}
		_, err := d.DialContext(context.Background(), "tcp", subHost+":443")
		if err == nil || DownloadClass(err) != DownloadClassTimeout || !strings.Contains(err.Error(), "DNS 解析超时") {
			t.Fatalf("本地解析超时应归类为 %s: %v", DownloadClassTimeout, err)
		}
		assertNoLeak(t, err)
	})

	t.Run("canceled before resolve", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		d := &downloadDialer{
			userHost: subHost,
			netdPath: socketPath(t, true),
			netd:     netdFail,
			lookup: func(context.Context, string) ([]net.IP, error) {
				t.Error("已取消时不应回退本地解析")
				return []net.IP{net.ParseIP(publicIP)}, nil
			},
			dial: func(context.Context, string, string) (net.Conn, error) {
				t.Error("已取消时不应连接")
				return nil, errors.New("unexpected")
			},
		}
		_, err := d.DialContext(ctx, "tcp", subHost+":443")
		if err == nil || DownloadClass(err) != DownloadClassCanceled {
			t.Fatalf("已取消应归类为 %s: %v", DownloadClassCanceled, err)
		}
		assertNoLeak(t, err)
	})
}
