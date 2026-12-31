package main

import (
	"context"
	"errors"
	"net"
	"testing"
)

// Android has no /etc/resolv.conf; the default pure-Go resolver would dial
// 127.0.0.1:53 and fail immediately. The probe resolver must always dial the
// explicit non-loopback server, ignoring the address passed by the resolver.
func TestProbeResolverAlwaysDialsExplicitDNSServer(t *testing.T) {
	if probeDNSServer != "223.5.5.5:53" {
		t.Fatalf("DNS probe server must be explicit domestic 223.5.5.5:53, got %q", probeDNSServer)
	}
	var got string
	r := newProbeResolver(func(ctx context.Context, network, addr string) (net.Conn, error) {
		got = network + "|" + addr
		return nil, errors.New("stub")
	})
	if r.Dial == nil || !r.PreferGo {
		t.Fatalf("resolver must use pure-Go lookup with an explicit Dial")
	}
	if _, err := r.Dial(context.Background(), "udp", "127.0.0.1:53"); err == nil {
		t.Fatal("stub dial should return its error")
	}
	if got != "udp|"+probeDNSServer {
		t.Fatalf("resolver dialed %q, want udp|%s", got, probeDNSServer)
	}
}

func TestProbeReasonDNSFailuresAreReadable(t *testing.T) {
	if got := probeReason(&net.DNSError{Err: "no such host", IsNotFound: true}, probeDNSTimeout); got != "域名无解析记录" {
		t.Errorf("NXDOMAIN-like error should map to 域名无解析记录, got %q", got)
	}
	if got := probeReason(&net.DNSError{Err: "server misbehaving"}, probeDNSTimeout); got != "解析失败" {
		t.Errorf("other DNS error should map to 解析失败, got %q", got)
	}
	if got := probeReason(errors.New("something"), probeDNSTimeout); got != "未知错误" {
		t.Errorf("unknown error should still map to 未知错误, got %q", got)
	}
	var de *net.DNSError
	if errors.As(&net.DNSError{Err: "timeout", IsTimeout: true}, &de) == false {
		t.Fatal("sanity: DNSError type")
	}
}
