package config

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"nakedsb.local/manager/internal/store"
)

// ErrDownload is returned for every download failure. The link and its query
// string never appear in the error text.
var ErrDownload = errors.New("下载失败：请检查 HTTPS 链接、网络、大小限制或证书")

// Download failure classes. The values are stable ASCII tokens that carry no
// link, host, node name or secret, so a caller may write them straight into the
// service log. Use DownloadClass to read the class of an error.
const (
	DownloadClassURL        = "url"         // 链接不合法（非 HTTPS、含账号、含片段）
	DownloadClassPolicy     = "policy"      // 目标地址被策略拒绝（内网、回环、重绑定）
	DownloadClassDNS        = "dns"         // netd 与本地解析都未给出地址
	DownloadClassTLS        = "tls"         // TLS 握手或证书校验失败
	DownloadClassTimeout    = "timeout"     // 连接、解析、握手、响应或读取超时
	DownloadClassCanceled   = "canceled"    // 调用方取消
	DownloadClassHTTPStatus = "http_status" // 最终响应不是 200
	DownloadClassRedirect   = "redirect"    // 重定向被拒绝、成环或超限
	DownloadClassSize       = "size"        // 超过大小上限或读取中断
	DownloadClassEmpty      = "empty"       // 响应为空
	DownloadClassNetwork    = "network"     // 其他连接层失败
)

// downloadError is the only error shape Download returns besides the input
// error. It wraps ErrDownload (so existing errors.Is(err, ErrDownload) checks
// keep working) and carries a class plus a fixed, already redacted description.
// The underlying net/http error is inspected but never copied into the text,
// because it embeds the request URL: no link, host, node or key can leak.
type downloadError struct {
	class  string
	detail string
	msg    string
	base   error
}

func (e *downloadError) Error() string {
	if e.msg != "" {
		return e.msg
	}
	if e.detail == "" {
		return ErrDownload.Error()
	}
	return ErrDownload.Error() + " (" + e.detail + ")"
}

// Unwrap keeps errors.Is(err, ErrDownload) working for every class.
func (e *downloadError) Unwrap() error { return e.base }

// dlErrf builds a classified download failure.
func dlErrf(class, detail string) error {
	return &downloadError{class: class, detail: detail, base: ErrDownload}
}

// inputErr is the pre-existing rejection of a missing or malformed link. It is
// deliberately not an ErrDownload, exactly as before.
func inputErr() error {
	return &downloadError{class: DownloadClassURL, msg: "先保存 HTTPS 配置链接", base: nil}
}

// DownloadClass returns the stable failure class of err (one of the
// DownloadClass* constants), or "" when err is nil or came from elsewhere. The
// result never contains a link, host, node name or secret.
func DownloadClass(err error) string {
	if err == nil {
		return ""
	}
	var derr *downloadError
	if errors.As(err, &derr) {
		return derr.class
	}
	return ""
}

// ValidURL accepts only a complete HTTPS link without credentials or fragment.
func ValidURL(s string) bool {
	if s == "" || len(s) > 6144 {
		return false
	}
	if strings.ContainsAny(s, " \t\r\n\\") {
		return false
	}
	u, err := url.Parse(s)
	if err != nil {
		return false
	}
	return u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.Fragment == ""
}

// RedactURL returns a safe display form (scheme + host only).
func RedactURL(s string) string {
	u, err := url.Parse(s)
	if err != nil || u.Hostname() == "" {
		return "未设置"
	}
	return "https://" + u.Host + "/…"
}

// SaveRemote stores the remote link with 0600. The value is never logged.
func SaveRemote(p Paths, link string) error {
	if !ValidURL(link) {
		return errors.New("仅接受 HTTPS 完整配置链接，不能带账号、密码或片段")
	}
	return store.WriteFileAtomic(p.Remote, []byte(link), 0o600)
}

// Remote returns the saved link ("" when absent).
func Remote(p Paths) string {
	b, err := os.ReadFile(p.Remote)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// PanelSecret returns the local panel secret, generating it on first use.
// The value must never reach a log file or the state document.
func PanelSecret(p Paths) (string, error) {
	b, err := os.ReadFile(p.PanelKey)
	if err == nil {
		s := strings.TrimSpace(string(b))
		if len(s) != 43 {
			return "", errors.New("panel.key 无效：长度不是 32 字节 base64url")
		}
		if _, err := base64.RawURLEncoding.DecodeString(s); err != nil {
			return "", errors.New("panel.key 无效：不是 base64url")
		}
		return s, nil
	}
	if !os.IsNotExist(err) {
		return "", err
	}
	raw := make([]byte, PanelSecretN)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	s := base64.RawURLEncoding.EncodeToString(raw)
	if err := store.WriteFileAtomic(p.PanelKey, []byte(s), 0o600); err != nil {
		return "", err
	}
	return s, nil
}

// PanelSecretExists reports whether a secret is already stored (no generation).
func PanelSecretExists(p Paths) bool {
	st, err := os.Stat(p.PanelKey)
	return err == nil && st.Mode().IsRegular() && st.Size() > 0
}

var hostRe = regexp.MustCompile(`^[a-zA-Z0-9_.-]+$`)

// caDirs are the Android system CA bundles, in load order. Android 14+ ships
// the Conscrypt APEX bundle; Android 10–13 keep the classic
// /system/etc/security/cacerts directory. crypto/x509 only knows the Linux
// paths, and this binary is CGO-free, so both have to be read by hand.
var caDirs = []string{
	"/apex/com.android.conscrypt/cacerts",
	"/system/etc/security/cacerts",
}

// roots loads the Go system pool plus every Android CA bundle.
func roots() *x509.CertPool { return loadRoots(caDirs) }

// loadRoots merges the Go system pool with dirs.
func loadRoots(dirs []string) *x509.CertPool {
	pool, _ := x509.SystemCertPool()
	return mergeRoots(pool, dirs)
}

// mergeRoots extends base (nil means an empty pool) with the CA certificates in
// dirs. The same CA is routinely installed in both bundles, so certificates are
// de-duplicated by their DER bytes before being added.
func mergeRoots(base *x509.CertPool, dirs []string) *x509.CertPool {
	if base == nil {
		base = x509.NewCertPool()
	}
	addRootDirs(base, dirs)
	return base
}

// addRootDirs adds every PEM certificate found in dirs to pool and returns how
// many were added (duplicates and unparsable blocks are skipped, unreadable
// directories or files are ignored: a partial bundle beats an empty one).
func addRootDirs(pool *x509.CertPool, dirs []string) int {
	seen := make(map[[sha256.Size]byte]struct{})
	added := 0
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			path := filepath.Join(dir, e.Name())
			if fi, err := os.Stat(path); err != nil || !fi.Mode().IsRegular() {
				continue
			}
			b, err := os.ReadFile(path)
			if err != nil {
				continue
			}
			for rest := b; len(rest) > 0; {
				var blk *pem.Block
				blk, rest = pem.Decode(rest)
				if blk == nil {
					break
				}
				if blk.Type != "CERTIFICATE" {
					continue
				}
				sum := sha256.Sum256(blk.Bytes)
				if _, dup := seen[sum]; dup {
					continue
				}
				cert, err := x509.ParseCertificate(blk.Bytes)
				if err != nil {
					continue
				}
				seen[sum] = struct{}{}
				pool.AddCert(cert)
				added++
			}
		}
	}
	return added
}

// androidLookup speaks the Bionic DNS proxy protocol (netId 0). The pure-Go
// resolver cannot read Android's per-network DNS configuration, so a static
// binary has to ask netd directly.
func androidLookup(ctx context.Context, host string, af int) ([]string, error) {
	if len(host) > 253 || !hostRe.MatchString(host) {
		return nil, dlErrf(DownloadClassDNS, "DNS 解析失败")
	}
	d := net.Dialer{Timeout: dnsDialTimeout}
	c, err := d.DialContext(ctx, "unix", dnsproxydSocket)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	deadline := time.Now().Add(dnsDeadline)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = c.SetDeadline(deadline)
	if _, err := fmt.Fprintf(c, "gethostbyname 0 %s %d\x00", host, af); err != nil {
		return nil, err
	}
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(c, hdr); err != nil || string(hdr) != "222\x00" {
		return nil, dlErrf(DownloadClassDNS, "DNS 解析失败")
	}
	word := func() int {
		var n uint32
		if binary.Read(c, binary.BigEndian, &n) != nil {
			return -1
		}
		return int(n)
	}
	for i := 0; i < 64; i++ {
		n := word()
		if n < 0 || n > 1024 {
			return nil, dlErrf(DownloadClassDNS, "DNS 解析失败")
		}
		if n == 0 {
			break
		}
		if _, err := io.CopyN(io.Discard, c, int64(n)); err != nil {
			return nil, err
		}
	}
	if word() != af {
		return nil, dlErrf(DownloadClassDNS, "DNS 解析失败")
	}
	size := word()
	if size != 4 && size != 16 {
		return nil, dlErrf(DownloadClassDNS, "DNS 解析失败")
	}
	var out []string
	for i := 0; i < 64; i++ {
		n := word()
		if n == 0 {
			break
		}
		if n != 16 {
			return nil, dlErrf(DownloadClassDNS, "DNS 解析失败")
		}
		ip := make([]byte, n)
		if _, err := io.ReadFull(c, ip); err != nil {
			return nil, err
		}
		out = append(out, net.IP(ip[:size]).String())
	}
	return out, nil
}

const (
	// maxRedirects caps the redirect chain; a Sub-Store reverse proxy or an
	// airport short link normally needs one or two hops.
	maxRedirects = 3
	// dnsproxydSocket is Android's Bionic DNS proxy socket (netId 0).
	dnsproxydSocket = "/dev/socket/dnsproxyd"
	dnsDialTimeout  = 5 * time.Second
	dnsDeadline     = 7 * time.Second

	resolveTimeout        = 7 * time.Second
	dialTimeout           = 10 * time.Second
	tlsHandshakeTimeout   = 15 * time.Second
	responseHeaderTimeout = 30 * time.Second
	downloadTimeout       = 140 * time.Second
)

// systemLookup is the controlled local resolver fallback: the Go resolver with
// the device's own configuration (/etc/resolv.conf on Android, or the platform
// resolver when cgo is available). No external DNS server is hardcoded, and no
// plaintext or unverified transport is ever substituted for the fallback.
func systemLookup(ctx context.Context, host string) ([]net.IP, error) {
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	out := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		if a.IP != nil {
			out = append(out, a.IP)
		}
	}
	return out, nil
}

// downloadEnv holds the platform pieces a download depends on. The zero value
// is production (system + Android CA bundles, dnsproxyd, Go resolver, real
// dialer); tests substitute local fakes so no real network is touched.
type downloadEnv struct {
	roots    func() *x509.CertPool
	netd     func(ctx context.Context, host string, af int) ([]string, error)
	lookup   func(ctx context.Context, host string) ([]net.IP, error)
	netdPath string
	dial     func(ctx context.Context, network, addr string) (net.Conn, error)
}

// downloadDialer resolves and connects for a single Download call. It checks
// the address policy on every hop and caches one resolution per host, so the
// whole redirect chain stays pinned to the addresses that passed the check: a
// later DNS answer can no longer move the connection (DNS rebinding).
type downloadDialer struct {
	userHost string // host of the link the user saved: the only host allowed to be private
	netdPath string
	netd     func(ctx context.Context, host string, af int) ([]string, error)
	lookup   func(ctx context.Context, host string) ([]net.IP, error)
	dial     func(ctx context.Context, network, addr string) (net.Conn, error)

	mu     sync.Mutex
	pinned map[string][]net.IP
}

// resolve returns the pinned addresses of host: netd is asked first, and the
// local resolver runs only when netd is absent or returned no address. A policy
// violation is never retried through a second resolver.
func (d *downloadDialer) resolve(ctx context.Context, host string) ([]net.IP, error) {
	key := strings.ToLower(host)
	d.mu.Lock()
	pinned, ok := d.pinned[key]
	d.mu.Unlock()
	if ok && len(pinned) > 0 {
		return pinned, nil
	}
	ips := d.viaNetd(ctx, host)
	if len(ips) == 0 {
		if err := ctx.Err(); err != nil {
			return nil, ctxErr(err)
		}
		rctx, cancel := context.WithTimeout(ctx, resolveTimeout)
		found, err := d.lookup(rctx, host)
		cancel()
		if err != nil || len(found) == 0 {
			if cerr := ctx.Err(); cerr != nil {
				return nil, ctxErr(cerr)
			}
			if errors.Is(err, context.DeadlineExceeded) || isTimeout(err) {
				return nil, dlErrf(DownloadClassTimeout, "DNS 解析超时")
			}
			return nil, dlErrf(DownloadClassDNS, "DNS 解析失败")
		}
		ips = found
	}
	ips = uniqueIPs(ips)
	if len(ips) == 0 {
		return nil, dlErrf(DownloadClassDNS, "DNS 解析失败")
	}
	d.mu.Lock()
	if d.pinned == nil {
		d.pinned = make(map[string][]net.IP)
	}
	d.pinned[key] = ips
	d.mu.Unlock()
	return ips, nil
}

// viaNetd asks Android's DNS proxy for A and AAAA records. Any error, missing
// socket or empty answer simply yields no addresses and lets the caller decide
// whether the local resolver may run.
func (d *downloadDialer) viaNetd(ctx context.Context, host string) []net.IP {
	if d.netd == nil || d.netdPath == "" {
		return nil
	}
	if _, err := os.Stat(d.netdPath); err != nil {
		return nil
	}
	var out []net.IP
	for _, af := range []int{2, 10} {
		if ctx.Err() != nil {
			return out
		}
		raw, err := d.netd(ctx, host, af)
		if err != nil {
			continue
		}
		for _, s := range raw {
			if ip := net.ParseIP(s); ip != nil {
				out = append(out, ip)
			}
		}
	}
	return out
}

// DialContext connects to addr. A literal IP is checked directly, a host name is
// resolved and pinned first, and every address must pass ipAllowed before any
// connection is attempted.
func (d *downloadDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, dlErrf(DownloadClassNetwork, "目标地址无效")
	}
	var ips []net.IP
	if ip := net.ParseIP(host); ip != nil {
		ips = []net.IP{ip}
	} else {
		ips, err = d.resolve(ctx, host)
		if err != nil {
			return nil, err
		}
	}
	allowed := make([]net.IP, 0, len(ips))
	blocked := 0
	for _, ip := range ips {
		if d.ipAllowed(host, ip) {
			allowed = append(allowed, ip)
		} else {
			blocked++
		}
	}
	// Any non-public address in the answer makes the whole answer untrustworthy
	// (it may be a rebinding attempt): fail closed instead of quietly picking a
	// different address.
	if blocked > 0 || len(allowed) == 0 {
		return nil, dlErrf(DownloadClassPolicy, "目标地址不可用（内网或回环被拒绝）")
	}
	var lastErr error
	for _, ip := range allowed {
		if err := ctx.Err(); err != nil {
			return nil, ctxErr(err)
		}
		conn, err := d.dial(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = dlErrf(DownloadClassNetwork, "没有可用地址")
	}
	return nil, classifyConnectError(lastErr, ctx)
}

// ipAllowed reports whether ip may be contacted on behalf of host. The host of
// the link the user saved is trusted with private addresses: a self-hosted
// HTTPS Sub-Store on the LAN (or on the device itself) is a deliberate, direct
// user configuration and is not treated as SSRF. No other host — in particular
// nothing reached through a redirect — may resolve to a private, loopback,
// link-local, CGNAT, multicast or otherwise non-public address.
func (d *downloadDialer) ipAllowed(host string, ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsUnspecified() || ip.IsMulticast() || ip.IsInterfaceLocalMulticast() || ip.IsLinkLocalMulticast() {
		return false
	}
	if isNonPublicIP(ip) {
		return strings.EqualFold(host, d.userHost)
	}
	return true
}

// isNonPublicIP reports whether ip is loopback, private, link-local, CGNAT,
// benchmarking, IETF-reserved or otherwise not a public unicast address.
func isNonPublicIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() || ip.IsMulticast() {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		switch {
		case v4[0] == 0:
			return true
		case v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127: // 100.64.0.0/10 CGNAT
			return true
		case v4[0] == 192 && v4[1] == 0 && v4[2] == 0: // 192.0.0.0/24 IETF protocol assignments
			return true
		case v4[0] == 198 && (v4[1] == 18 || v4[1] == 19): // 198.18.0.0/15 benchmarking
			return true
		case v4[0] >= 240: // 240.0.0.0/4 reserved and broadcast
			return true
		}
	}
	return false
}

// uniqueIPs drops empty and duplicate addresses while keeping order.
func uniqueIPs(in []net.IP) []net.IP {
	out := make([]net.IP, 0, len(in))
	seen := make(map[string]struct{}, len(in))
	for _, ip := range in {
		if ip == nil {
			continue
		}
		key := ip.String()
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, ip)
	}
	return out
}

// Download fetches the remote configuration: HTTPS only, at most maxRedirects
// HTTPS redirects, 8 MiB cap, TLS 1.2+, bounded time. Errors never include the
// link, the host, node names or keys; DownloadClass names the failure class
// (DNS / TLS / timeout / HTTP status / size / redirect / …).
//
// Redirect policy, re-validated hop by hop:
//   - only 301/302/303/307/308 are followed, at most maxRedirects (3) times;
//   - the target must stay HTTPS: no downgrade to plaintext and no other
//     scheme. The host may change — airport short links, a Sub-Store reverse
//     proxy and a CDN all answer with a 302 to another host;
//   - the target must pass ValidURL, so it can carry no credentials and no
//     fragment, and a literal private/loopback address is refused unless it is
//     the host of the saved link (the dialer then enforces the same rule for
//     every host name, on every hop, before a socket is opened);
//   - a hop to an already visited URL is rejected (loop);
//   - each hop is a fresh request, so no cookie, Authorization or Referer
//     header is ever forwarded, and no connection proxy is consulted.
//
// Containment therefore comes from the address policy, not from the host name:
// a saved link may point directly at a private HTTPS address (a LAN-side
// Sub-Store, or 127.0.0.1) — that address is the user's own configuration, not
// attacker-controlled input — while every other host, including every host
// reached through a redirect, may only resolve to public unicast addresses, and
// the first answer for a host is pinned for the rest of the download (DNS
// rebinding).
func Download(ctx context.Context, link string, limit int64) ([]byte, error) {
	return downloadWith(ctx, link, limit, downloadEnv{})
}

// downloadWith is Download with the platform pieces injected (tests use local
// fakes; production passes the zero value).
func downloadWith(ctx context.Context, link string, limit int64, env downloadEnv) ([]byte, error) {
	if !ValidURL(link) {
		return nil, inputErr()
	}
	if limit <= 0 || limit > MaxBytes {
		limit = MaxBytes
	}
	u, err := url.Parse(link)
	if err != nil || u.Hostname() == "" {
		return nil, inputErr()
	}
	if env.roots == nil {
		env.roots = roots
	}
	if env.netd == nil {
		env.netd = androidLookup
	}
	if env.lookup == nil {
		env.lookup = systemLookup
	}
	if env.netdPath == "" {
		env.netdPath = dnsproxydSocket
	}
	dialer := &net.Dialer{Timeout: dialTimeout}
	dl := &downloadDialer{
		userHost: strings.ToLower(u.Hostname()),
		netdPath: env.netdPath,
		netd:     env.netd,
		lookup:   env.lookup,
		dial:     dialer.DialContext,
	}
	if env.dial != nil {
		dl.dial = env.dial
	}
	// Proxy is left nil on purpose: environment proxy variables never reroute
	// the download. Compression is off so a middlebox cannot inflate the body.
	tr := &http.Transport{
		DialContext:           dl.DialContext,
		TLSClientConfig:       &tls.Config{RootCAs: env.roots(), MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:   tlsHandshakeTimeout,
		ResponseHeaderTimeout: responseHeaderTimeout,
		DisableCompression:    true,
	}
	defer tr.CloseIdleConnections()
	// Redirects are followed by hand so that every hop can be re-validated.
	client := &http.Client{
		Timeout:   downloadTimeout,
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	res, err := getWithRedirects(ctx, client, u, dl.userHost)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, dlErrf(DownloadClassHTTPStatus, fmt.Sprintf("HTTP %d", res.StatusCode))
	}
	if res.ContentLength > limit {
		return nil, dlErrf(DownloadClassSize, fmt.Sprintf("超过 %d 字节", limit))
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		if cerr := ctx.Err(); cerr != nil {
			return nil, ctxErr(cerr)
		}
		if isTimeout(err) {
			return nil, dlErrf(DownloadClassTimeout, "读取超时")
		}
		return nil, dlErrf(DownloadClassNetwork, "读取超限或中断")
	}
	if int64(len(body)) > limit {
		return nil, dlErrf(DownloadClassSize, "读取超限或中断")
	}
	if len(body) == 0 {
		return nil, dlErrf(DownloadClassEmpty, "响应为空")
	}
	return body, nil
}

// getWithRedirects performs the request and follows at most maxRedirects
// validated HTTPS redirects (the host may change between hops).
func getWithRedirects(ctx context.Context, client *http.Client, start *url.URL, userHost string) (*http.Response, error) {
	cur := *start
	visited := map[string]struct{}{canonicalURL(start): {}}
	for hop := 0; ; hop++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, cur.String(), nil)
		if err != nil {
			return nil, inputErr()
		}
		// A fresh request every hop: no Cookie, Authorization or Referer is
		// carried over, and the URL itself may not contain credentials.
		res, err := client.Do(req)
		if err != nil {
			return nil, classifyTransportError(err)
		}
		if !isRedirectStatus(res.StatusCode) {
			return res, nil
		}
		loc := strings.TrimSpace(res.Header.Get("Location"))
		res.Body.Close()
		if loc == "" {
			return nil, dlErrf(DownloadClassRedirect, "重定向缺少目标")
		}
		if hop >= maxRedirects {
			return nil, dlErrf(DownloadClassRedirect, fmt.Sprintf("重定向次数超过 %d 次", maxRedirects))
		}
		next, err := nextHop(&cur, loc, userHost)
		if err != nil {
			return nil, err
		}
		key := canonicalURL(next)
		if _, dup := visited[key]; dup {
			return nil, dlErrf(DownloadClassRedirect, "重定向形成回环")
		}
		visited[key] = struct{}{}
		cur = *next
	}
}

// nextHop validates one redirect target against the current URL. The target may
// move to another host or port (short links, reverse proxies and CDNs do
// exactly that), but it must stay HTTPS and must never point at a private
// address that is not the host of the saved link. Host names are not compared
// here: the identity and reachability boundary is the address policy the dialer
// applies to every hop (public unicast only, one pinned answer per host).
func nextHop(cur *url.URL, loc, userHost string) (*url.URL, error) {
	ref, err := url.Parse(loc)
	if err != nil {
		return nil, dlErrf(DownloadClassRedirect, "重定向目标无效")
	}
	next := cur.ResolveReference(ref)
	if !sameScheme(cur, next) {
		return nil, dlErrf(DownloadClassRedirect, "禁止重定向到非 HTTPS")
	}
	if !ValidURL(next.String()) {
		return nil, dlErrf(DownloadClassRedirect, "重定向目标无效")
	}
	// A literal private/loopback target is refused unless it is the host the
	// user saved, so a hop can never land on the LAN or on the device itself.
	// A host name is judged after resolution, by the dialer.
	if ip := net.ParseIP(next.Hostname()); ip != nil && isNonPublicIP(ip) &&
		!strings.EqualFold(next.Hostname(), userHost) {
		return nil, dlErrf(DownloadClassPolicy, "目标地址不可用（内网或回环被拒绝）")
	}
	return next, nil
}

// sameScheme reports whether a and b stay on the same https scheme. Both sides
// must be https: a redirect may not downgrade to plaintext, and no other scheme
// (file, ftp, data, …) is reachable either. The host and port are deliberately
// not compared — see nextHop.
func sameScheme(a, b *url.URL) bool {
	return a.Scheme == "https" && b.Scheme == "https"
}

// effectivePort returns the explicit port or the default for the scheme.
func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	switch u.Scheme {
	case "https":
		return "443"
	case "http":
		return "80"
	}
	return ""
}

// canonicalURL normalises a URL into a loop-detection key (scheme, host, port,
// path, query). It is only ever used as a map key.
func canonicalURL(u *url.URL) string {
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Hostname()) + ":" +
		effectivePort(u) + path + "?" + u.RawQuery
}

// isRedirectStatus reports whether code is a redirect this downloader follows.
func isRedirectStatus(code int) bool {
	switch code {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
		http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return true
	}
	return false
}

// classifyTransportError maps a net/http error to a class without copying its
// text: transport errors embed the request URL, so the original error is only
// inspected, never returned.
func classifyTransportError(err error) error {
	var derr *downloadError
	if errors.As(err, &derr) {
		return derr // 已分类的拨号器错误，文本本身安全
	}
	if errors.Is(err, context.Canceled) {
		return dlErrf(DownloadClassCanceled, "下载已取消")
	}
	if errors.Is(err, context.DeadlineExceeded) || isTimeout(err) {
		return dlErrf(DownloadClassTimeout, "请求超时")
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return dlErrf(DownloadClassDNS, "DNS 解析失败")
	}
	if isTLSError(err) {
		return dlErrf(DownloadClassTLS, tlsDetail(err))
	}
	return dlErrf(DownloadClassNetwork, "无法连接目标服务器")
}

// classifyConnectError maps the last dial failure to a class.
func classifyConnectError(err error, ctx context.Context) error {
	if cerr := ctx.Err(); cerr != nil {
		return ctxErr(cerr)
	}
	if isTimeout(err) {
		return dlErrf(DownloadClassTimeout, "连接超时")
	}
	return dlErrf(DownloadClassNetwork, "无法连接目标服务器")
}

// ctxErr maps a context error to the timeout or canceled class.
func ctxErr(err error) error {
	if errors.Is(err, context.DeadlineExceeded) {
		return dlErrf(DownloadClassTimeout, "请求超时")
	}
	return dlErrf(DownloadClassCanceled, "下载已取消")
}

// isTLSError reports whether err is a TLS handshake or certificate failure.
// http.ErrSchemeMismatch belongs here: the transport only reports it when the
// peer answered a TLS handshake with plaintext, i.e. a downgrade attempt.
func isTLSError(err error) bool {
	if errors.Is(err, http.ErrSchemeMismatch) {
		return true
	}
	var (
		uaErr  x509.UnknownAuthorityError
		hnErr  x509.HostnameError
		ciErr  x509.CertificateInvalidError
		srErr  x509.SystemRootsError
		verErr *tls.CertificateVerificationError
		recErr tls.RecordHeaderError
		alert  tls.AlertError
	)
	if errors.As(err, &uaErr) || errors.As(err, &hnErr) || errors.As(err, &ciErr) ||
		errors.As(err, &srErr) || errors.As(err, &verErr) || errors.As(err, &recErr) ||
		errors.As(err, &alert) {
		return true
	}
	return strings.Contains(err.Error(), "tls:")
}

// tlsDetail names the TLS failure without echoing a host or certificate text.
func tlsDetail(err error) string {
	var (
		uaErr x509.UnknownAuthorityError
		hnErr x509.HostnameError
		ciErr x509.CertificateInvalidError
	)
	switch {
	case errors.As(err, &uaErr), errors.As(err, &ciErr):
		return "TLS 证书不受信任"
	case errors.As(err, &hnErr):
		return "TLS 证书与目标域名不匹配"
	}
	return "TLS 握手失败"
}

// isTimeout reports whether err is a timeout (net.Error or os.IsTimeout).
func isTimeout(err error) bool {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	return os.IsTimeout(err)
}

// DownloadError classifies errno-free download failures for the CLI error shape.
// The cause is the same redacted text as err.Error(); the machine-readable
// failure class is available through DownloadClass. Retryability is unchanged
// from the original contract (every failure is reported as retryable).
func DownloadError(err error) (cause string, retryable bool) {
	if err == nil {
		return "", false
	}
	return err.Error(), true
}

// Digest returns the sha256 of a byte slice as hex.
func Digest(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
