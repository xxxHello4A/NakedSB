package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"nakedsb.local/manager/internal/store"
)

// TProxyPort / MixedPort are the fixed data plane ports shared with netrules.
const (
	PanelAddr   = "127.0.0.1:9090"
	MixedPort   = 7890
	TProxyPort  = 7893
	FakeIPRange = "198.19.0.0/16"
	MaxBytes    = 8 << 20

	// RuleSetName is the cache sub-directory reserved for local rule_set files.
	// It is the only place a configuration may point a local rule_set at.
	RuleSetName = "rule_set"
)

// ruleSetSuffix is the fixed tail of that directory. It is anchored to the data
// root rather than to one Paths value so the structural check in Parse works
// without a path set, while the derivation re-checks it against the real one.
const ruleSetSuffix = "/data/adb/sing-box/cache/" + RuleSetName

// Doc is a parsed user configuration.
type Doc map[string]any

// allowedTop is the top-level allowlist. Anything else is rejected: the config
// must not be able to add listeners, local files or system routing entries.
var allowedTop = map[string]bool{
	"$schema": true, "log": true, "dns": true, "inbounds": true,
	"outbounds": true, "endpoints": true, "route": true,
	"experimental": true, "certificate": true, "http_clients": true,
}

// forbiddenKeys are local-file, host and system-routing fields that a remote
// configuration must never carry.
var forbiddenKeys = map[string]bool{
	"output": true, "certificate_path": true, "key_path": true,
	"routing_mark": true, "bind_interface": true, "netns": true,
	"network_namespace": true, "interface_name": true,
	"external_ui_download_url": true, "system": true, "system_interface": true,
	"private_key_path": true, "key_log_path": true, "store_path": true,
	"working_directory": true, "auto_route": true, "auto_redirect": true,
	"set_system_proxy": true, "detour_path": true, "directory": true,
	"file": true, "download_path": true, "initial_path": true,
}

// Summary describes a validated configuration for `config-info`.
type Summary struct {
	Nodes     int      `json:"nodes"`
	Inbounds  []string `json:"inbounds"`
	FakeIP    bool     `json:"fakeip"`
	HijackDNS bool     `json:"hijack_dns"`
	RuleSets  int      `json:"rule_sets"`
	UpdatedAt int64    `json:"updated_at"`
	Digest    string   `json:"digest"`
	StructOK  bool     `json:"struct_ok"`
	SizeBytes int      `json:"size_bytes"`
	// StackIPv6 reports whether the derived run configuration keeps the IPv6
	// tproxy inbound, i.e. whether IPv6 traffic will be proxied.
	StackIPv6 bool `json:"stack_ipv6"`
}

// stackMode tells the validator what the running kernel can provide.
type stackMode int

const (
	// stackUnknown is used by Parse: only the structure is checked. A document
	// without an IPv6 tproxy stays structurally valid, because a device without
	// IPv6 may legitimately run a pure IPv4 configuration.
	stackUnknown stackMode = iota
	// stackDual requires the IPv6 tproxy inbound: a dual-stack device must proxy
	// both families, a missing IPv6 inbound is a configuration error.
	stackDual
	// stackV4Only accepts the IPv6 tproxy inbound but drops it when the run
	// configuration is derived, and refuses any other listener on ::1.
	stackV4Only
)

// Parse decodes and structurally validates a configuration document.
//
// Parse is stack agnostic: the IPv6 requirement is enforced by
// ValidateForStack / DeriveForStack, where the kernel capability is known.
func Parse(data []byte) (Doc, error) {
	if len(data) == 0 {
		return nil, errors.New("配置为空")
	}
	if len(data) > MaxBytes {
		return nil, fmt.Errorf("配置超过 %d 字节上限", MaxBytes)
	}
	var doc Doc
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, errors.New("配置文件不是合法的 JSON 对象")
	}
	if doc == nil {
		return nil, errors.New("配置文件不是合法的 JSON 对象")
	}
	if err := Validate(doc); err != nil {
		return nil, err
	}
	return doc, nil
}

// Validate checks the structural contract of a configuration document without
// assuming anything about the kernel's address families.
func Validate(doc Doc) error { return validate(doc, stackUnknown) }

// ValidateForStack checks the document against what the kernel can provide.
// v6 false means "this device has no IPv6": the IPv6 tproxy inbound becomes
// optional and is dropped during derivation; v6 true requires it.
func ValidateForStack(doc Doc, v6 bool) error {
	return validate(doc, modeFor(v6))
}

func modeFor(v6 bool) stackMode {
	if v6 {
		return stackDual
	}
	return stackV4Only
}

func validate(doc Doc, mode stackMode) error {
	for k := range doc {
		if !allowedTop[k] {
			return fmt.Errorf("不允许的顶层字段 %q", k)
		}
	}
	for k, v := range doc {
		if k == "$schema" || k == "certificate" {
			continue
		}
		if err := scanValue(v, k); err != nil {
			return err
		}
	}
	if err := validateInbounds(doc, mode); err != nil {
		return err
	}
	if err := validateDNS(doc); err != nil {
		return err
	}
	if err := validateRoute(doc); err != nil {
		return err
	}
	if nodes(doc) == 0 {
		return errors.New("配置没有任何可用出站节点")
	}
	return nil
}

// scanValue walks the document rejecting local-file and system keys.
func scanValue(v any, path string) error {
	switch t := v.(type) {
	case map[string]any:
		for k, child := range t {
			if k == "headers" || k == "predefined" {
				if _, ok := child.(map[string]any); ok {
					continue
				}
			}
			if k != strings.ToLower(k) {
				return fmt.Errorf("字段 %q 必须小写", path+"."+k)
			}
			if forbiddenKeys[k] {
				return fmt.Errorf("字段 %q 不允许出现在远程配置中", path+"."+k)
			}
			if strings.HasSuffix(k, "_path") {
				return fmt.Errorf("字段 %q 指向本地文件，不允许", path+"."+k)
			}
			if err := scanValue(child, path+"."+k); err != nil {
				return err
			}
		}
	case []any:
		for _, child := range t {
			if err := scanValue(child, path+"[]"); err != nil {
				return err
			}
		}
	}
	return nil
}

func isLoopback(host string) bool {
	switch host {
	case "127.0.0.1", "::1", "localhost":
		return true
	}
	return false
}

// validateInbounds enforces the fixed transparent + mixed listeners.
//
// The IPv4 tproxy and the mixed listener are always required. The IPv6 tproxy is
// required only on a dual-stack device; without IPv6 it may be absent, and when
// present it is stripped during derivation. Any other listener on ::1 is refused
// when the device has no IPv6, because it could never bind.
func validateInbounds(doc Doc, mode stackMode) error {
	raw, ok := doc["inbounds"]
	if !ok {
		return errors.New("缺少 inbounds")
	}
	list, ok := raw.([]any)
	if !ok {
		return errors.New("inbounds 必须是数组")
	}
	want := map[string]bool{"tproxy4": false, "tproxy6": false, "mixed": false}
	for _, item := range list {
		in, ok := item.(map[string]any)
		if !ok {
			return errors.New("inbounds 元素必须是对象")
		}
		typ, _ := in["type"].(string)
		// sing-box 1.13+ rejects legacy inbound-level sniff fields; silently
		// dropping them when splitting hybrid would be worse, so fail early.
		for _, legacy := range []string{"sniff", "sniff_override_destination", "sniff_timeout", "domain_strategy"} {
			if _, found := in[legacy]; found {
				return fmt.Errorf("inbound %s 使用了 sing-box 1.14 已拒绝的旧字段 %s，请改用路由 sniff 动作", tagOf(in), legacy)
			}
		}
		host, _ := in["listen"].(string)
		port := number(in["listen_port"])
		if host == "" {
			return fmt.Errorf("inbound %s 缺少 listen", tagOf(in))
		}
		if !isLoopback(host) {
			return fmt.Errorf("inbound %s 只能监听回环地址，禁止 %s", tagOf(in), host)
		}
		switch typ {
		case "tproxy":
			if port != TProxyPort {
				return fmt.Errorf("tproxy inbound %s 端口必须是 %d", tagOf(in), TProxyPort)
			}
			if host == "::1" {
				want["tproxy6"] = true
			} else {
				want["tproxy4"] = true
			}
		case "mixed":
			if port != MixedPort {
				return fmt.Errorf("mixed inbound %s 端口必须是 %d", tagOf(in), MixedPort)
			}
			if host == "::1" && mode == stackV4Only {
				return fmt.Errorf("inbound %s 监听 ::1，但本机没有可用的 IPv6，请改用 127.0.0.1", tagOf(in))
			}
			want["mixed"] = true
		default:
			if host == "::1" && mode == stackV4Only {
				return fmt.Errorf("inbound %s 监听 ::1，但本机没有可用的 IPv6，请改用 127.0.0.1", tagOf(in))
			}
			// Other inbound types are allowed only on ephemeral loopback ports.
			if port == TProxyPort || port == MixedPort {
				return fmt.Errorf("inbound %s 占用了数据面端口", tagOf(in))
			}
		}
	}
	required := []string{"tproxy4", "mixed"}
	if mode == stackDual {
		required = []string{"tproxy4", "tproxy6", "mixed"}
	}
	for _, name := range required {
		if !want[name] {
			if name == "tproxy6" {
				return fmt.Errorf("缺少必需的 inbound: %s（本机 IPv6 可用时必须提供 ::1:%d 的 tproxy 入站）", name, TProxyPort)
			}
			return fmt.Errorf("缺少必需的 inbound: %s", name)
		}
	}
	return nil
}

func tagOf(in map[string]any) string {
	if t, ok := in["tag"].(string); ok && t != "" {
		return t
	}
	return "inbound"
}

func number(v any) int {
	if f, ok := v.(float64); ok {
		return int(f)
	}
	return 0
}

// validateDNS accepts a legitimate sing-box DNS block with or without FakeIP.
//
// A FakeIP server is optional, but when one is declared it must use the range
// the data plane hijacks (198.19.0.0/16): a FakeIP server with any other range
// would hand out addresses nothing routes. Every server needs a unique tag and
// either a type (1.12+) or an address (legacy), so an empty or malformed DNS
// section is still rejected.
func validateDNS(doc Doc) error {
	raw, ok := doc["dns"]
	if !ok {
		return errors.New("缺少 dns")
	}
	dns, ok := raw.(map[string]any)
	if !ok {
		return errors.New("dns 必须是对象")
	}
	servers, ok := dns["servers"].([]any)
	if !ok || len(servers) == 0 {
		return errors.New("dns.servers 必须是非空数组")
	}
	tags := map[string]bool{}
	for _, s := range servers {
		m, ok := s.(map[string]any)
		if !ok {
			return errors.New("dns.servers 元素必须是对象")
		}
		tag, _ := m["tag"].(string)
		if strings.TrimSpace(tag) == "" {
			return errors.New("dns.servers 元素缺少 tag")
		}
		if tags[tag] {
			return fmt.Errorf("dns.servers 存在重复 tag %q", tag)
		}
		tags[tag] = true
		typ, _ := m["type"].(string)
		addr, _ := m["address"].(string)
		if typ == "" && addr == "" {
			return fmt.Errorf("dns 服务器 %q 缺少 type 或 address", tag)
		}
		if typ != "fakeip" {
			continue
		}
		// FakeIP is optional, but the convention the data plane relies on is not.
		if r, _ := m["inet4_range"].(string); r != FakeIPRange {
			return fmt.Errorf("dns 中缺少 inet4_range=%s 的 fakeip 服务器", FakeIPRange)
		}
	}
	return nil
}

func validateRoute(doc Doc) error {
	raw, ok := doc["route"]
	if !ok {
		return errors.New("缺少 route")
	}
	route, ok := raw.(map[string]any)
	if !ok {
		return errors.New("route 必须是对象")
	}
	hijack := false
	if rules, ok := route["rules"].([]any); ok {
		for _, r := range rules {
			if m, ok := r.(map[string]any); ok && m["action"] == "hijack-dns" {
				hijack = true
			}
		}
	}
	if !hijack {
		return errors.New("route.rules 缺少 hijack-dns 动作")
	}
	if sets, ok := route["rule_set"].([]any); ok {
		seen := map[string]bool{}
		for _, s := range sets {
			m, ok := s.(map[string]any)
			if !ok {
				return errors.New("rule_set 元素必须是对象")
			}
			if err := ruleTags(m, seen); err != nil {
				return err
			}
			switch typ, _ := m["type"].(string); typ {
			case "remote":
				u, _ := m["url"].(string)
				if !ValidURL(u) {
					return errors.New("rule_set.url 必须是 HTTPS 完整链接")
				}
				if _, bad := m["path"]; bad {
					return errors.New("rule_set 不允许指定本地 path")
				}
			case "local":
				if _, bad := m["url"]; bad {
					return errors.New("本地 rule_set 不允许携带 url")
				}
				// Only the pre-compiled binary format is accepted: parsing a
				// plaintext source rule-set is a memory hazard on a phone.
				if format, _ := m["format"].(string); format != "" && format != "binary" {
					return fmt.Errorf("本地 rule_set 只接受 binary 格式，实际 %q", format)
				}
				p, _ := m["path"].(string)
				if err := validateRuleSetPath(p); err != nil {
					return err
				}
			case "inline":
				if _, bad := m["path"]; bad {
					return errors.New("inline rule_set 不允许指定本地 path")
				}
			default:
				return errors.New("规则集类型不受支持")
			}
		}
	}
	return nil
}

// RuleSetDir returns the only directory local rule_set files may live in for
// the given installation.
func RuleSetDir(p Paths) string { return filepath.Join(p.CacheDir, RuleSetName) }

// validateRuleSetPath checks a local rule_set path without touching the
// filesystem. The path must be absolute, already normalised, and point directly
// at a file in the reserved cache sub-directory: no relative path, no "..", no
// nested directory and no other location can pass. The file itself has to be a
// regular file inside that directory, which is verified against the real path
// set in checkLocalRuleSets.
func validateRuleSetPath(p string) error {
	if strings.TrimSpace(p) == "" {
		return errors.New("本地 rule_set 缺少 path")
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("rule_set.path 包含控制字符: %q", p)
		}
	}
	if !strings.HasPrefix(p, "/") {
		return fmt.Errorf("rule_set.path 必须是绝对路径: %q", p)
	}
	if clean := filepath.Clean(p); clean != p {
		return fmt.Errorf("rule_set.path 必须是规范化路径: %q", p)
	}
	dir := filepath.Dir(p)
	if dir != ruleSetSuffix && !strings.HasSuffix(dir, ruleSetSuffix) {
		return fmt.Errorf("rule_set.path 只能位于缓存专用子目录 %s 内: %q", ruleSetSuffix, p)
	}
	name := filepath.Base(p)
	if name == "" || name == "." || name == ".." || strings.HasPrefix(name, ".") {
		return fmt.Errorf("rule_set.path 文件名不合法: %q", p)
	}
	if strings.ContainsAny(name, `/\`) {
		return fmt.Errorf("rule_set.path 只能是该目录下的单个文件: %q", p)
	}
	return nil
}

// CheckLocalRuleSets re-checks every local rule_set against the real path set.
// It is exported so config-check can apply the same runtime check as Derive,
// keeping the "check" and "start" verdicts identical.
func CheckLocalRuleSets(p Paths, doc Doc) error { return checkLocalRuleSets(p, doc) }

// checkLocalRuleSets re-checks every local rule_set against the real path set:
// the file must sit directly in RuleSetDir(p), no component may be a symlink,
// and the file must exist as a regular file. A path that cannot be verified is
// refused rather than risked.
func checkLocalRuleSets(p Paths, doc Doc) error {
	route, _ := doc["route"].(map[string]any)
	sets, _ := route["rule_set"].([]any)
	for _, s := range sets {
		m, ok := s.(map[string]any)
		if !ok || m["type"] != "local" {
			continue
		}
		path, _ := m["path"].(string)
		if err := validateRuleSetPath(path); err != nil {
			return err
		}
		dir := RuleSetDir(p)
		if filepath.Dir(path) != dir {
			return fmt.Errorf("本地 rule_set 只能使用 %s 下的文件: %q", dir, path)
		}
		if err := checkRuleSetFile(p, path); err != nil {
			return err
		}
	}
	return nil
}

// checkRuleSetFile verifies the cached rule-set file itself.
func checkRuleSetFile(p Paths, path string) error {
	if p.CacheDir == "" {
		return errors.New("缓存目录未配置，无法校验本地 rule_set")
	}
	dir := filepath.Dir(path)
	for _, d := range []string{p.CacheDir, dir} {
		st, err := os.Lstat(d)
		if err != nil {
			return fmt.Errorf("本地 rule_set 目录不可用: %w", err)
		}
		if st.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("本地 rule_set 目录不能是符号链接: %s", d)
		}
		if !st.IsDir() {
			return fmt.Errorf("本地 rule_set 路径不是目录: %s", d)
		}
	}
	st, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("本地 rule_set 文件不存在: %s", path)
		}
		return fmt.Errorf("本地 rule_set 文件不可访问: %w", err)
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("本地 rule_set 文件不能是符号链接: %s", path)
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("本地 rule_set 必须是普通文件: %s", path)
	}
	// Belt and braces: after resolving every component the file must still be
	// directly inside the reserved directory.
	realDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return fmt.Errorf("本地 rule_set 目录无法解析: %w", err)
	}
	realFile, err := filepath.EvalSymlinks(path)
	if err != nil {
		return fmt.Errorf("本地 rule_set 文件无法解析: %w", err)
	}
	if filepath.Dir(realFile) != realDir || !strings.HasPrefix(realFile, realDir+"/") {
		return fmt.Errorf("本地 rule_set 路径越出缓存专用子目录: %s", path)
	}
	return nil
}

// dropIPv6Inbounds removes every inbound listening on ::1 from a derived
// document and returns the tags that disappeared. Validation has already
// established that these are the IPv6 tproxy listeners.
func dropIPv6Inbounds(doc Doc) map[string]bool {
	list, ok := doc["inbounds"].([]any)
	if !ok {
		return nil
	}
	dropped := map[string]bool{}
	kept := make([]any, 0, len(list))
	for _, item := range list {
		if m, ok := item.(map[string]any); ok {
			if host, _ := m["listen"].(string); host == "::1" {
				if tag, _ := m["tag"].(string); tag != "" {
					dropped[tag] = true
				}
				continue
			}
		}
		kept = append(kept, item)
	}
	doc["inbounds"] = kept
	return dropped
}

// ruleVerdict is the truth value of a rule for the traffic that is still
// reachable once the IPv6 inbounds have been removed.
type ruleVerdict int

const (
	// ruleResidual: the rule still depends on the traffic and stays in place.
	ruleResidual ruleVerdict = iota
	// ruleNever: the rule can no longer match any remaining connection.
	ruleNever
	// ruleAlways: the rule matches every remaining connection.
	ruleAlways
)

// ruleOutcome is the folded form of one rule.
type ruleOutcome struct {
	rule    any
	verdict ruleVerdict
	changed bool
}

// ruleControlKeys are the structural fields shared by default and logical
// rules (sing-box 1.14.10 option.Rule / option.LogicalRule).
var ruleControlKeys = keySet("type", "mode", "rules", "invert")

func keySet(names ...string) map[string]bool {
	m := make(map[string]bool, len(names))
	for _, n := range names {
		m[n] = true
	}
	return m
}

// routeConditionKeys are the match fields of a route rule: exactly the JSON
// keys of sing-box 1.14.10 option.RawDefaultRule. Everything else in a rule
// belongs to its action (option.RawRuleAction) and is kept when a rule has to
// be rebuilt as an unconditional match.
//
// VERSION-SENSITIVE: upgrade these tables together with sing-box. A new match
// key missing here would survive as a condition on a supposedly unconditional
// rule; TestConditionKeyTablesPinnedToUpstream guards the size and names.
var routeConditionKeys = keySet(
	"inbound", "ip_version", "network", "auth_user", "protocol", "client",
	"domain", "domain_suffix", "domain_keyword", "domain_regex",
	"geosite", "source_geoip", "geoip",
	"source_ip_cidr", "source_ip_is_private", "ip_cidr", "ip_is_private",
	"source_port", "source_port_range", "port", "port_range",
	"process_name", "process_path", "process_path_regex",
	"package_name", "package_name_regex", "user", "user_id",
	"clash_mode", "network_type", "network_is_expensive", "network_is_constrained",
	"wifi_ssid", "wifi_bssid",
	"interface_address", "network_interface_address", "default_interface_address",
	"source_mac_address", "source_hostname", "preferred_by",
	"rule_set", "rule_set_ip_cidr_match_source", "rule_set_ipcidr_match_source",
	"invert",
)

// dnsConditionKeys are the match fields of a DNS rule: exactly the JSON keys
// of sing-box 1.14.10 option.RawDefaultDNSRule, which has its own dialect
// (query_type, match_response, response_* ...) and even keeps a legacy
// "outbound" matcher.
var dnsConditionKeys = keySet(
	"inbound", "ip_version", "query_type", "query_client_subnet", "query_dnssec",
	"network", "auth_user", "protocol",
	"domain", "domain_suffix", "domain_keyword", "domain_regex",
	"source_ip_cidr", "source_ip_is_private",
	"source_port", "source_port_range", "port", "port_range",
	"process_name", "process_path", "process_path_regex",
	"package_name", "package_name_regex", "user", "user_id", "outbound",
	"clash_mode", "network_type", "network_is_expensive", "network_is_constrained",
	"wifi_ssid", "wifi_bssid",
	"interface_address", "network_interface_address", "default_interface_address",
	"source_mac_address", "source_hostname", "preferred_by",
	"rule_set", "rule_set_ip_cidr_match_source",
	"match_response", "ip_cidr", "ip_is_private", "ip_accept_any",
	"response_rcode", "response_answer", "response_ns", "response_extra",
	"geosite", "source_geoip", "geoip",
	"rule_set_ip_cidr_accept_empty", "rule_set_ipcidr_match_source",
	"invert",
)

// pruneInboundRules rewrites every rule that refers to an inbound removed by
// dropIPv6Inbounds, in both route.rules and dns.rules, so that the derived
// document keeps the routing behaviour of the user document.
//
// sing-box matches "inbound" as a set membership test on the inbound tag and
// applies "invert" to the whole rule, at every nesting level (see
// route/rule/rule_item_inbound.go and route/rule/rule_abstract.go in 1.14.10).
// A removed inbound can never be the tag of a connection again, which fixes
// the truth value of every condition built only from removed tags:
//
//   - some tags survive: the removed ones are dropped from the list; the rule
//     keeps its remaining conditions and its invert, so it still means the same
//     for the inbounds that are left;
//   - every listed tag is gone: the condition is constantly false, so the rule
//     is dead without invert (dropped, just like the inbound itself);
//   - every listed tag is gone and the rule is inverted: the rule matches every
//     remaining connection (¬false), so it becomes an unconditional rule. It is
//     never enough to delete the "inbound" key alone: a rule without any match
//     field matches everything in sing-box, and an "invert" without a condition
//     is ignored by route/rule/rule_abstract.go, so also inverting rules that
//     keep other conditions must be folded exactly.
//
// Logical rules are folded the same way: a dead branch kills an "and" and
// disappears from an "or", a constantly true branch satisfies an "or" and
// disappears from an "and", and the logical rule's own invert flips the result.
// Rule order is preserved throughout. A rule whose structure cannot be folded
// with certainty is refused with its position instead of being rewritten by
// guesswork.
func pruneInboundRules(doc Doc, dropped map[string]bool) error {
	if len(dropped) == 0 {
		return nil
	}
	sections := []struct {
		name string
		keys map[string]bool
	}{
		{"route", routeConditionKeys},
		{"dns", dnsConditionKeys},
	}
	for _, s := range sections {
		section, ok := doc[s.name].(map[string]any)
		if !ok {
			continue
		}
		rules, ok := section["rules"].([]any)
		if !ok {
			continue
		}
		kept := make([]any, 0, len(rules))
		changed := false
		for i, raw := range rules {
			path := fmt.Sprintf("%s.rules[%d]", s.name, i)
			out, err := rewriteRule(raw, dropped, s.keys, path, 0)
			if err != nil {
				return err
			}
			if out.changed {
				changed = true
			}
			switch out.verdict {
			case ruleNever:
				// The rule can no longer match anything: it is as good as gone.
				changed = true
			case ruleAlways:
				rule, err := unconditionalRule(out.rule, s.keys, path)
				if err != nil {
					return err
				}
				kept = append(kept, rule)
			default:
				kept = append(kept, out.rule)
			}
		}
		if changed {
			section["rules"] = kept
		}
	}
	return nil
}

// rewriteRule folds one route or dns rule against the removed inbound tags.
// depth counts logical nesting: nested rules carry no action in sing-box.
func rewriteRule(raw any, dropped map[string]bool, keys map[string]bool, path string, depth int) (ruleOutcome, error) {
	m, ok := raw.(map[string]any)
	if !ok {
		return ruleOutcome{}, fmt.Errorf("%s 不是对象，无法证明移除 IPv6 入站后仍然等价", path)
	}
	if depth > 0 {
		// sing-box refuses rule actions in nested rules; an unknown field here
		// could also hide a second way of matching the inbound.
		for k := range m {
			if keys[k] || ruleControlKeys[k] {
				continue
			}
			return ruleOutcome{}, fmt.Errorf("%s 嵌套规则不支持字段 %q", path, k)
		}
	}
	switch typ, _ := m["type"].(string); typ {
	case "", "default":
		if _, has := m["rules"]; has {
			return ruleOutcome{}, fmt.Errorf("%s 默认规则不允许 rules 字段", path)
		}
		return rewriteDefaultRule(m, dropped, path)
	case "logical":
		return rewriteLogicalRule(m, dropped, keys, path, depth)
	default:
		return ruleOutcome{}, fmt.Errorf("%s 使用了不支持的规则类型 %q", path, typ)
	}
}

// rewriteDefaultRule folds the inbound condition of one default rule.
func rewriteDefaultRule(m map[string]any, dropped map[string]bool, path string) (ruleOutcome, error) {
	invert, err := ruleInvert(m, path)
	if err != nil {
		return ruleOutcome{}, err
	}
	raw, has := m["inbound"]
	if !has {
		// No inbound condition: nothing to fold.
		return ruleOutcome{rule: m}, nil
	}
	tags, err := inboundTags(raw, path)
	if err != nil {
		return ruleOutcome{}, err
	}
	keep := make([]string, 0, len(tags))
	for _, tag := range tags {
		if !dropped[tag] {
			keep = append(keep, tag)
		}
	}
	if len(keep) == len(tags) {
		// An empty list is no condition at all in sing-box, and no removed tag
		// is referenced here: the rule is already free of IPv6 inbounds.
		return ruleOutcome{rule: m}, nil
	}
	if len(keep) == 0 {
		// Every listed tag is gone, so the condition is constantly false.
		if invert {
			return ruleOutcome{rule: m, verdict: ruleAlways, changed: true}, nil
		}
		return ruleOutcome{rule: m, verdict: ruleNever, changed: true}, nil
	}
	list := make([]any, 0, len(keep))
	for _, tag := range keep {
		list = append(list, tag)
	}
	return ruleOutcome{rule: replaceKey(m, "inbound", list), changed: true}, nil
}

// rewriteLogicalRule folds a logical rule from its folded branches.
func rewriteLogicalRule(m map[string]any, dropped map[string]bool, keys map[string]bool, path string, depth int) (ruleOutcome, error) {
	invert, err := ruleInvert(m, path)
	if err != nil {
		return ruleOutcome{}, err
	}
	mode, _ := m["mode"].(string)
	if mode != "and" && mode != "or" {
		return ruleOutcome{}, fmt.Errorf("%s.mode 只能是 and 或 or，实际 %q", path, mode)
	}
	sub, ok := m["rules"].([]any)
	if !ok || len(sub) == 0 {
		return ruleOutcome{}, fmt.Errorf("%s 逻辑规则缺少子规则", path)
	}
	var (
		kept    = make([]any, 0, len(sub))
		changed = false
		decided bool
		verdict ruleVerdict // truth of this rule before its own invert
	)
	for i, child := range sub {
		// Every branch is still folded, so a malformed rule is reported even
		// when an earlier branch already decided the outcome.
		out, err := rewriteRule(child, dropped, keys, fmt.Sprintf("%s.rules[%d]", path, i), depth+1)
		if err != nil {
			return ruleOutcome{}, err
		}
		if decided {
			continue
		}
		switch out.verdict {
		case ruleNever:
			changed = true
			if mode == "and" {
				decided, verdict = true, ruleNever
			}
		case ruleAlways:
			changed = true
			if mode == "or" {
				decided, verdict = true, ruleAlways
			}
		default:
			if out.changed {
				changed = true
			}
			kept = append(kept, out.rule)
		}
	}
	if !decided && !changed {
		return ruleOutcome{rule: m}, nil
	}
	if !decided {
		if len(kept) == 0 {
			// "and" of nothing but always-true branches, or "or" of nothing
			// but never-matching ones.
			if mode == "and" {
				verdict = ruleAlways
			} else {
				verdict = ruleNever
			}
		} else {
			verdict = ruleResidual
		}
	}
	if invert {
		switch verdict {
		case ruleAlways:
			verdict = ruleNever
		case ruleNever:
			verdict = ruleAlways
		}
	}
	if verdict != ruleResidual {
		return ruleOutcome{rule: m, verdict: verdict, changed: true}, nil
	}
	return ruleOutcome{rule: replaceKey(m, "rules", kept), changed: true}, nil
}

// ruleInvert reads the "invert" flag of one rule.
func ruleInvert(m map[string]any, path string) (bool, error) {
	v, has := m["invert"]
	if !has {
		return false, nil
	}
	b, ok := v.(bool)
	if !ok {
		return false, fmt.Errorf("%s.invert 必须是布尔值", path)
	}
	return b, nil
}

// inboundTags reads the inbound matcher of one rule. sing-box accepts a single
// tag or a list of tags; anything else cannot be folded with certainty.
func inboundTags(raw any, path string) ([]string, error) {
	switch v := raw.(type) {
	case string:
		return []string{v}, nil
	case []any:
		tags := make([]string, 0, len(v))
		for _, item := range v {
			tag, ok := item.(string)
			if !ok {
				return nil, fmt.Errorf("%s.inbound 只能包含入站标签字符串", path)
			}
			tags = append(tags, tag)
		}
		return tags, nil
	default:
		return nil, fmt.Errorf("%s.inbound 必须是标签字符串或标签数组", path)
	}
}

// replaceKey returns a copy of m with one field replaced: the derived document
// is rewritten without ever aliasing the user's document.
func replaceKey(m map[string]any, key string, val any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	out[key] = val
	return out
}

// unconditionalRule rebuilds a rule that has to match every remaining
// connection. sing-box treats a rule without any match field as a match-all
// rule (route/rule/rule_abstract.go), so only the action fields are kept: a
// leftover match field would narrow the rule again and a leftover "invert"
// without a condition is ignored by sing-box instead of inverting anything.
func unconditionalRule(raw any, keys map[string]bool, path string) (any, error) {
	m, ok := raw.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%s 不是对象，无法改写为等价的无条件规则", path)
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		if keys[k] || ruleControlKeys[k] {
			continue
		}
		out[k] = v
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s 只有匹配条件，无法改写为等价的无条件规则", path)
	}
	return out, nil
}

// nodes counts real outbounds (selectors and DNS pseudo-outbounds do not count).
func nodes(doc Doc) int {
	n := 0
	for _, key := range []string{"outbounds", "endpoints"} {
		list, _ := doc[key].([]any)
		for _, item := range list {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			t, _ := m["type"].(string)
			switch t {
			case "", "selector", "urltest", "direct", "block", "dns":
				continue
			}
			n++
		}
	}
	return n
}

// Summarize builds the config-info view from a validated document.
func Summarize(doc Doc, size int, updatedAt int64) Summary {
	return SummarizeForStack(doc, size, updatedAt, true)
}

// SummarizeForStack is Summarize for a known address-family capability, so that
// the read-only view lists exactly the inbounds the derived run configuration
// will contain: without IPv6 the ::1 tproxy is reported as absent.
func SummarizeForStack(doc Doc, size int, updatedAt int64, v6 bool) Summary {
	s := Summary{SizeBytes: size, UpdatedAt: updatedAt, StructOK: true}
	s.Nodes = nodes(doc)
	if ins, ok := doc["inbounds"].([]any); ok {
		for _, item := range ins {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			t, _ := m["type"].(string)
			tag, _ := m["tag"].(string)
			host, _ := m["listen"].(string)
			if host == "::1" {
				if !v6 || t != "tproxy" {
					continue
				}
				s.StackIPv6 = true
			}
			s.Inbounds = append(s.Inbounds, t+":"+tag)
		}
	}
	if dns, ok := doc["dns"].(map[string]any); ok {
		if servers, ok := dns["servers"].([]any); ok {
			for _, item := range servers {
				if m, ok := item.(map[string]any); ok && m["type"] == "fakeip" && m["inet4_range"] == FakeIPRange {
					s.FakeIP = true
				}
			}
		}
	}
	if route, ok := doc["route"].(map[string]any); ok {
		if rules, ok := route["rules"].([]any); ok {
			for _, item := range rules {
				if m, ok := item.(map[string]any); ok && m["action"] == "hijack-dns" {
					s.HijackDNS = true
				}
			}
		}
		if sets, ok := route["rule_set"].([]any); ok {
			for _, item := range sets {
				m, _ := item.(map[string]any)
				if many, ok := m["tag"].([]any); ok {
					s.RuleSets += len(many)
				} else {
					s.RuleSets++
				}
			}
		}
	}
	return s
}

func clone(doc Doc) (Doc, error) {
	data, err := json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	var out Doc
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// Derive produces the local run configuration for a dual-stack device: the user
// document is never modified on disk. See DeriveForStack for the IPv6 handling.
func Derive(p Paths, doc Doc, secret string, panelOn bool) ([]byte, error) {
	return DeriveForStack(p, doc, secret, panelOn, true)
}

// DeriveForStack produces the local run configuration: the user document is
// never modified on disk. It injects the cache path and, only when the panel is
// enabled and ui/index.html really exists, the loopback controller and the
// external_ui directory: with the panel switched off neither external_controller
// nor external_ui is written, and a missing ui/index.html suppresses both so the
// core is never asked to serve files that do not exist.
//
// v6 is the device capability reported by stack.IPv6. On a dual-stack device a
// configuration without the IPv6 tproxy inbound is refused. Without IPv6 the
// ::1 listener cannot bind, so it is dropped from the derived document (the
// parsed user document keeps it) and a pure IPv4 configuration is accepted.
// Local rule_set files are re-validated against p: only the reserved cache
// sub-directory, no symlinks, regular file only.
func DeriveForStack(p Paths, doc Doc, secret string, panelOn bool, v6 bool) ([]byte, error) {
	return RuntimeBytes(p, doc, secret, panelOn, v6, false)
}

// RuntimeBytes is the single derivation path for download, check and launch.
func RuntimeBytes(p Paths, doc Doc, secret string, panelOn, v6, hybrid bool) ([]byte, error) {
	if err := validate(doc, modeFor(v6)); err != nil {
		return nil, err
	}
	out, err := clone(doc)
	if err != nil {
		return nil, err
	}
	if !v6 {
		if err := pruneInboundRules(out, dropIPv6Inbounds(out)); err != nil {
			return nil, err
		}
	}
	if err := checkLocalRuleSets(p, out); err != nil {
		return nil, err
	}
	// Stripping the IPv6 listener must leave a run configuration that still
	// satisfies the contract; run/effective.json is re-parsed before every core
	// start, so a document that could no longer pass is refused here instead.
	if err := validate(out, modeFor(v6)); err != nil {
		return nil, fmt.Errorf("裁剪 IPv6 入站后配置不再自洽: %w", err)
	}
	// Native Android routing must remain in control of outbound selection.
	out["route"].(map[string]any)["auto_detect_interface"] = false
	if hybrid {
		if err := splitIPv4(out); err != nil {
			return nil, err
		}
	}
	experimental, _ := out["experimental"].(map[string]any)
	if experimental == nil {
		experimental = map[string]any{}
	}
	experimental["cache_file"] = map[string]any{
		"enabled":      true,
		"store_fakeip": true,
		"path":         p.CacheDB,
	}
	uiOK := false
	if st, err := os.Stat(p.UIIndex); err == nil && st.Mode().IsRegular() {
		uiOK = true
	}
	// The controller and the static UI directory are written together, and only
	// when the panel is enabled and the page really exists. Without them
	// sing-box does not start the API server at all; the record itself stays so
	// the local secret and mode remain part of the derived document.
	panelServed := panelOn && uiOK && secret != ""
	api := map[string]any{
		"secret":       secret,
		"default_mode": "Rule",
	}
	if panelServed {
		api["external_controller"] = PanelAddr
		api["external_ui"] = p.UIDir
		api["access_control_allow_origin"] = []any{"http://" + PanelAddr}
		api["access_control_allow_private_network"] = false
	}
	experimental["clash_api"] = api
	out["experimental"] = experimental

	if existing, ok := out["log"].(map[string]any); ok {
		existing["timestamp"] = true
		existing["disabled"] = false
		if _, ok := existing["level"].(string); !ok {
			existing["level"] = "warn"
		}
		out["log"] = existing
	} else {
		out["log"] = map[string]any{"level": "warn", "timestamp": true, "disabled": false}
	}
	if _, ok := out["certificate"]; !ok {
		out["certificate"] = map[string]any{"store": "chrome"}
	}
	data, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// WriteEffective writes run/effective.json atomically for a dual-stack device.
func WriteEffective(p Paths, doc Doc, secret string, panelOn bool) error {
	return WriteEffectiveForStack(p, doc, secret, panelOn, true)
}

// WriteEffectiveForStack writes run/effective.json atomically using the address
// family capability of the device, so that the offline update path, the derived
// run configuration and the read-only `config-info` view always agree.
func WriteEffectiveForStack(p Paths, doc Doc, secret string, panelOn, v6 bool) error {
	data, err := DeriveForStack(p, doc, secret, panelOn, v6)
	if err != nil {
		return err
	}
	return store.WriteFileAtomic(p.Effective, data, 0o600)
}

// LoadFile reads and validates a configuration file.
func LoadFile(path string) (Doc, int64, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, 0, err
	}
	doc, err := Parse(data)
	if err != nil {
		return nil, 0, err
	}
	return doc, time.Now().Unix(), nil
}
