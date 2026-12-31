package config

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// v4OnlyConfig is a valid sing-box document for a device without IPv6: it has no
// ::1 tproxy inbound at all.
const v4OnlyConfig = `{
  "$schema": "https://sing-box.sagernet.org/schema.json",
  "log": {"level": "info"},
  "dns": {"servers": [{"tag": "fake", "type": "fakeip", "inet4_range": "198.19.0.0/16"}], "rules": []},
  "inbounds": [
    {"tag": "tproxy4-in", "type": "tproxy", "listen": "127.0.0.1", "listen_port": 7893},
    {"tag": "mixed-in", "type": "mixed", "listen": "127.0.0.1", "listen_port": 7890}
  ],
  "outbounds": [
    {"tag": "proxy", "type": "vmess", "server": "a.example.com", "server_port": 443},
    {"tag": "direct", "type": "direct"}
  ],
  "route": {
    "rules": [{"action": "hijack-dns"}],
    "rule_set": [{"tag": "ads", "type": "remote", "format": "binary", "url": "https://example.com/ads.srs"}]
  }
}`

// inboundList returns the inbound tags of a derived document.
func inboundList(t *testing.T, data []byte) []string {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	var tags []string
	list, _ := m["inbounds"].([]any)
	for _, item := range list {
		in, _ := item.(map[string]any)
		tag, _ := in["tag"].(string)
		tags = append(tags, tag)
	}
	return tags
}

func mustParse(t *testing.T, body string) Doc {
	t.Helper()
	doc, err := Parse([]byte(body))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return doc
}

// hasTag reports whether the derived document still carries one inbound.
func hasTag(tags []string, want string) bool {
	for _, tag := range tags {
		if tag == want {
			return true
		}
	}
	return false
}

// A pure IPv4 document is structurally valid, but a dual-stack device must
// refuse it: on a device with IPv6 the missing ::1 listener would silently
// break IPv6 proxying.
func TestIPv4OnlyDocumentRequiresNoV6(t *testing.T) {
	doc := mustParse(t, v4OnlyConfig)
	if err := ValidateForStack(doc, false); err != nil {
		t.Fatalf("无 IPv6 设备应接受纯 IPv4 配置: %v", err)
	}
	err := ValidateForStack(doc, true)
	if err == nil {
		t.Fatal("双栈设备必须拒绝缺少 tproxy6 的配置")
	}
	if !strings.Contains(err.Error(), "tproxy6") {
		t.Fatalf("错误信息应指明 tproxy6: %v", err)
	}
	p := testPaths(t)
	if err := p.EnsureDirs(); err != nil {
		t.Fatal(err)
	}
	secret := strings.Repeat("C", 43)
	if _, err := Derive(p, doc, secret, false); err == nil {
		t.Fatal("Derive 默认按双栈派生，应拒绝缺少 tproxy6 的配置")
	}
	if _, err := DeriveForStack(p, doc, secret, false, true); err == nil {
		t.Fatal("v6=true 时必须拒绝缺少 tproxy6 的配置")
	}
	out, err := DeriveForStack(p, doc, secret, false, false)
	if err != nil {
		t.Fatalf("v6=false 时应可派生: %v", err)
	}
	if tags := inboundList(t, out); len(tags) != 2 || !hasTag(tags, "tproxy4-in") || !hasTag(tags, "mixed-in") {
		t.Fatalf("派生入站不符: %v", tags)
	}
}

// Without IPv6 the ::1 listener cannot bind, so derivation drops it while the
// parsed user document keeps it.
func TestDeriveDropsIPv6InboundWithoutIPv6(t *testing.T) {
	p := testPaths(t)
	if err := p.EnsureDirs(); err != nil {
		t.Fatal(err)
	}
	doc := mustParse(t, goodConfig)
	secret := strings.Repeat("D", 43)

	out, err := DeriveForStack(p, doc, secret, false, false)
	if err != nil {
		t.Fatalf("DeriveForStack: %v", err)
	}
	tags := inboundList(t, out)
	if hasTag(tags, "tproxy6-in") {
		t.Fatalf("禁 IPv6 时必须去除 tproxy6-in: %v", tags)
	}
	if !hasTag(tags, "tproxy4-in") || !hasTag(tags, "mixed-in") {
		t.Fatalf("IPv4 入站被误删: %v", tags)
	}
	if strings.Contains(string(out), `"::1"`) {
		t.Fatalf("派生配置仍含 ::1 监听: %s", out)
	}
	// The user document is never modified.
	if ins, _ := doc["inbounds"].([]any); len(ins) != 3 {
		t.Fatalf("派生不得修改用户文档: %d", len(ins))
	}
	// A derived document must still pass Parse: run/effective.json is re-parsed
	// before every core start.
	if _, err := Parse(out); err != nil {
		t.Fatalf("裁剪后的派生配置必须仍可被 Parse 接受: %v", err)
	}
	if err := WriteEffectiveForStack(p, doc, secret, false, false); err != nil {
		t.Fatalf("WriteEffectiveForStack: %v", err)
	}
	data, err := os.ReadFile(p.Effective)
	if err != nil {
		t.Fatal(err)
	}
	if hasTag(inboundList(t, data), "tproxy6-in") {
		t.Fatalf("effective.json 不应含 tproxy6-in: %s", data)
	}
	if _, err := Parse(data); err != nil {
		t.Fatalf("effective.json 必须可被重新解析: %v", err)
	}

	// On a dual-stack device the same document keeps both tproxies.
	out6, err := DeriveForStack(p, doc, secret, false, true)
	if err != nil {
		t.Fatalf("双栈派生失败: %v", err)
	}
	if !hasTag(inboundList(t, out6), "tproxy6-in") {
		t.Fatal("双栈派生必须保留 tproxy6-in")
	}
}

// Any other listener on ::1 is refused without IPv6: it could never bind.
func TestNoIPv6RefusesOtherLoopbackListeners(t *testing.T) {
	bodies := map[string]string{
		"mixed on ::1": strings.Replace(goodConfig,
			`{"tag": "mixed-in", "type": "mixed", "listen": "127.0.0.1", "listen_port": 7890}`,
			`{"tag": "mixed-in", "type": "mixed", "listen": "::1", "listen_port": 7890}`, 1),
		"extra socks on ::1": strings.Replace(goodConfig,
			`{"tag": "mixed-in", "type": "mixed", "listen": "127.0.0.1", "listen_port": 7890}`,
			`{"tag": "mixed-in", "type": "mixed", "listen": "127.0.0.1", "listen_port": 7890},
    {"tag": "socks-in", "type": "socks", "listen": "::1", "listen_port": 1080}`, 1),
	}
	for name, body := range bodies {
		t.Run(name, func(t *testing.T) {
			doc := mustParse(t, body)
			if err := ValidateForStack(doc, true); err != nil {
				t.Fatalf("双栈设备应接受: %v", err)
			}
			err := ValidateForStack(doc, false)
			if err == nil {
				t.Fatal("无 IPv6 设备必须拒绝 ::1 上的非 tproxy 监听")
			}
			if !strings.Contains(err.Error(), "::1") {
				t.Fatalf("错误信息应指明 ::1: %v", err)
			}
		})
	}
}

// The IPv4 tproxy and the mixed listener stay mandatory for both families.
func TestRequiredInboundsStillEnforced(t *testing.T) {
	noV4 := strings.Replace(goodConfig,
		`{"tag": "tproxy4-in", "type": "tproxy", "listen": "127.0.0.1", "listen_port": 7893},`, ``, 1)
	noMixed := strings.Replace(goodConfig,
		`,
    {"tag": "mixed-in", "type": "mixed", "listen": "127.0.0.1", "listen_port": 7890}`, ``, 1)
	for name, body := range map[string]string{"no tproxy4": noV4, "no mixed": noMixed} {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(body)); err == nil {
				t.Fatal("缺少必需入站必须被拒绝")
			}
		})
	}
}

// Route rules that can only match the dropped inbound are removed with it; a
// rule that also matches the IPv4 inbound keeps working.
func TestDerivePrunesRulesOfDroppedInbound(t *testing.T) {
	body := strings.Replace(goodConfig,
		`"rules": [{"action": "hijack-dns"}]`,
		`"rules": [
      {"inbound": ["tproxy4-in", "tproxy6-in"], "action": "route", "outbound": "direct"},
      {"inbound": ["tproxy6-in"], "protocol": "quic", "action": "reject"},
      {"inbound": "tproxy6-in", "domain": ["example.com"], "action": "reject"},
      {"type": "logical", "mode": "and", "rules": [{"inbound": ["tproxy6-in"]}, {"port": [443]}], "action": "reject"},
      {"type": "logical", "mode": "or", "rules": [{"inbound": ["tproxy6-in"]}, {"port": [80]}], "action": "reject"},
      {"action": "hijack-dns"}
    ]`, 1)
	p := testPaths(t)
	if err := p.EnsureDirs(); err != nil {
		t.Fatal(err)
	}
	doc := mustParse(t, body)
	secret := strings.Repeat("E", 43)
	out, err := DeriveForStack(p, doc, secret, false, false)
	if err != nil {
		t.Fatalf("DeriveForStack: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(out, &m); err != nil {
		t.Fatal(err)
	}
	rules := m["route"].(map[string]any)["rules"].([]any)
	if len(rules) != 3 {
		t.Fatalf("应保留 3 条规则（IPv4 共享规则、or 规则、hijack-dns），实际 %d: %v", len(rules), rules)
	}
	first := rules[0].(map[string]any)
	if in, _ := first["inbound"].([]any); len(in) != 1 || in[0] != "tproxy4-in" {
		t.Fatalf("共享规则的 tproxy6-in 应被剔除: %v", first)
	}
	or := rules[1].(map[string]any)
	if or["mode"] != "or" {
		t.Fatalf("or 逻辑规则应保留: %v", or)
	}
	if sub, _ := or["rules"].([]any); len(sub) != 1 {
		t.Fatalf("or 规则应只剩 IPV4 分支: %v", or)
	}
	if rules[2].(map[string]any)["action"] != "hijack-dns" {
		t.Fatalf("hijack-dns 规则必须保留: %v", rules[2])
	}
	// The user's document is untouched.
	if rules, _ := doc["route"].(map[string]any)["rules"].([]any); len(rules) != 6 {
		t.Fatalf("派生不得修改用户文档: %d", len(rules))
	}
	// Dual stack keeps every rule.
	out6, err := DeriveForStack(p, doc, secret, false, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(out6, &m); err != nil {
		t.Fatal(err)
	}
	if rules, _ := m["route"].(map[string]any)["rules"].([]any); len(rules) != 6 {
		t.Fatalf("双栈不得裁剪规则: %d", len(rules))
	}
}

// If pruning would leave the document without any hijack-dns rule, the derivation
// fails loudly instead of writing a run configuration that could no longer be
// validated.
func TestDeriveRejectsSelfContradictingPrune(t *testing.T) {
	body := strings.Replace(goodConfig,
		`"rules": [{"action": "hijack-dns"}]`,
		`"rules": [{"inbound": ["tproxy6-in"], "action": "hijack-dns"}]`, 1)
	p := testPaths(t)
	if err := p.EnsureDirs(); err != nil {
		t.Fatal(err)
	}
	doc := mustParse(t, body)
	if _, err := DeriveForStack(p, doc, strings.Repeat("F", 43), false, false); err == nil {
		t.Fatal("裁剪后缺少 hijack-dns 时派生必须失败")
	}
	// Dual stack keeps the rule and derives fine.
	if _, err := DeriveForStack(p, doc, strings.Repeat("F", 43), false, true); err != nil {
		t.Fatalf("双栈应正常派生: %v", err)
	}
}

// The read-only summary must describe the inbounds that will really run.
func TestSummarizeForStackMatchesDerivedInbounds(t *testing.T) {
	doc := mustParse(t, goodConfig)
	dual := Summarize(doc, len(goodConfig), 0)
	if !dual.StackIPv6 || len(dual.Inbounds) != 3 {
		t.Fatalf("双栈摘要不符: %+v", dual)
	}
	v4 := SummarizeForStack(doc, len(v4OnlyConfig), 0, false)
	if v4.StackIPv6 {
		t.Fatalf("无 IPv6 时摘要不得声称保留 IPv6 入站: %+v", v4)
	}
	if len(v4.Inbounds) != 2 || strings.Contains(strings.Join(v4.Inbounds, ","), "tproxy6-in") {
		t.Fatalf("无 IPv6 摘要应只列出 IPv4 入站: %+v", v4)
	}
	if !v4.FakeIP || !v4.HijackDNS || v4.RuleSets != 1 || v4.Nodes != 1 {
		t.Fatalf("其余摘要字段不应变化: %+v", v4)
	}
	// A pure IPv4 document reports no IPv6 inbound either way.
	doc4 := mustParse(t, v4OnlyConfig)
	if s := SummarizeForStack(doc4, 0, 0, true); s.StackIPv6 || len(s.Inbounds) != 2 {
		t.Fatalf("纯 IPv4 文档不应报告 IPv6 入站: %+v", s)
	}
}

// rulesConfig builds a complete dual-stack document with the given route and
// dns rules. Both a fakeip and an ordinary DNS server exist so that a folded
// DNS rule still points at a real server.
func rulesConfig(routeRules, dnsRules string) string {
	return `{
  "$schema": "https://sing-box.sagernet.org/schema.json",
  "log": {"level": "info"},
  "dns": {
    "servers": [
      {"tag": "ali", "type": "udp", "server": "223.5.5.5"},
      {"tag": "fake", "type": "fakeip", "inet4_range": "198.19.0.0/16"}
    ],
    "rules": ` + dnsRules + `
  },
  "inbounds": [
    {"tag": "tproxy4-in", "type": "tproxy", "listen": "127.0.0.1", "listen_port": 7893},
    {"tag": "tproxy6-in", "type": "tproxy", "listen": "::1", "listen_port": 7893},
    {"tag": "mixed-in", "type": "mixed", "listen": "127.0.0.1", "listen_port": 7890}
  ],
  "outbounds": [
    {"tag": "proxy", "type": "vmess", "server": "a.example.com", "server_port": 443},
    {"tag": "direct", "type": "direct"}
  ],
  "route": {
    "default_domain_resolver": {"server": "ali"},
    "rules": ` + routeRules + `,
    "rule_set": [{"tag": "ads", "type": "remote", "format": "binary", "url": "https://example.com/ads.srs"}]
  }
}`
}

// ruleJSON renders one rule in canonical form so a whole rule can be compared
// without depending on map iteration order.
func ruleJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// deriveRules derives a document for a device without IPv6 and returns its
// route and dns rules. It also pins the contract that derivation never touches
// the user's document and always yields a document Parse accepts again.
func deriveRules(t *testing.T, body string) (route, dns []any) {
	t.Helper()
	p := testPaths(t)
	if err := p.EnsureDirs(); err != nil {
		t.Fatal(err)
	}
	doc := mustParse(t, body)
	before, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	out, err := DeriveForStack(p, doc, strings.Repeat("J", 43), false, false)
	if err != nil {
		t.Fatalf("DeriveForStack: %v", err)
	}
	after, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatal("派生不得修改用户文档")
	}
	if _, err := Parse(out); err != nil {
		t.Fatalf("裁剪后的派生配置必须仍可被 Parse 接受: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(out, &m); err != nil {
		t.Fatal(err)
	}
	rm, _ := m["route"].(map[string]any)
	route, _ = rm["rules"].([]any)
	dm, _ := m["dns"].(map[string]any)
	dns, _ = dm["rules"].([]any)
	return route, dns
}

// The minimal input from the review: a rule matching everything except the
// IPv6 tproxy. Once that inbound is gone the rule still matches every
// remaining connection, so the reject must survive as an unconditional rule
// instead of disappearing together with the inbound.
func TestDeriveFoldsInvertedRuleOfDroppedInbound(t *testing.T) {
	body := rulesConfig(`[
      {"inbound": "tproxy6-in", "invert": true, "action": "reject"},
      {"action": "hijack-dns"}
    ]`, `[]`)
	route, _ := deriveRules(t, body)
	if len(route) != 2 {
		t.Fatalf("反选规则必须保留，实际 %d 条: %v", len(route), route)
	}
	if got := ruleJSON(t, route[0]); got != `{"action":"reject"}` {
		t.Fatalf("反选死条件应折叠为无条件 reject: %s", got)
	}
	if got := ruleJSON(t, route[1]); got != `{"action":"hijack-dns"}` {
		t.Fatalf("后续规则顺序与内容不得变化: %s", got)
	}
	// A dual-stack derivation keeps the rule untouched, invert included.
	p := testPaths(t)
	if err := p.EnsureDirs(); err != nil {
		t.Fatal(err)
	}
	doc := mustParse(t, body)
	out, err := DeriveForStack(p, doc, strings.Repeat("J", 43), false, true)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(out, &m); err != nil {
		t.Fatal(err)
	}
	dual := m["route"].(map[string]any)["rules"].([]any)
	if got := ruleJSON(t, dual[0]); got != `{"action":"reject","inbound":"tproxy6-in","invert":true}` {
		t.Fatalf("双栈派生不得改写规则: %s", got)
	}
}

// A rule listing both families keeps its invert and only loses the tag that
// disappeared: it still matches everything except IPv4 transparent traffic.
func TestDeriveKeepsInvertOfMultiTagRule(t *testing.T) {
	body := rulesConfig(`[
      {"inbound": ["tproxy4-in", "tproxy6-in"], "invert": true, "action": "reject"},
      {"inbound": ["tproxy4-in", "tproxy6-in"], "port": [443], "action": "route", "outbound": "direct"},
      {"inbound": ["tproxy6-in", "tproxy6-in"], "port": [443], "action": "reject"},
      {"action": "hijack-dns"}
    ]`, `[]`)
	route, _ := deriveRules(t, body)
	if len(route) != 3 {
		t.Fatalf("应为 3 条规则（多标签反选、共享规则、hijack-dns），实际 %d: %v", len(route), route)
	}
	if got := ruleJSON(t, route[0]); got != `{"action":"reject","inbound":["tproxy4-in"],"invert":true}` {
		t.Fatalf("多标签反选规则应只剔除 IPv6 标签: %s", got)
	}
	if got := ruleJSON(t, route[1]); got != `{"action":"route","inbound":["tproxy4-in"],"outbound":"direct","port":[443]}` {
		t.Fatalf("共享规则应保留其余条件: %s", got)
	}
	if got := ruleJSON(t, route[2]); got != `{"action":"hijack-dns"}` {
		t.Fatalf("死规则应被移除且不打乱顺序: %s", got)
	}
}

// Nested and/or rules are folded branch by branch, then the rule's own invert
// is applied to the folded result.
func TestDeriveFoldsNestedLogicalRules(t *testing.T) {
	body := rulesConfig(`[
      {"type": "logical", "mode": "and", "rules": [{"inbound": "tproxy6-in", "invert": true}, {"port": [443]}], "action": "reject"},
      {"type": "logical", "mode": "or", "rules": [{"inbound": "tproxy6-in", "invert": true}, {"port": [80]}], "action": "reject"},
      {"type": "logical", "mode": "and", "rules": [{"inbound": "tproxy6-in"}, {"port": [443]}], "invert": true, "action": "reject"},
      {"type": "logical", "mode": "or", "rules": [{"inbound": ["tproxy4-in", "tproxy6-in"], "invert": true}, {"port": [80]}], "action": "reject"},
      {"type": "logical", "mode": "and", "rules": [{"inbound": "tproxy6-in"}, {"port": [443]}], "action": "reject"},
      {"action": "hijack-dns"}
    ]`, `[]`)
	route, _ := deriveRules(t, body)
	want := []string{
		`{"action":"reject","mode":"and","rules":[{"port":[443]}],"type":"logical"}`,
		`{"action":"reject"}`,
		`{"action":"reject"}`,
		`{"action":"reject","mode":"or","rules":[{"inbound":["tproxy4-in"],"invert":true},{"port":[80]}],"type":"logical"}`,
		`{"action":"hijack-dns"}`,
	}
	if len(route) != len(want) {
		t.Fatalf("规则条数不符，期望 %d 实际 %d: %v", len(want), len(route), route)
	}
	for i, w := range want {
		if got := ruleJSON(t, route[i]); got != w {
			t.Fatalf("规则 %d 不符:\n got %s\nwant %s", i, got, w)
		}
	}
	// The user's document still carries all six rules untouched.
	p := testPaths(t)
	if err := p.EnsureDirs(); err != nil {
		t.Fatal(err)
	}
	doc := mustParse(t, body)
	if rules, _ := doc["route"].(map[string]any)["rules"].([]any); len(rules) != 6 {
		t.Fatalf("派生不得修改用户文档: %d", len(rules))
	}
}

// DNS rules use their own dialect but the same inbound matcher: an inverted
// rule referencing only the dropped inbound keeps matching every remaining
// query, an un-inverted one is dead, and the rest keeps its order.
func TestDeriveFoldsDNSRulesOfDroppedInbound(t *testing.T) {
	body := rulesConfig(`[{"action": "hijack-dns"}]`, `[
      {"inbound": "tproxy6-in", "invert": true, "server": "ali"},
      {"inbound": ["tproxy6-in"], "server": "ali"},
      {"type": "logical", "mode": "or", "rules": [{"inbound": "tproxy6-in", "invert": true}, {"query_type": ["A"]}], "server": "ali"},
      {"type": "logical", "mode": "and", "rules": [{"inbound": ["mixed-in"], "query_type": ["A"]}, {"inbound": "tproxy6-in"}], "server": "ali"},
      {"inbound": ["tproxy4-in", "tproxy6-in"], "query_type": ["A"], "invert": true, "server": "ali"},
      {"query_type": ["HTTPS"], "action": "reject"}
    ]`)
	_, dns := deriveRules(t, body)
	want := []string{
		`{"server":"ali"}`,
		`{"server":"ali"}`,
		`{"inbound":["tproxy4-in"],"invert":true,"query_type":["A"],"server":"ali"}`,
		`{"action":"reject","query_type":["HTTPS"]}`,
	}
	if len(dns) != len(want) {
		t.Fatalf("DNS 规则条数不符，期望 %d 实际 %d: %v", len(want), len(dns), dns)
	}
	for i, w := range want {
		if got := ruleJSON(t, dns[i]); got != w {
			t.Fatalf("DNS 规则 %d 不符:\n got %s\nwant %s", i, got, w)
		}
	}
	// Rules that never mention an inbound are copied through verbatim.
	body2 := rulesConfig(`[{"action": "hijack-dns"}]`, `[
      {"clash_mode": "Direct", "server": "ali"},
      {"type": "logical", "mode": "and", "rules": [{"query_type": ["A", "AAAA"]}, {"rule_set": "ads", "invert": true}], "action": "evaluate", "server": "ali", "timeout": "2s"}
    ]`)
	_, dns2 := deriveRules(t, body2)
	if len(dns2) != 2 ||
		ruleJSON(t, dns2[0]) != `{"clash_mode":"Direct","server":"ali"}` ||
		ruleJSON(t, dns2[1]) != `{"action":"evaluate","mode":"and","rules":[{"query_type":["A","AAAA"]},{"invert":true,"rule_set":"ads"}],"server":"ali","timeout":"2s","type":"logical"}` {
		t.Fatalf("与入站无关的 DNS 规则不得被改写: %v", dns2)
	}
}

// Rules that cannot be folded with certainty are refused, and the error names
// the rule position, so the manager can refuse the switch instead of running
// a configuration whose routing it cannot prove equivalent.
func TestDeriveRefusesUnfoldableRules(t *testing.T) {
	cases := map[string]struct {
		route, dns, want string
	}{
		"logical without branches": {
			route: `[{"type": "logical", "mode": "and", "rules": [], "action": "reject"}, {"action": "hijack-dns"}]`,
			dns:   `[]`, want: "route.rules[0]",
		},
		"unknown logical mode": {
			route: `[{"type": "logical", "mode": "xor", "rules": [{"inbound": "tproxy6-in"}], "action": "reject"}, {"action": "hijack-dns"}]`,
			dns:   `[]`, want: "route.rules[0]",
		},
		"unknown rule type": {
			route: `[{"action": "hijack-dns"}, {"inbound": "tproxy6-in", "type": "nested", "action": "reject"}]`,
			dns:   `[]`, want: "route.rules[1]",
		},
		"nested rule with action": {
			route: `[{"action": "hijack-dns"}, {"type": "logical", "mode": "and", "rules": [{"inbound": "tproxy6-in", "invert": true, "action": "reject"}], "action": "reject"}]`,
			dns:   `[]`, want: "route.rules[1].rules[0]",
		},
		"inbound is not a tag list": {
			route: `[{"inbound": 7893, "action": "reject"}, {"action": "hijack-dns"}]`,
			dns:   `[]`, want: "route.rules[0]",
		},
		"invert is not a bool": {
			route: `[{"inbound": "tproxy6-in", "invert": "yes", "action": "reject"}, {"action": "hijack-dns"}]`,
			dns:   `[]`, want: "route.rules[0]",
		},
		"inverted dead rule without action": {
			route: `[{"action": "hijack-dns"}, {"inbound": "tproxy6-in", "invert": true}]`,
			dns:   `[]`, want: "route.rules[1]",
		},
		"dns rule without branches": {
			route: `[{"action": "hijack-dns"}]`,
			dns:   `[{"server": "ali"}, {"type": "logical", "mode": "or", "rules": [], "server": "ali"}]`,
			want:  "dns.rules[1]",
		},
		"default rule with rules": {
			route: `[{"action": "hijack-dns"}, {"inbound": "tproxy6-in", "rules": [{"port": [443]}], "action": "reject"}]`,
			dns:   `[]`, want: "route.rules[1]",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			body := rulesConfig(tc.route, tc.dns)
			p := testPaths(t)
			if err := p.EnsureDirs(); err != nil {
				t.Fatal(err)
			}
			doc := mustParse(t, body)
			// Dual stack needs no folding and therefore never refuses.
			if _, err := DeriveForStack(p, doc, strings.Repeat("K", 43), false, true); err != nil {
				t.Fatalf("双栈派生不得因规则结构被拒: %v", err)
			}
			_, err := DeriveForStack(p, doc, strings.Repeat("K", 43), false, false)
			if err == nil {
				t.Fatal("无法证明等价的规则必须拒绝派生")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("错误信息应指明规则位置 %s: %v", tc.want, err)
			}
		})
	}
}

// With the real core available the folded documents have to pass its own
// static check: an unconditional rule, a one-branch logical rule and the
// reduced tag lists are all accepted, which proves the fold emits valid
// sing-box rules. Explicit opt-in, exactly like TestOfficialCheck014.
func TestOfficialCheckFoldedRules(t *testing.T) {
	checker := os.Getenv("NSB_TEST_CHECKER")
	if checker == "" {
		t.Skip("optional external sing-box check")
	}
	body := rulesConfig(`[
      {"inbound": "tproxy6-in", "invert": true, "action": "reject"},
      {"inbound": ["tproxy4-in", "tproxy6-in"], "invert": true, "action": "reject"},
      {"type": "logical", "mode": "and", "rules": [{"inbound": "tproxy6-in", "invert": true}, {"port": [443]}], "action": "reject"},
      {"type": "logical", "mode": "or", "rules": [{"inbound": "tproxy6-in", "invert": true}, {"port": [80]}], "action": "reject"},
      {"type": "logical", "mode": "and", "rules": [{"inbound": "tproxy6-in"}, {"port": [443]}], "invert": true, "action": "reject"},
      {"type": "logical", "mode": "or", "rules": [{"inbound": ["tproxy4-in", "tproxy6-in"], "invert": true}, {"port": [80]}], "action": "reject"},
      {"type": "logical", "mode": "and", "rules": [{"inbound": "tproxy6-in"}, {"port": [443]}], "action": "reject"},
      {"inbound": ["tproxy4-in", "tproxy6-in"], "action": "hijack-dns"}
    ]`, `[
      {"inbound": "tproxy6-in", "invert": true, "server": "ali"},
      {"inbound": ["tproxy6-in"], "server": "ali"},
      {"query_type": ["AAAA"], "invert": true, "server": "ali"}
    ]`)
	p := testPaths(t)
	if err := p.EnsureDirs(); err != nil {
		t.Fatal(err)
	}
	doc := mustParse(t, body)
	for _, v6 := range []bool{true, false} {
		for _, hybrid := range []bool{false, true} {
			b, err := RuntimeBytes(p, doc, "fake-secret", false, v6, hybrid)
			if err != nil {
				t.Fatalf("v6=%v hybrid=%v: %v", v6, hybrid, err)
			}
			if err := VerifyRuntime(b, hybrid); err != nil {
				t.Fatal(err)
			}
			f := filepath.Join(p.RunDir, "folded.json")
			if err := os.WriteFile(f, b, 0o600); err != nil {
				t.Fatal(err)
			}
			if out, err := exec.Command(checker, "check", "-D", p.DataRoot, "-c", f).CombinedOutput(); err != nil {
				t.Fatalf("sing-box check v6=%v hybrid=%v: %v: %s", v6, hybrid, err, out)
			}
		}
	}
}

// An empty inbound list is no condition at all in sing-box (len(options.Inbound)
// is 0, no inbound item is built), so it must never be mistaken for a dead
// condition: the rule keeps matching everything and keeps no invert.
func TestDeriveEmptyInboundListIsNotADeadCondition(t *testing.T) {
	body := rulesConfig(`[
      {"inbound": [], "action": "reject"},
      {"inbound": "tproxy6-in", "invert": false, "action": "reject"},
      {"action": "hijack-dns"}
    ]`, `[]`)
	route, _ := deriveRules(t, body)
	want := []string{
		`{"action":"reject","inbound":[]}`,
		`{"action":"hijack-dns"}`,
	}
	if len(route) != len(want) {
		t.Fatalf("规则条数不符，期望 %d 实际 %d: %v", len(want), len(route), route)
	}
	for i, w := range want {
		if got := ruleJSON(t, route[i]); got != w {
			t.Fatalf("规则 %d 不符:\n got %s\nwant %s", i, got, w)
		}
	}
}
