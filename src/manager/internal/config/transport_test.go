package config

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestRuntimeModes(t *testing.T) {
	body := strings.Replace(goodConfig, `"rules": [{"action": "hijack-dns"}]`, `"auto_detect_interface": true,"rules": [{"inbound":"tproxy4-in","action":"hijack-dns"}]`, 1)
	p := testPaths(t)
	doc := mustParse(t, body)
	orig, _ := json.Marshal(doc)
	for _, h := range []bool{true, false} {
		for _, v6 := range []bool{true, false} {
			b, e := RuntimeBytes(p, doc, "x", false, v6, h)
			if e != nil {
				t.Fatal(e)
			}
			if e := VerifyRuntime(b, h); e != nil {
				t.Fatal(e)
			}
			if VerifyRuntime(b, !h) == nil {
				t.Fatal("accepted wrong mode")
			}
			out, e := Parse(b)
			if e != nil {
				t.Fatal(e)
			}
			route := out["route"].(map[string]any)
			if route["auto_detect_interface"] != false {
				t.Fatal("interface bound")
			}
			match := route["rules"].([]any)[0].(map[string]any)["inbound"]
			if h {
				if v, ok := match.([]any); !ok || len(v) != 2 || v[0] != "tproxy4-in" || v[1] != redirectTag {
					t.Fatal(match)
				}
			} else if match != "tproxy4-in" {
				t.Fatal(match)
			}
			if hasTag(inboundList(t, b), "tproxy6-in") != v6 {
				t.Fatal("wrong v6 mode")
			}
			after, _ := json.Marshal(doc)
			if !bytes.Equal(orig, after) {
				t.Fatal("mutated source")
			}
		}
	}
	doc["inbounds"] = append(doc["inbounds"].([]any), map[string]any{"type": "direct", "tag": "other", "listen": "127.0.0.1", "listen_port": float64(7892)})
	if _, e := RuntimeBytes(p, doc, "x", false, true, true); e == nil {
		t.Fatal("port conflict")
	}
}
func TestRuleTemplates(t *testing.T) {
	tmpl := `[{"tag":["site-!cn","site@cn"],"type":"remote","format":"binary","url":"https://example.org/{tag}.srs"}]`
	valid := withRuleSet(tmpl)
	doc := mustParse(t, valid)
	if Summarize(doc, 0, 0).RuleSets != 2 {
		t.Fatal("tag count")
	}
	for _, bad := range []string{"site-!cn", "../escape", "", "/path", "a?b", "a#b"} {
		if _, err := Parse([]byte(strings.Replace(valid, "site@cn", bad, 1))); err == nil {
			t.Fatal("invalid tag accepted", bad)
		}
	}
}

// Explicit opt-in: local trusted checker and a synthetic, credential-free input.
func TestOfficialCheck014(t *testing.T) {
	checker := os.Getenv("NSB_TEST_CHECKER")
	fixture := os.Getenv("NSB_TEST_FIXTURE")
	if checker == "" || fixture == "" {
		t.Skip("optional external sing-box check")
	}
	data, e := os.ReadFile(fixture)
	if e != nil {
		t.Fatal(e)
	}
	doc := mustParse(t, string(data))
	p := testPaths(t)
	if e := p.EnsureDirs(); e != nil {
		t.Fatal(e)
	}
	if e := os.MkdirAll(p.UIDir, 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(p.UIIndex, []byte("test"), 0600); e != nil {
		t.Fatal(e)
	}
	for _, h := range []bool{false, true} {
		for _, v6 := range []bool{true, false} {
			for _, panel := range []bool{true, false} {
				b, e := RuntimeBytes(p, doc, "fake-secret", panel, v6, h)
				if e != nil {
					t.Fatal(e)
				}
				if e := VerifyRuntime(b, h); e != nil {
					t.Fatal(e)
				}
				f := filepath.Join(p.RunDir, "test.json")
				if e = os.WriteFile(f, b, 0600); e != nil {
					t.Fatal(e)
				}
				cmd := exec.Command(checker, "check", "-D", p.DataRoot, "-c", f)
				if e = cmd.Run(); e != nil {
					t.Fatalf("check hybrid=%v v6=%v panel=%v: %v", h, v6, panel, e)
				}
				t.Logf("check hybrid=%v v6=%v panel=%v OK", h, v6, panel)
			}
		}
	}
}

func TestRedirectInheritsSupportedListenOptionsOnly(t *testing.T) {
	p := testPaths(t)
	body := strings.Replace(goodConfig, `"type": "tproxy", "listen": "127.0.0.1"`, `"type": "tproxy", "listen": "127.0.0.1", "tcp_fast_open": true, "udp_timeout": "1m"`, 1)
	doc := mustParse(t, body)
	b, err := RuntimeBytes(p, doc, "x", false, true, true)
	if err != nil {
		t.Fatal(err)
	}
	out, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	var redir map[string]any
	for _, v := range out["inbounds"].([]any) {
		if in := v.(map[string]any); in["tag"] == redirectTag {
			redir = in
		}
	}
	if redir == nil || redir["tcp_fast_open"] != true || redir["udp_timeout"] != nil {
		t.Fatalf("redirect fields: %v", redir)
	}
	for _, legacy := range []string{`"sniff": true`, `"domain_strategy": "prefer_ipv4"`, `"sniff_timeout": "100ms"`} {
		bad := strings.Replace(goodConfig, `"type": "tproxy", "listen": "127.0.0.1"`, `"type": "tproxy", "listen": "127.0.0.1", `+legacy, 1)
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("sing-box 1.14 rejects legacy inbound field %s, should not pass through", legacy)
		}
	}
}

// Hybrid mode adds the redirect inbound to the IPv4 tag after the IPv6 pruning:
// the two rewrites must compose, so an inverted rule keeps excluding exactly the
// IPv4 transparent traffic and a folded rule is left unconditional.
func TestHybridMirrorsFoldedAndInvertedRules(t *testing.T) {
	body := rulesConfig(`[
      {"inbound": ["tproxy4-in", "tproxy6-in"], "invert": true, "action": "reject"},
      {"inbound": "tproxy6-in", "invert": true, "action": "reject"},
      {"inbound": ["tproxy6-in"], "port": [443], "action": "reject"},
      {"action": "hijack-dns"}
    ]`, `[
      {"inbound": "tproxy6-in", "invert": true, "server": "ali"},
      {"inbound": ["tproxy4-in", "tproxy6-in"], "server": "ali"}
    ]`)
	p := testPaths(t)
	if err := p.EnsureDirs(); err != nil {
		t.Fatal(err)
	}
	doc := mustParse(t, body)
	out, err := RuntimeBytes(p, doc, strings.Repeat("L", 43), false, false, true)
	if err != nil {
		t.Fatalf("RuntimeBytes: %v", err)
	}
	if err := VerifyRuntime(out, true); err != nil {
		t.Fatal(err)
	}
	got, err := Parse(out)
	if err != nil {
		t.Fatal(err)
	}
	route := got["route"].(map[string]any)["rules"].([]any)
	wantRoute := []string{
		`{"action":"reject","inbound":["tproxy4-in","nsb-tcp4"],"invert":true}`,
		`{"action":"reject"}`,
		`{"action":"hijack-dns"}`,
	}
	if len(route) != len(wantRoute) {
		t.Fatalf("route rules: %v", route)
	}
	for i, w := range wantRoute {
		if g := ruleJSON(t, route[i]); g != w {
			t.Fatalf("route rule %d:\n got %s\nwant %s", i, g, w)
		}
	}
	dns := got["dns"].(map[string]any)["rules"].([]any)
	wantDNS := []string{
		`{"server":"ali"}`,
		`{"inbound":["tproxy4-in","nsb-tcp4"],"server":"ali"}`,
	}
	if len(dns) != len(wantDNS) {
		t.Fatalf("dns rules: %v", dns)
	}
	for i, w := range wantDNS {
		if g := ruleJSON(t, dns[i]); g != w {
			t.Fatalf("dns rule %d:\n got %s\nwant %s", i, g, w)
		}
	}
}
