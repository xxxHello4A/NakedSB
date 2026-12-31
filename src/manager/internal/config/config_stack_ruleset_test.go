package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// ------------------------------------------------------------------ FakeIP

// withDNS returns goodConfig with its dns block replaced.
func withDNS(dns string) string {
	old := `"dns": {"servers": [{"tag": "fake", "type": "fakeip", "inet4_range": "198.19.0.0/16"}], "rules": []},`
	return strings.Replace(goodConfig, old, `"dns": `+dns+`,`, 1)
}

// A legitimate sing-box document without FakeIP is accepted end to end: the DNS
// section only has to be well formed, and nothing has to hand out fake answers.
func TestConfigWithoutFakeIPIsAccepted(t *testing.T) {
	bodies := map[string]string{
		"1.12 udp server": withDNS(`{"servers": [{"tag": "ali", "type": "udp", "server": "223.5.5.5"}], "rules": []}`),
		"legacy address":  withDNS(`{"servers": [{"tag": "ali", "address": "223.5.5.5"}], "rules": []}`),
		"local server":    withDNS(`{"servers": [{"tag": "local", "type": "local", "predefined": {"a": "1.1.1.1"}}], "final": "local", "rules": []}`),
		"two servers":     withDNS(`{"servers": [{"tag": "a", "type": "udp", "server": "1.1.1.1"}, {"tag": "b", "type": "https", "server": "dns.example.com"}]}`),
	}
	p := testPaths(t)
	if err := p.EnsureDirs(); err != nil {
		t.Fatal(err)
	}
	for name, body := range bodies {
		t.Run(name, func(t *testing.T) {
			doc, err := Parse([]byte(body))
			if err != nil {
				t.Fatalf("无 FakeIP 的合法配置被拒绝: %v", err)
			}
			sum := Summarize(doc, len(body), 0)
			if sum.FakeIP {
				t.Fatalf("不得报告 FakeIP: %+v", sum)
			}
			if !sum.HijackDNS || sum.Nodes != 1 {
				t.Fatalf("其余摘要字段不符: %+v", sum)
			}
			out, err := Derive(p, doc, strings.Repeat("G", 43), false)
			if err != nil {
				t.Fatalf("无 FakeIP 配置应可派生: %v", err)
			}
			if _, err := Parse(out); err != nil {
				t.Fatalf("派生结果必须可重新解析: %v", err)
			}
			if strings.Contains(string(out), "198.19.") {
				t.Fatalf("派生过程不得自行注入 FakeIP: %s", out)
			}
		})
	}
}

// A FakeIP server is optional, but when present it must use the range the data
// plane actually hijacks. Malformed DNS blocks stay rejected.
func TestDNSValidationContract(t *testing.T) {
	bad := map[string]string{
		"no servers":          withDNS(`{"servers": [], "rules": []}`),
		"servers not array":   withDNS(`{"servers": {"tag": "a"}, "rules": []}`),
		"server not object":   withDNS(`{"servers": ["223.5.5.5"]}`),
		"server without tag":  withDNS(`{"servers": [{"type": "udp", "server": "1.1.1.1"}]}`),
		"server without type": withDNS(`{"servers": [{"tag": "a"}]}`),
		"duplicate tags":      withDNS(`{"servers": [{"tag": "a", "type": "udp", "server": "1.1.1.1"}, {"tag": "a", "type": "udp", "server": "8.8.8.8"}]}`),
		"fakeip wrong range":  withDNS(`{"servers": [{"tag": "fake", "type": "fakeip", "inet4_range": "198.18.0.0/16"}]}`),
		"fakeip no range":     withDNS(`{"servers": [{"tag": "fake", "type": "fakeip"}]}`),
		"dns not object":      `{"$schema": "x", "dns": ["1.1.1.1"], "inbounds": [], "outbounds": [], "route": {}}`,
	}
	for name, body := range bad {
		if _, err := Parse([]byte(body)); err == nil {
			t.Errorf("%s: 应被拒绝", name)
		}
	}
	good := []string{
		withDNS(`{"servers": [{"tag": "fake", "type": "fakeip", "inet4_range": "198.19.0.0/16"}, {"tag": "ali", "type": "udp", "server": "223.5.5.5"}]}`),
		withDNS(`{"servers": [{"tag": "fake", "type": "fakeip", "inet4_range": "198.19.0.0/16", "inet6_range": "fc00::/18"}], "rules": []}`),
	}
	for _, body := range good {
		doc, err := Parse([]byte(body))
		if err != nil {
			t.Fatalf("合法 DNS 被拒绝: %v", err)
		}
		if sum := Summarize(doc, len(body), 0); !sum.FakeIP {
			t.Fatalf("应报告 FakeIP: %+v", sum)
		}
	}
}

// --------------------------------------------------------------- local rule_set

// withRuleSet returns goodConfig with the whole rule_set array replaced.
func withRuleSet(sets string) string {
	old := `"rule_set": [{"tag": "ads", "type": "remote", "format": "binary", "url": "https://example.com/ads.srs"}]`
	return strings.Replace(goodConfig, old, `"rule_set": `+sets, 1)
}

// A local rule_set is accepted only inside the reserved cache sub-directory and
// only in the pre-compiled binary format.
func TestLocalRuleSetPathContract(t *testing.T) {
	ok := map[string]string{
		"canonical": `[{"tag": "ads", "type": "local", "format": "binary", "path": "/data/adb/sing-box/cache/rule_set/ads.srs"}]`,
		"no format": `[{"tag": "ads", "type": "local", "path": "/data/adb/sing-box/cache/rule_set/ads.srs"}]`,
		"mixed": `[{"tag": "ads", "type": "local", "format": "binary", "path": "/data/adb/sing-box/cache/rule_set/ads.srs"},
		           {"tag": "geo", "type": "remote", "format": "binary", "url": "https://example.com/geo.srs"}]`,
		"inline": `[{"tag": "ads", "type": "inline", "rules": [{"domain": ["example.com"]}]}]`,
	}
	for name, sets := range ok {
		if _, err := Parse([]byte(withRuleSet(sets))); err != nil {
			t.Errorf("%s: 合法 rule_set 被拒绝: %v", name, err)
		}
	}
	bad := map[string]string{
		"relative path":     `[{"tag": "a", "type": "local", "path": "rule_set/ads.srs"}]`,
		"escape":            `[{"tag": "a", "type": "local", "path": "/data/adb/sing-box/cache/rule_set/../ads.srs"}]`,
		"outside dir":       `[{"tag": "a", "type": "local", "path": "/data/adb/sing-box/cache/ads.srs"}]`,
		"system file":       `[{"tag": "a", "type": "local", "path": "/etc/passwd"}]`,
		"nested":            `[{"tag": "a", "type": "local", "path": "/data/adb/sing-box/cache/rule_set/sub/ads.srs"}]`,
		"trailing slash":    `[{"tag": "a", "type": "local", "path": "/data/adb/sing-box/cache/rule_set/"}]`,
		"dir itself":        `[{"tag": "a", "type": "local", "path": "/data/adb/sing-box/cache/rule_set"}]`,
		"unclean":           `[{"tag": "a", "type": "local", "path": "/data/adb/sing-box/cache/rule_set//ads.srs"}]`,
		"hidden file":       `[{"tag": "a", "type": "local", "path": "/data/adb/sing-box/cache/rule_set/.ads.srs"}]`,
		"missing path":      `[{"tag": "a", "type": "local", "format": "binary"}]`,
		"empty path":        `[{"tag": "a", "type": "local", "path": ""}]`,
		"source format":     `[{"tag": "a", "type": "local", "format": "source", "path": "/data/adb/sing-box/cache/rule_set/ads.json"}]`,
		"local with url":    `[{"tag": "a", "type": "local", "path": "/data/adb/sing-box/cache/rule_set/ads.srs", "url": "https://example.com/a.srs"}]`,
		"remote with path":  `[{"tag": "a", "type": "remote", "url": "https://example.com/a.srs", "path": "/data/adb/sing-box/cache/rule_set/ads.srs"}]`,
		"inline with path":  `[{"tag": "a", "type": "inline", "rules": [], "path": "/data/adb/sing-box/cache/rule_set/ads.srs"}]`,
		"unknown type":      `[{"tag": "a", "type": "file", "path": "/data/adb/sing-box/cache/rule_set/ads.srs"}]`,
		"no tag":            `[{"type": "local", "path": "/data/adb/sing-box/cache/rule_set/ads.srs"}]`,
		"duplicate tag":     `[{"tag": "a", "type": "local", "path": "/data/adb/sing-box/cache/rule_set/ads.srs"}, {"tag": "a", "type": "local", "path": "/data/adb/sing-box/cache/rule_set/geo.srs"}]`,
		"control character": `[{"tag": "a", "type": "local", "path": "/data/adb/sing-box/cache/rule_set/ads\u0007.srs"}]`,
	}
	for name, sets := range bad {
		if _, err := Parse([]byte(withRuleSet(sets))); err == nil {
			t.Errorf("%s: 应被拒绝", name)
		}
	}
}

// localRuleSetDoc builds a valid document with one local rule_set at path.
func localRuleSetDoc(t *testing.T, path string) Doc {
	t.Helper()
	body := withRuleSet(`[{"tag": "ads", "type": "local", "format": "binary", "path": "` + path + `"}]`)
	doc, err := Parse([]byte(body))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return doc
}

// Derivation accepts a local rule_set only when the file really is a regular
// file inside the reserved directory of this installation.
func TestLocalRuleSetDeriveChecks(t *testing.T) {
	p := testPaths(t)
	if err := p.EnsureDirs(); err != nil {
		t.Fatal(err)
	}
	dir := RuleSetDir(p)
	if dir != p.CacheDir+"/rule_set" {
		t.Fatalf("缓存专用子目录不符: %s", dir)
	}
	file := filepath.Join(dir, "ads.srs")
	doc := localRuleSetDoc(t, file)
	secret := strings.Repeat("H", 43)

	// The directory does not exist yet.
	if _, err := Derive(p, doc, secret, false); err == nil {
		t.Fatal("缺少 rule_set 目录时必须拒绝")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	// The file does not exist.
	if _, err := Derive(p, doc, secret, false); err == nil {
		t.Fatal("rule_set 文件不存在时必须拒绝")
	}
	if err := os.WriteFile(file, []byte("srs"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := Derive(p, doc, secret, false)
	if err != nil {
		t.Fatalf("合法本地 rule_set 应可派生: %v", err)
	}
	if !strings.Contains(string(out), file) {
		t.Fatalf("派生配置必须保留 rule_set 路径: %s", out)
	}
	var m map[string]any
	if err := json.Unmarshal(out, &m); err != nil {
		t.Fatal(err)
	}
	sets := m["route"].(map[string]any)["rule_set"].([]any)
	if len(sets) != 1 || sets[0].(map[string]any)["path"] != file {
		t.Fatalf("rule_set 派生结果不符: %v", sets)
	}

	// A directory cannot stand in for the rule_set file.
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(file, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Derive(p, doc, secret, false); err == nil {
		t.Fatal("rule_set 路径是目录时必须拒绝")
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}

	// A symlinked rule_set file is refused even when the target is harmless.
	real := filepath.Join(t.TempDir(), "elsewhere.srs")
	if err := os.WriteFile(real, []byte("srs"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, file); err != nil {
		t.Skipf("symlink 不可用: %v", err)
	}
	if _, err := Derive(p, doc, secret, false); err == nil {
		t.Fatal("rule_set 文件是符号链接时必须拒绝")
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("srs"), 0o600); err != nil {
		t.Fatal(err)
	}

	// A symlinked rule_set directory is refused as well.
	realDir := filepath.Join(t.TempDir(), "real-rule_set")
	if err := os.MkdirAll(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(realDir, "ads.srs"), []byte("srs"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realDir, dir); err != nil {
		t.Fatal(err)
	}
	if _, err := Derive(p, doc, secret, false); err == nil {
		t.Fatal("rule_set 目录是符号链接时必须拒绝")
	}
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}

	// A symlinked cache directory is refused too: the whole chain must be real.
	p2 := testPaths(t)
	if err := p2.EnsureDirs(); err != nil {
		t.Fatal(err)
	}
	realCache := filepath.Join(t.TempDir(), "data/adb/sing-box/cache")
	if err := os.MkdirAll(filepath.Join(realCache, "rule_set"), 0o700); err != nil {
		t.Fatal(err)
	}
	file2 := filepath.Join(realCache, "rule_set", "ads.srs")
	if err := os.WriteFile(file2, []byte("srs"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(p2.CacheDir); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realCache, p2.CacheDir); err != nil {
		t.Fatal(err)
	}
	doc2 := localRuleSetDoc(t, file2)
	if _, err := Derive(p2, doc2, secret, false); err == nil {
		t.Fatal("缓存目录是符号链接时必须拒绝")
	}
}

// A path that parses but points at another installation's cache is refused at
// derivation time, where the real path set is known.
func TestLocalRuleSetWrongInstallation(t *testing.T) {
	p := testPaths(t)
	if err := p.EnsureDirs(); err != nil {
		t.Fatal(err)
	}
	// Same tail, different (foreign) prefix: structurally valid, wrong install.
	foreign := "/data/adb/sing-box/cache/rule_set/ads.srs"
	doc := localRuleSetDoc(t, foreign)
	if err := Validate(doc); err != nil {
		t.Fatalf("结构校验应通过: %v", err)
	}
	if _, err := Derive(p, doc, strings.Repeat("I", 43), false); err == nil {
		t.Fatal("不属于本安装缓存目录的 rule_set 必须被拒绝")
	}
}

// The reserved directory is created nowhere automatically: it stays a dedicated
// sub-directory of the cache, not the cache itself.
func TestRuleSetDirIsDedicated(t *testing.T) {
	p := testPaths(t)
	if RuleSetDir(p) == p.CacheDir || !strings.HasSuffix(RuleSetDir(p), "/cache/rule_set") {
		t.Fatalf("rule_set 目录必须是缓存专用子目录: %s", RuleSetDir(p))
	}
	if filepath.Dir(RuleSetDir(p)) != p.CacheDir {
		t.Fatalf("rule_set 目录必须直接位于缓存目录下: %s", RuleSetDir(p))
	}
}
