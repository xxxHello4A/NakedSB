package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const goodConfig = `{
  "$schema": "https://sing-box.sagernet.org/schema.json",
  "log": {"level": "info"},
  "dns": {"servers": [{"tag": "fake", "type": "fakeip", "inet4_range": "198.19.0.0/16"}], "rules": []},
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
    "rules": [{"action": "hijack-dns"}],
    "rule_set": [{"tag": "ads", "type": "remote", "format": "binary", "url": "https://example.com/ads.srs"}]
  }
}`

func testPaths(t *testing.T) Paths {
	t.Helper()
	root := t.TempDir()
	p := Paths{
		TestRoot:  root,
		ModuleDir: root + "/data/adb/modules/NakedSB",
		DataRoot:  root + "/data/adb/sing-box",
	}
	p.BinDir = p.DataRoot + "/bin"
	p.Core = p.BinDir + "/sing-box"
	p.ConfigDir = p.DataRoot + "/config"
	p.Config = p.ConfigDir + "/config.json"
	p.ConfigNew = p.Config + ".new"
	p.ConfigBak = p.Config + ".bak"
	p.Remote = p.ConfigDir + "/remote.url"
	p.PanelKey = p.ConfigDir + "/panel.key"
	p.CacheDir = p.DataRoot + "/cache"
	p.CacheDB = p.CacheDir + "/cache.db"
	p.LogsDir = p.DataRoot + "/logs"
	p.RunDir = p.DataRoot + "/run"
	p.State = p.RunDir + "/state.json"
	p.Effective = p.RunDir + "/effective.json"
	p.Socket = p.RunDir + "/sb.sock"
	p.Lock = p.RunDir + "/manager.lock"
	p.Lease = p.RunDir + "/netrules-lease.json"
	p.UIDir = p.DataRoot + "/ui"
	p.UIIndex = p.UIDir + "/index.html"
	p.ProcDir = root + "/proc"
	return p
}

func TestParseAcceptsValidConfig(t *testing.T) {
	doc, err := Parse([]byte(goodConfig))
	if err != nil {
		t.Fatalf("合法配置被拒绝: %v", err)
	}
	sum := Summarize(doc, len(goodConfig), 0)
	if sum.Nodes != 1 || !sum.FakeIP || !sum.HijackDNS || sum.RuleSets != 1 {
		t.Fatalf("摘要不符: %+v", sum)
	}
}

func TestParseRejects(t *testing.T) {
	cases := map[string]string{
		"empty":          ``,
		"not json":       `{`,
		"extra top":      strings.Replace(goodConfig, `"$schema"`, `"extra": 1, "$schema"`, 1),
		"local key":      strings.Replace(goodConfig, `"format": "binary"`, `"format": "binary", "path": "/data/adb/x.srs"`, 1),
		"cert path":      strings.Replace(goodConfig, `"level": "info"`, `"level": "info", "output": "/tmp/x.log"`, 1),
		"public inbound": strings.Replace(goodConfig, `"listen": "127.0.0.1", "listen_port": 7890`, `"listen": "0.0.0.0", "listen_port": 7890`, 1),
		"wrong port":     strings.Replace(goodConfig, `"listen_port": 7893`, `"listen_port": 7894`, 1),
		"no fakeip":      strings.Replace(goodConfig, `"inet4_range": "198.19.0.0/16"`, `"inet4_range": "198.18.0.0/16"`, 1),
		"no hijack":      strings.Replace(goodConfig, `{"action": "hijack-dns"}`, `{"action": "route"}`, 1),
		"no nodes":       strings.Replace(goodConfig, `{"tag": "proxy", "type": "vmess", "server": "a.example.com", "server_port": 443}`, `{"tag": "proxy", "type": "selector"}`, 1),
		"http url":       strings.Replace(goodConfig, `https://example.com/ads.srs`, `http://example.com/ads.srs`, 1),
		"no dns":         strings.Replace(goodConfig, `"dns": {"servers": [{"tag": "fake", "type": "fakeip", "inet4_range": "198.19.0.0/16"}], "rules": []},`, ``, 1),
	}
	for name, body := range cases {
		if _, err := Parse([]byte(body)); err == nil {
			t.Errorf("%s: 应被拒绝", name)
		}
	}
}

func TestDeriveInjectsRunSettings(t *testing.T) {
	p := testPaths(t)
	if err := p.EnsureDirs(); err != nil {
		t.Fatal(err)
	}
	doc, err := Parse([]byte(goodConfig))
	if err != nil {
		t.Fatal(err)
	}
	secret := strings.Repeat("A", 43)

	// Panel off, no ui/index.html: neither controller nor external_ui appears.
	out, err := Derive(p, doc, secret, false)
	if err != nil {
		t.Fatalf("Derive: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(out, &m); err != nil {
		t.Fatal(err)
	}
	exp := m["experimental"].(map[string]any)
	api := exp["clash_api"].(map[string]any)
	if _, has := api["external_controller"]; has {
		t.Error("panel 关闭时不得写 external_controller")
	}
	if _, has := api["external_ui"]; has {
		t.Error("panel 关闭时不得写 external_ui")
	}
	cache := exp["cache_file"].(map[string]any)
	if cache["path"] != p.CacheDB || cache["store_fakeip"] != true {
		t.Errorf("缓存路径未注入: %v", cache)
	}
	if logf := m["log"].(map[string]any); logf["timestamp"] != true || logf["disabled"] != false {
		t.Errorf("日志字段未规范化: %v", logf)
	}
	// The user document must be untouched.
	if doc["experimental"] != nil {
		t.Error("Derive 不得修改用户文档")
	}

	// Panel on and ui/index.html present: controller and external_ui are written.
	if err := os.MkdirAll(p.UIDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.UIIndex, []byte("<html></html>"), 0o600); err != nil {
		t.Fatal(err)
	}
	out2, err := Derive(p, doc, secret, true)
	if err != nil {
		t.Fatal(err)
	}
	var m2 map[string]any
	_ = json.Unmarshal(out2, &m2)
	api2 := m2["experimental"].(map[string]any)["clash_api"].(map[string]any)
	if api2["external_ui"] != p.UIDir || api2["external_controller"] != PanelAddr || api2["secret"] != secret {
		t.Errorf("panel 开启且存在 index.html 时应写控制器与 external_ui: %v", api2)
	}
	// Panel on but no index.html: neither controller nor external_ui is written.
	if err := os.Remove(p.UIIndex); err != nil {
		t.Fatal(err)
	}
	out3, _ := Derive(p, doc, secret, true)
	var m3 map[string]any
	_ = json.Unmarshal(out3, &m3)
	api3 := m3["experimental"].(map[string]any)["clash_api"].(map[string]any)
	if _, has := api3["external_controller"]; has {
		t.Errorf("缺少 index.html 时不得写 external_controller: %v", api3)
	}
	if _, has := api3["external_ui"]; has {
		t.Errorf("缺少 index.html 时不得写 external_ui: %v", api3)
	}

	// effective.json is written atomically with private permissions.
	if err := WriteEffective(p, doc, secret, true); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(p.Effective); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("effective.json 权限不符: %v %v", info, err)
	}
}

func TestURLAndSecretHandling(t *testing.T) {
	for _, bad := range []string{
		"", "http://example.com/a.json", "https://user:pw@example.com/a.json",
		"https://example.com/a.json#frag", "https:///nohost", "https://example.com/a b.json",
	} {
		if ValidURL(bad) {
			t.Errorf("应拒绝链接 %q", bad)
		}
	}
	if !ValidURL("https://example.com/sub/config.json?token=abc") {
		t.Error("合法 HTTPS 链接被拒绝")
	}
	if got := RedactURL("https://example.com/sub/config.json?token=abc"); strings.Contains(got, "token") || strings.Contains(got, "sub") {
		t.Errorf("脱敏不彻底: %s", got)
	}
	p := testPaths(t)
	if err := p.EnsureDirs(); err != nil {
		t.Fatal(err)
	}
	if err := SaveRemote(p, "https://example.com/c.json?token=secret"); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(p.Remote)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("remote.url 权限应为 0600: %v %v", info, err)
	}
	if err := SaveRemote(p, "http://example.com/c.json"); err == nil {
		t.Error("非 HTTPS 链接必须被拒绝")
	}
	secret, err := PanelSecret(p)
	if err != nil {
		t.Fatalf("PanelSecret: %v", err)
	}
	if len(secret) != 43 {
		t.Fatalf("密钥长度应为 43: %d", len(secret))
	}
	again, err := PanelSecret(p)
	if err != nil || again != secret {
		t.Fatalf("密钥应保持稳定: %v", err)
	}
	if info, err := os.Stat(p.PanelKey); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("panel.key 权限应为 0600: %v %v", info, err)
	}
}

func TestPathsAreFixed(t *testing.T) {
	p := Default()
	if p.Core != p.DataRoot+"/bin/sing-box" || p.Socket != p.DataRoot+"/run/sb.sock" ||
		p.State != p.DataRoot+"/run/state.json" || p.Remote != p.DataRoot+"/config/remote.url" ||
		p.PanelKey != p.DataRoot+"/config/panel.key" {
		t.Fatalf("固定路径不符: %+v", p)
	}
	if !strings.HasSuffix(p.ModuleDir, "/data/adb/modules/NakedSB") {
		t.Fatalf("模块目录不符: %s", p.ModuleDir)
	}
	if p.LogFile("core") != filepath.Join(p.LogsDir, "core.log") {
		t.Fatalf("日志路径不符: %s", p.LogFile("core"))
	}
	if LogPrefix != "nakedsb" || ModuleID != "NakedSB" || CoreMainGID != 17999 {
		t.Fatal("命名常量不符")
	}
}

// Item 11: the controller policy is all-or-nothing. external_controller and
// external_ui are written together and only when the panel is enabled and the
// page exists; a user-supplied controller is replaced either way.
func TestPanelOffControllerPolicy(t *testing.T) {
	p := testPaths(t)
	if err := p.EnsureDirs(); err != nil {
		t.Fatal(err)
	}
	body := strings.Replace(goodConfig, `"route": {`,
		`"experimental": {"clash_api": {"external_controller": "127.0.0.1:9090", "external_ui": "/tmp/ui"}}, "route": {`, 1)
	doc, err := Parse([]byte(body))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	secret := strings.Repeat("B", 43)

	decode := func(data []byte) map[string]any {
		t.Helper()
		var m map[string]any
		if err := json.Unmarshal(data, &m); err != nil {
			t.Fatal(err)
		}
		exp, _ := m["experimental"].(map[string]any)
		if exp == nil {
			t.Fatal("experimental 缺失")
		}
		api, ok := exp["clash_api"].(map[string]any)
		if !ok {
			t.Fatal("clash_api 缺失")
		}
		return api
	}
	hasController := func(api map[string]any) (string, string) {
		c, _ := api["external_controller"].(string)
		u, _ := api["external_ui"].(string)
		return c, u
	}

	// 1. panel off + ui/index.html present: neither controller nor ui is written,
	//    and the controller the user document carried is dropped.
	if err := os.MkdirAll(p.UIDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.UIIndex, []byte("<html></html>"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := Derive(p, doc, secret, false)
	if err != nil {
		t.Fatal(err)
	}
	if c, u := hasController(decode(out)); c != "" || u != "" {
		t.Fatalf("panel 关闭时不得写 external_controller/external_ui: %q %q", c, u)
	}
	if strings.Contains(string(out), PanelAddr) {
		t.Fatal("panel 关闭时派生配置仍包含面板地址")
	}

	// 2. panel on + index.html present: both are written.
	out, err = Derive(p, doc, secret, true)
	if err != nil {
		t.Fatal(err)
	}
	api := decode(out)
	if c, u := hasController(api); c != PanelAddr || u != p.UIDir {
		t.Fatalf("panel 开启且面板页存在时必须写控制器与 external_ui: %q %q", c, u)
	}
	if api["secret"] != secret {
		t.Fatalf("密钥未注入: %v", api)
	}

	// 3. panel on + ui/index.html is a directory (not a page): neither written.
	if err := os.Remove(p.UIIndex); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(p.UIIndex, 0o700); err != nil {
		t.Fatal(err)
	}
	out, err = Derive(p, doc, secret, true)
	if err != nil {
		t.Fatal(err)
	}
	if c, u := hasController(decode(out)); c != "" || u != "" {
		t.Fatalf("index.html 不是普通文件时不得写控制器: %q %q", c, u)
	}

	// 4. panel on + page present but no secret: neither is written either.
	if err := os.RemoveAll(p.UIIndex); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.UIIndex, []byte("<html></html>"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err = Derive(p, doc, "", true)
	if err != nil {
		t.Fatal(err)
	}
	if c, u := hasController(decode(out)); c != "" || u != "" {
		t.Fatalf("缺少密钥时不得暴露控制器: %q %q", c, u)
	}
	// The cache path and the user's own document stay untouched.
	if !strings.Contains(string(out), p.CacheDB) {
		t.Error("缓存路径未注入")
	}
	if doc["experimental"].(map[string]any)["clash_api"] == nil {
		t.Error("Derive 不得修改用户文档")
	}
}
