package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"

	"nakedsb.local/manager/internal/config"
	"nakedsb.local/manager/internal/store"
)

// capture runs fn with stdout and stderr captured into one string.
func capture(t *testing.T, fn func() int) (int, string) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	oldOut, oldErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = w, w
	code := fn()
	_ = w.Close()
	os.Stdout, os.Stderr = oldOut, oldErr
	data, _ := io.ReadAll(r)
	_ = r.Close()
	return code, string(data)
}

// b64url encodes an argument the way the WebUI does.
func b64url(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

// The first-use write verbs must work without a daemon: they take the same
// single-writer lock, write state.json atomically, never start a core, never
// install a takeover and never spawn a daemon.
func TestOfflineWriteSucceedsWithoutDaemon(t *testing.T) {
	p := testPaths(t)
	if err := p.EnsureDirs(); err != nil {
		t.Fatal(err)
	}
	if daemonSocketReady(p.Socket) {
		t.Fatal("前置条件失败：不应有管理器在运行")
	}
	// scope-apps 现在会在接受条目前做包归属准入；离线测试注入假的包服务，
	// 只覆盖主用户，避免触碰真实 /system/bin/cmd。
	origPackages := packagesRunner
	t.Cleanup(func() { packagesRunner = origPackages })
	packagesRunner = func(ctx context.Context, user int) ([]byte, error) {
		if user != 0 {
			return nil, &packageError{Stage: "packages.read", Cause: "模拟：无此用户"}
		}
		return []byte("package:com.example.app uid:10234\n"), nil
	}

	cases := []struct {
		name string
		argv []string
		// check verifies the persisted state after the verb ran
		check func(st store.State) bool
		// want contains a fragment the output must carry
		want string
	}{
		{"autostart", []string{"autostart", "on"}, func(st store.State) bool { return st.Desired.Autostart }, "autostart=true"},
		{"auto-update", []string{"auto-update", "on"}, func(st store.State) bool { return st.Desired.AutoUpdate }, "auto-update=true"},
		{"auto-update-interval", []string{"auto-update-interval", "set", "60"}, func(st store.State) bool { return st.Desired.AutoUpdateInterval == 60 }, "auto_update_interval=60"},
		{"panel", []string{"panel", "on"}, func(st store.State) bool { return st.Desired.Panel }, "panel=true"},
		{"ui-scale", []string{"ui-scale", "set", "110"}, func(st store.State) bool { return st.Desired.UIScale == 110 }, "ui_scale=110"},
		{"scope", []string{"scope", "all"}, func(st store.State) bool { return st.Desired.Scope == "all" }, "scope=all"},
		{"save-url", []string{"save-url", b64url("https://example.com/sub.json")},
			func(st store.State) bool { return st.Config.SourceSaved }, "save_url=ok"},
		{"scope-apps", []string{"scope-apps", b64url(`[{"package":"com.example.app","uid":10234,"user":0}]`)},
			func(st store.State) bool { return st.Desired.Scope == "uid" && len(st.Desired.UIDs) == 1 }, "apps=1"},
	}
	for _, tc := range cases {
		code, out := capture(t, func() int { return runAt(p, tc.argv) })
		if code != 0 {
			t.Fatalf("%s 离线执行失败（code=%d）: %s", tc.name, code, out)
		}
		if !strings.Contains(out, tc.want) {
			t.Errorf("%s 输出缺少 %q: %q", tc.name, tc.want, out)
		}
		if !strings.Contains(out, "daemon=not_running") {
			t.Errorf("%s 应说明管理器未运行: %q", tc.name, out)
		}
		st := readState(t, p)
		if !tc.check(st) {
			t.Errorf("%s 未写入期望状态: %+v", tc.name, st.Desired)
		}
		// Nothing was started: no core, no takeover, no daemon socket.
		if st.Core.PID != 0 || st.Core.Generation != 0 {
			t.Fatalf("%s 不得启动核心: %+v", tc.name, st.Core)
		}
		if _, err := os.Stat(p.Lease); !os.IsNotExist(err) {
			t.Fatalf("%s 不得建立接管租约", tc.name)
		}
		if _, err := os.Stat(p.Socket); !os.IsNotExist(err) {
			t.Fatalf("%s 不得拉起管理器", tc.name)
		}
	}

	// The saved link is redacted everywhere.
	if link := config.Remote(p); link != "https://example.com/sub.json" {
		t.Errorf("远程链接未保存: %q", link)
	}
	logs, _ := NewLogger(p.LogsDir).Tail("service", "", 50)
	if strings.Contains(strings.Join(logs, "\n"), "example.com/sub.json") {
		t.Errorf("日志不得包含完整远程链接: %v", logs)
	}
}

// The interval bounds are enforced without a daemon too: 14 / 43201 must fail
// with a non-zero exit code and leave the persisted value untouched.
func TestOfflineAutoUpdateIntervalBounds(t *testing.T) {
	p := testPaths(t)
	if err := p.EnsureDirs(); err != nil {
		t.Fatal(err)
	}
	code, out := capture(t, func() int { return runAt(p, []string{"auto-update-interval", "get"}) })
	if code != 0 || !strings.Contains(out, "auto_update_interval=1440") {
		t.Fatalf("默认 get 应输出 1440: code=%d %q", code, out)
	}
	for _, bad := range []string{"14", "43201", "abc"} {
		code, _ = capture(t, func() int { return runAt(p, []string{"auto-update-interval", "set", bad}) })
		if code == 0 {
			t.Errorf("越界值 %s 必须以非零退出", bad)
		}
	}
	code, _ = capture(t, func() int { return runAt(p, []string{"auto-update-interval", "set", "15"}) })
	if code != 0 {
		t.Fatal("边界值 15 应被接受")
	}
	if st := readState(t, p); st.Desired.AutoUpdateInterval != 15 {
		t.Fatalf("应保存 15，实际 %d", st.Desired.AutoUpdateInterval)
	}
}

// stop/recover/rollback act on a live service: without a daemon they must fail
// with an explicit reason instead of pretending anything happened.
func TestOfflineRequiresDaemonVerbs(t *testing.T) {
	p := testPaths(t)
	if err := p.EnsureDirs(); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Save(p.State, store.Default()); err != nil {
		t.Fatal(err)
	}
	for _, verb := range []string{"recover", "rollback"} {
		code, out := capture(t, func() int { return runAt(p, []string{verb}) })
		if code == 0 {
			t.Fatalf("%s 在没有管理器时必须失败: %s", verb, out)
		}
		if !strings.Contains(out, "stage=client") || !strings.Contains(out, "kind=no_daemon") {
			t.Errorf("%s 必须给出明确的 stage/kind: %s", verb, out)
		}
		if !strings.Contains(out, "管理器未运行") || !strings.Contains(out, "hint=") {
			t.Errorf("%s 必须给出 cause 与 hint: %s", verb, out)
		}
	}
	// Nothing was spawned and the state was not touched.
	if _, err := os.Stat(p.Socket); !os.IsNotExist(err) {
		t.Error("失败的写命令不得拉起管理器")
	}
	st := readState(t, p)
	if st.Desired.Running || st.Network.State != "down" {
		t.Errorf("失败的写命令不得改动状态: %+v", st)
	}
}

// An offline update only downloads, validates and atomically switches the files
// and bumps the config generation: it never starts the core or a daemon.
func TestOfflineUpdateDoesNotStartCore(t *testing.T) {
	p := testPaths(t)
	writeTestConfig(t, p)
	if err := config.SaveRemote(p, "https://example.com/config.json"); err != nil {
		t.Fatal(err)
	}
	newCfg := strings.Replace(testConfig, `"level": "info"`, `"level": "error"`, 1)
	orig := downloadConfig
	downloadConfig = func(ctx context.Context, link string, limit int64) ([]byte, error) {
		return []byte(newCfg), nil
	}
	defer func() { downloadConfig = orig }()

	code, out := capture(t, func() int { return runLocal(p, "update", nil, false) })
	if code != 0 {
		t.Fatalf("离线更新应成功（code=%d）: %s", code, out)
	}
	if !strings.Contains(out, "update=ok") || !strings.Contains(out, "core=not_restarted") {
		t.Errorf("输出应说明核心未重启: %q", out)
	}
	if !strings.Contains(out, "config.core_check=skipped(no core)") {
		t.Errorf("没有核心时应跳过核心检查: %q", out)
	}
	got, err := os.ReadFile(p.Config)
	if err != nil || string(got) != newCfg {
		t.Errorf("config.json 应被原子替换: %v", err)
	}
	if _, err := os.Stat(p.ConfigNew); !os.IsNotExist(err) {
		t.Error("候选文件应已切换，不得残留")
	}
	if data, err := os.ReadFile(p.ConfigBak); err != nil || string(data) != testConfig {
		t.Errorf("应保留旧配置备份: %v", err)
	}
	if _, err := os.Stat(p.Effective); err != nil {
		t.Errorf("应重新派生 run/effective.json: %v", err)
	}
	st := readState(t, p)
	if st.Config.Generation != 1 {
		t.Errorf("配置代次应推进: %d", st.Config.Generation)
	}
	if st.Config.LastError != nil {
		t.Errorf("成功不应留下错误: %v", *st.Config.LastError)
	}
	if st.Core.PID != 0 || st.Core.Generation != 0 {
		t.Errorf("离线更新不得启动核心: %+v", st.Core)
	}
	if _, err := os.Stat(p.Socket); !os.IsNotExist(err) {
		t.Error("离线更新不得拉起管理器")
	}
	if _, err := os.Stat(p.Lease); !os.IsNotExist(err) {
		t.Error("离线更新不得建立接管")
	}

	// Identical content is a no-op and does not bump the generation.
	code, out = capture(t, func() int { return runLocal(p, "update", nil, false) })
	if code != 0 || !strings.Contains(out, "update=unchanged") {
		t.Fatalf("相同内容应报告 unchanged（code=%d）: %s", code, out)
	}
	if st = readState(t, p); st.Config.Generation != 1 {
		t.Errorf("内容相同不得推进代次: %d", st.Config.Generation)
	}

	// A broken payload never replaces the current configuration.
	downloadConfig = func(ctx context.Context, link string, limit int64) ([]byte, error) {
		return []byte(`{"inbounds":[]}`), nil
	}
	code, out = capture(t, func() int { return runLocal(p, "update", nil, false) })
	if code == 0 {
		t.Fatalf("非法配置不得更新成功: %s", out)
	}
	if !strings.Contains(out, "stage=config.validate") {
		t.Errorf("必须报告校验失败: %s", out)
	}
	if data, _ := os.ReadFile(p.Config); string(data) != newCfg {
		t.Error("被拒绝的配置不得覆盖 config.json")
	}
	if _, err := os.Stat(p.ConfigNew); !os.IsNotExist(err) {
		t.Error("候选文件应被清理")
	}
}

// The redaction table is de-duplicated by content: it is filled on every config
// rebuild and must not grow for the whole uptime of the daemon.
func TestAddSecretDedup(t *testing.T) {
	p := testPaths(t)
	l := NewLogger(p.LogsDir)
	secret := strings.Repeat("A", 43)
	for i := 0; i < 100; i++ {
		l.AddSecret(secret)
	}
	l.AddSecret("")
	l.AddSecret("second-secret-value")
	l.AddSecret(secret)
	if got := len(l.secrets); got != 2 {
		t.Fatalf("密钥表必须按内容去重: %d 条", got)
	}
	if out := l.Redact("secret=" + secret + " other=second-secret-value"); strings.Contains(out, secret) || strings.Contains(out, "second-secret-value") {
		t.Errorf("脱敏必须仍然生效: %s", out)
	}
	if out := l.Redact("https://user:pw@example.com/sub?token=abc"); strings.Contains(out, "pw") || strings.Contains(out, "token=abc") {
		t.Errorf("URL 必须脱敏为 scheme+host: %s", out)
	}
	// Concurrent registration stays safe and bounded.
	done := make(chan struct{})
	for i := 0; i < 8; i++ {
		go func() {
			for j := 0; j < 50; j++ {
				l.AddSecret(secret)
			}
			done <- struct{}{}
		}()
	}
	for i := 0; i < 8; i++ {
		<-done
	}
	if got := len(l.secrets); got != 2 {
		t.Errorf("并发注册后仍应只有 2 条: %d", got)
	}
}

// The offline status path reports the recorded intent without a daemon.
func TestOfflineStatusShowsRecordedIntent(t *testing.T) {
	p := testPaths(t)
	st := store.Default()
	st.Desired.Running = true
	st.Desired.Scope = "all"
	st.Desired.Autostart = true
	if _, err := store.Save(p.State, st); err != nil {
		t.Fatal(err)
	}
	code, out := capture(t, func() int { return runLocal(p, "status", []string{"--json"}, true) })
	if code != 0 {
		t.Fatalf("离线 status 应成功: %s", out)
	}
	var doc StatusDoc
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("status 输出不是合法 JSON: %v", err)
	}
	if !doc.Desired.Running || doc.Desired.Scope != "all" {
		t.Errorf("必须保留期望意图: %+v", doc.Desired)
	}
	if doc.Health == "ok" || doc.Health == "stopped" {
		t.Errorf("离线且无法核验时不得报告健康: %s", doc.Health)
	}
	if doc.Error == nil || doc.Error.Stage == "" || doc.Error.Hint == "" {
		t.Errorf("必须给出可执行的错误与提示: %+v", doc.Error)
	}
}
