package core

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// fakeELF writes a minimal ELF64 little-endian header for the given machine.
func fakeELF(t *testing.T, machine uint16, class, data byte) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "sing-box")
	hdr := make([]byte, 128)
	hdr[0], hdr[1], hdr[2], hdr[3] = 0x7f, 'E', 'L', 'F'
	hdr[4] = class
	hdr[5] = data
	hdr[6] = 1
	binary.LittleEndian.PutUint16(hdr[16:18], 2)
	binary.LittleEndian.PutUint16(hdr[18:20], machine)
	if err := os.WriteFile(path, hdr, 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestInspectAcceptsAArch64ELF(t *testing.T) {
	path := fakeELF(t, emAArch64, elfClass64, elfData2LSB)
	info, err := Inspect(path)
	if err != nil {
		t.Fatalf("合法核心被拒绝: %v", err)
	}
	if info.ELF != "ELF64 LSB AArch64" || info.SHA256 == "" || info.Size == 0 {
		t.Fatalf("核心信息不完整: %+v", info)
	}
}

func TestInspectRejects(t *testing.T) {
	t.Run("wrong-machine", func(t *testing.T) {
		_, err := Inspect(fakeELF(t, 183+1, elfClass64, elfData2LSB))
		assertPermanent(t, err, "AArch64")
	})
	t.Run("32bit", func(t *testing.T) {
		_, err := Inspect(fakeELF(t, emAArch64, 1, elfData2LSB))
		assertPermanent(t, err, "ELF64")
	})
	t.Run("big-endian", func(t *testing.T) {
		_, err := Inspect(fakeELF(t, emAArch64, elfClass64, 2))
		assertPermanent(t, err, "ELF64")
	})
	t.Run("not-elf", func(t *testing.T) {
		dir := t.TempDir()
		p := filepath.Join(dir, "sing-box")
		if err := os.WriteFile(p, []byte("#!/bin/sh\necho hi\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		_, err := Inspect(p)
		assertPermanent(t, err, "ELF")
	})
	t.Run("no-exec-bit", func(t *testing.T) {
		p := fakeELF(t, emAArch64, elfClass64, elfData2LSB)
		if err := os.Chmod(p, 0o644); err != nil {
			t.Fatal(err)
		}
		_, err := Inspect(p)
		assertPermanent(t, err, "执行权限")
	})
	t.Run("symlink", func(t *testing.T) {
		real := fakeELF(t, emAArch64, elfClass64, elfData2LSB)
		link := filepath.Join(t.TempDir(), "sing-box")
		if err := os.Symlink(real, link); err != nil {
			t.Fatal(err)
		}
		_, err := Inspect(link)
		assertPermanent(t, err, "符号链接")
	})
	t.Run("missing", func(t *testing.T) {
		_, err := Inspect(filepath.Join(t.TempDir(), "absent"))
		assertPermanent(t, err, "不存在")
	})
	t.Run("relative", func(t *testing.T) {
		_, err := Inspect("bin/sing-box")
		assertPermanent(t, err, "绝对路径")
	})
}

func assertPermanent(t *testing.T, err error, substr string) {
	t.Helper()
	if err == nil {
		t.Fatal("应被拒绝")
	}
	var ce *CheckError
	if !errors.As(err, &ce) {
		t.Fatalf("错误应为 CheckError: %v", err)
	}
	if !ce.Permanent {
		t.Errorf("应为永久错误: %+v", ce)
	}
	if substr != "" && !contains(ce.Cause, substr) && !contains(ce.Stage, substr) {
		t.Errorf("原因应包含 %q，实际 %q", substr, ce.Cause)
	}
}

func contains(s, sub string) bool {
	return len(sub) == 0 || (len(s) >= len(sub) && indexOf(s, sub) >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

func TestCheckRunsVersionAndConfigCheck(t *testing.T) {
	path := fakeELF(t, emAArch64, elfClass64, elfData2LSB)
	var calls [][]string
	run := func(ctx context.Context, p string, args ...string) (string, error) {
		calls = append(calls, args)
		if len(args) == 1 && args[0] == "version" {
			return "sing-box version 1.14.10\n\nEnvironment: go1.24 linux/arm64\n", nil
		}
		return "", nil
	}
	info, err := Check(path, Options{DataRoot: "/data/adb/sing-box", Config: "/data/adb/sing-box/config/config.json", Run: run})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if info.Version != "1.14.10" || !info.Checked {
		t.Fatalf("版本/检查结果不符: %+v", info)
	}
	if len(calls) != 2 || calls[1][0] != "check" || calls[1][2] != "/data/adb/sing-box" {
		t.Fatalf("check 调用参数不符: %v", calls)
	}
	// A failing check is permanent and keeps the old config.
	badRun := func(ctx context.Context, p string, args ...string) (string, error) {
		if len(args) == 1 {
			return "sing-box version 1.14.10\n", nil
		}
		return "FATAL decode config at line 3: unknown field", errors.New("exit status 1")
	}
	_, err = Check(path, Options{DataRoot: "/d", Config: "/d/config.json", Run: badRun})
	assertPermanent(t, err, "")
	ce := AsCheckError(err)
	if ce.Stage != "core.check" {
		t.Fatalf("阶段应为 core.check: %+v", ce)
	}
	if ce.Code != CheckCodeFailed || ce.ExitCode != 1 || ce.Line != 3 {
		t.Fatalf("错误码/退出码/行号不符: %+v", ce)
	}
}

// sing-box check output may quote node credentials: only the stable error code,
// the exit status and the line number may leave this function.
func TestCheckFailureNeverLeaksOutput(t *testing.T) {
	path := fakeELF(t, emAArch64, elfClass64, elfData2LSB)
	secret := `password":"hunter2-secret","uuid":"0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"`
	leaky := "FATAL[0001] decode config at line 42: outbound/0: invalid field, {\"server\":\"node.example.com\",\"" + secret + "}"
	run := func(ctx context.Context, p string, args ...string) (string, error) {
		if len(args) == 1 {
			return "sing-box version 1.14.10\n", nil
		}
		return leaky, errors.New("exit status 2")
	}
	_, err := Check(path, Options{DataRoot: "/d", Config: "/d/config.json", Run: run})
	if err == nil {
		t.Fatal("check 失败必须报错")
	}
	ce := AsCheckError(err)
	for _, forbidden := range []string{"hunter2", "password", "uuid", "0f1e2d3c", "node.example.com", "decode config", "invalid field"} {
		if strings.Contains(ce.Cause, forbidden) || strings.Contains(ce.Error(), forbidden) {
			t.Errorf("错误信息泄漏了检查输出 (%q): %s", forbidden, ce.Cause)
		}
	}
	if !strings.Contains(ce.Cause, CheckCodeFailed) || !strings.Contains(ce.Cause, "exit=2") || !strings.Contains(ce.Cause, "line=42") {
		t.Errorf("错误信息应只含错误码/退出码/行号: %s", ce.Cause)
	}
	logLine := CheckFailureLog(ce.ExitCode, ce.Line)
	if logLine != "check failed: exit=2 line=42" {
		t.Errorf("日志形式不符: %s", logLine)
	}
	if strings.Contains(logLine, "hunter2") {
		t.Errorf("日志形式泄漏输出: %s", logLine)
	}
	// Without a line number the summary is still stable and free of output.
	run2 := func(ctx context.Context, p string, args ...string) (string, error) {
		if len(args) == 1 {
			return "sing-box version 1.14.10\n", nil
		}
		return leaky, &exec.ExitError{ProcessState: nil}
	}
	_, err = Check(path, Options{DataRoot: "/d", Config: "/d/config.json", Run: run2})
	ce2 := AsCheckError(err)
	if strings.Contains(ce2.Cause, "hunter2") || !strings.Contains(ce2.Cause, CheckCodeFailed) {
		t.Errorf("无行号场景仍必须脱敏: %s", ce2.Cause)
	}
}

func TestParseVersionAndStartTicks(t *testing.T) {
	if v := ParseVersion("sing-box version 1.14.10"); v != "1.14.10" {
		t.Fatalf("版本解析失败: %q", v)
	}
	if v := ParseVersion("garbage"); v != "" {
		t.Fatalf("非法输出应返回空: %q", v)
	}
	dir := t.TempDir()
	pid := 4242
	if err := os.MkdirAll(filepath.Join(dir, "4242"), 0o755); err != nil {
		t.Fatal(err)
	}
	// fields 3..21 then starttime (field 22) at index 19 of the tail.
	stat := "4242 (sing-box) S 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 999 0 0"
	if err := os.WriteFile(filepath.Join(dir, "4242", "stat"), []byte(stat), 0o600); err != nil {
		t.Fatal(err)
	}
	if ticks := StartTicks(dir, pid); ticks != 999 {
		t.Fatalf("start ticks 应为 999，实际 %d", ticks)
	}
	if ticks := StartTicks(dir, 9999); ticks != 0 {
		t.Fatalf("缺失进程应返回 0: %d", ticks)
	}
}

func TestSupervisorStartAndReason(t *testing.T) {
	dir := t.TempDir()
	corePath := filepath.Join(dir, "sing-box")
	if err := os.WriteFile(corePath, []byte("#!/bin/sh\nsleep 5\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	sup := NewSupervisor(SupOptions{CorePath: corePath, DataRoot: dir, ConfigPath: filepath.Join(dir, "effective.json")})
	if sup.Running() {
		t.Fatal("初始不应运行")
	}
	pid, err := sup.Start(1)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if pid <= 0 || !sup.Running() || sup.PID() != pid {
		t.Fatalf("启动状态不符: pid=%d running=%t", pid, sup.Running())
	}
	if _, err := sup.Start(2); err == nil {
		t.Fatal("重复启动必须失败")
	}
	// Intent is recorded before signalling; cmd.Wait delivers the exit event.
	if err := sup.Stop(ReasonUserStop, 3*1e9); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	select {
	case ex := <-sup.Exits():
		if ex.Reason != ReasonUserStop {
			t.Fatalf("退出原因应为 user_stop，实际 %s", ex.Reason)
		}
		if ex.Generation != 1 || ex.PID != pid {
			t.Fatalf("退出事件不符: %+v", ex)
		}
	case <-make(chan struct{}):
		t.Fatal("未收到退出事件")
	}
	if sup.Running() {
		t.Fatal("退出后不应仍为运行状态")
	}
}
