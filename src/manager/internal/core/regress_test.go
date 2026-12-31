package core

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// Item 1: Inspect fills Version from `core version` (first line, short timeout)
// while keeping "valid file", "ABI compatible" and "version unknown" separate.
func TestInspectFillsVersion(t *testing.T) {
	path := fakeELF(t, emAArch64, elfClass64, elfData2LSB)

	var calls [][]string
	run := func(ctx context.Context, p string, args ...string) (string, error) {
		calls = append(calls, append([]string{p}, args...))
		return "sing-box version 1.14.10\n\nEnvironment: go1.24 linux/arm64\n", nil
	}
	info, err := InspectWith(path, Options{Run: run})
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if info.Version != "1.14.10" || !info.VersionKnown {
		t.Fatalf("Inspect 必须填充 Version: %+v", info)
	}
	if len(calls) != 1 || len(calls[0]) != 2 || calls[0][1] != "version" {
		t.Fatalf("Inspect 应只运行一次 version: %v", calls)
	}
	if info.ELF != "ELF64 LSB AArch64" || info.SHA256 == "" || info.Size == 0 || info.Mode == "" {
		t.Fatalf("文件校验信息丢失: %+v", info)
	}

	// A valid, ABI-compatible file whose version cannot be read stays valid.
	t.Run("version-unknown", func(t *testing.T) {
		broken := func(ctx context.Context, p string, args ...string) (string, error) {
			return "", errors.New("exec format error")
		}
		info, err := InspectWith(path, Options{Run: broken})
		if err != nil {
			t.Fatalf("无法读取版本不应否决文件本身: %v", err)
		}
		if info.VersionKnown || info.Version != "" {
			t.Fatalf("版本未知标记不符: %+v", info)
		}
		if info.ELF != "ELF64 LSB AArch64" || info.SHA256 == "" {
			t.Fatalf("文件校验信息丢失: %+v", info)
		}
		garbage := func(ctx context.Context, p string, args ...string) (string, error) {
			return "sing-box\n\nEnvironment: go1.24 linux/arm64\n", nil
		}
		info2, err := InspectWith(path, Options{Run: garbage})
		if err != nil || info2.VersionKnown || info2.Version != "" {
			t.Fatalf("无法解析版本应标记为未知: %+v err=%v", info2, err)
		}
	})

	// The version probe never runs for a file that failed ELF validation.
	t.Run("no-probe-for-invalid-file", func(t *testing.T) {
		probed := false
		spy := func(ctx context.Context, p string, args ...string) (string, error) {
			probed = true
			return "sing-box version 1.14.10\n", nil
		}
		bad := fakeELF(t, emAArch64+1, elfClass64, elfData2LSB)
		if _, err := InspectWith(bad, Options{Run: spy}); err == nil {
			t.Fatal("架构不兼容必须被拒绝")
		}
		if probed {
			t.Fatal("ELF 校验失败时不得执行核心")
		}
		link := filepath.Join(t.TempDir(), "sing-box")
		if err := os.Symlink(path, link); err != nil {
			t.Fatal(err)
		}
		if _, err := InspectWith(link, Options{Run: spy}); err == nil {
			t.Fatal("符号链接必须被拒绝")
		}
		if probed {
			t.Fatal("符号链接不得执行核心")
		}
	})

	// Check reuses the same probe: `version` runs exactly once.
	t.Run("check-runs-version-once", func(t *testing.T) {
		n := 0
		run := func(ctx context.Context, p string, args ...string) (string, error) {
			if len(args) == 1 && args[0] == "version" {
				n++
				return "sing-box version 1.14.10\n", nil
			}
			return "", nil
		}
		info, err := Check(path, Options{DataRoot: "/d", Config: "/d/config.json", Run: run})
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		if n != 1 || !info.Checked || info.Version != "1.14.10" || !info.VersionKnown {
			t.Fatalf("version 调用次数=%d info=%+v", n, info)
		}
		// A file that cannot report a version is still a permanent check error.
		bad := func(ctx context.Context, p string, args ...string) (string, error) {
			return "", errors.New("exec format error")
		}
		if _, err := Check(path, Options{DataRoot: "/d", Config: "/d/config.json", Run: bad}); err == nil {
			t.Fatal("无法执行 version 时 Check 必须失败")
		}
	})
}

// exitScript writes a script that exits immediately, so one generation ends
// without any real core binary being involved.
func exitScript(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "sing-box")
	if err := os.WriteFile(path, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

// waitStopped blocks until the supervisor has no owned process. It never
// consumes Exits(), so the delivery queue is exercised the way a busy daemon
// loop would exercise it.
func waitStopped(t *testing.T, sup *Supervisor) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for sup.Running() {
		if time.Now().After(deadline) {
			t.Fatal("核心未在预期时间内退出")
		}
		time.Sleep(time.Millisecond)
	}
}

// Item 2: exit events are never silently dropped. With a consumer that does not
// read at all, every generation is still accounted for exactly once.
func TestSupervisorExitChannelOverflow(t *testing.T) {
	corePath := exitScript(t)
	root := t.TempDir()
	sup := NewSupervisor(SupOptions{CorePath: corePath, DataRoot: root, ConfigPath: filepath.Join(root, "effective.json")})
	defer sup.Close()

	const generations = MaxPendingExits + 24
	for g := int64(1); g <= generations; g++ {
		pid, err := sup.Start(g)
		if err != nil {
			t.Fatalf("Start(%d): %v", g, err)
		}
		if pid <= 0 {
			t.Fatalf("Start(%d) 未返回 pid", g)
		}
		waitStopped(t, sup)
	}
	if pending := sup.PendingExits(); pending == 0 {
		t.Fatal("未消费的退出事件不应消失")
	}

	seen := map[int64]int{}
	merged := 0
	deadline := time.After(5 * time.Second)
	for len(seen) < generations {
		select {
		case ex := <-sup.Exits():
			if len(ex.Merged) > 0 {
				merged++
			}
			for _, g := range ex.Generations() {
				seen[g]++
			}
		case <-deadline:
			t.Fatalf("只收到 %d/%d 个代次的退出事件", len(seen), generations)
		}
	}
	for g := int64(1); g <= generations; g++ {
		if seen[g] != 1 {
			t.Fatalf("代次 %d 被记账 %d 次（应为 1 次）", g, seen[g])
		}
	}
	if merged == 0 {
		t.Fatal("超过队列上限时应产生合并事件，而不是丢弃")
	}
	if len(seen) != generations {
		t.Fatalf("出现了多余代次: %v", seen)
	}
	// After draining, the queue is empty and stays bounded.
	if pending := sup.PendingExits(); pending != 0 {
		t.Fatalf("消费完成后队列应为空，实际 %d", pending)
	}
}

// The queue bound is respected while the consumer is stalled: memory never
// grows without bound and no generation is lost.
func TestSupervisorQueueBoundAndCoalescing(t *testing.T) {
	corePath := exitScript(t)
	root := t.TempDir()
	sup := NewSupervisor(SupOptions{CorePath: corePath, DataRoot: root, ConfigPath: filepath.Join(root, "effective.json")})
	defer sup.Close()

	const generations = MaxPendingExits * 3
	for g := int64(1); g <= generations; g++ {
		if _, err := sup.Start(g); err != nil {
			t.Fatalf("Start(%d): %v", g, err)
		}
		waitStopped(t, sup)
		if n := sup.PendingExits(); n > MaxPendingExits+exitChannelCap {
			t.Fatalf("未消费队列超过上限: %d", n)
		}
	}
	seen := map[int64]bool{}
	deadline := time.After(5 * time.Second)
	for len(seen) < generations {
		select {
		case ex := <-sup.Exits():
			for _, g := range ex.Generations() {
				if seen[g] {
					t.Fatalf("代次 %d 重复记账", g)
				}
				seen[g] = true
			}
		case <-deadline:
			t.Fatalf("只收到 %d/%d 个代次", len(seen), generations)
		}
	}
}

// Close unblocks a publisher whose consumer is gone.
func TestSupervisorCloseUnblocksDelivery(t *testing.T) {
	corePath := exitScript(t)
	root := t.TempDir()
	sup := NewSupervisor(SupOptions{CorePath: corePath, DataRoot: root, ConfigPath: filepath.Join(root, "effective.json")})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		sup.Close()
	}()
	wg.Wait()
	// Publishing after Close must not block or panic.
	if _, err := sup.Start(1); err != nil {
		t.Fatalf("Start: %v", err)
	}
	waitStopped(t, sup)
	done := make(chan struct{})
	go func() {
		sup.publish(Exit{Reason: ReasonCrash, Generation: 99})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Close 后 publish 仍被阻塞")
	}
}
