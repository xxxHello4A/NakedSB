package store

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// Item 12: the flock is not daemon-exclusive. A one-shot client takes it,
// writes atomically and releases it; a concurrent writer is refused instead of
// interleaving, so no update is lost and the file is never left corrupt.
func TestConcurrentWritersAreSerialized(t *testing.T) {
	dir := t.TempDir()
	lockPath := filepath.Join(dir, "manager.lock")
	statePath := filepath.Join(dir, "state.json")

	const writers = 24
	var wg sync.WaitGroup
	errCh := make(chan error, writers)
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// Retry while another writer (or the daemon) holds the lock: a
			// one-shot client fails fast, the test loops like a queued caller.
			// The budget is wall-clock based (not a fixed attempt count) so a
			// slow fsync on CI cannot exhaust it. 24 writers × fsync fits well
			// inside 5s on a 4-core box; 5s only trips when the lock is broken.
			deadline := time.Now().Add(5 * time.Second)
			var err error
			for {
				err = WithLock(lockPath, func() error {
					st, lerr := Load(statePath)
					if lerr != nil {
						return lerr
					}
					st.Config.Generation++
					st.Desired.Panel = true
					_, serr := Save(statePath, st)
					return serr
				})
				if err == nil {
					return
				}
				if !isLockHeld(err) {
					errCh <- err
					return
				}
				if time.Now().After(deadline) {
					errCh <- err
					return
				}
				time.Sleep(time.Millisecond)
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("并发写失败: %v", err)
	}

	st, err := Load(statePath)
	if err != nil {
		t.Fatalf("并发写后状态不可读: %v", err)
	}
	if st.Config.Generation != writers {
		t.Fatalf("更新丢失: generation=%d 期望 %d", st.Config.Generation, writers)
	}
	if st.Revision != writers {
		t.Fatalf("revision=%d 期望 %d", st.Revision, writers)
	}
	if !st.Desired.Panel {
		t.Fatal("最后一次写入的内容丢失")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() != "manager.lock" && e.Name() != "state.json" {
			t.Fatalf("原子写残留临时文件: %s", e.Name())
		}
	}
}

func isLockHeld(err error) bool {
	return err != nil && strings.Contains(err.Error(), "已持有锁")
}

// A daemon holding the lock makes an offline write fail loudly, never corrupt.
func TestOfflineWriteRefusedWhileDaemonHoldsLock(t *testing.T) {
	dir := t.TempDir()
	lockPath := filepath.Join(dir, "manager.lock")
	statePath := filepath.Join(dir, "state.json")
	if _, err := Save(statePath, Default()); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	daemon, err := AcquireLock(lockPath)
	if err != nil {
		t.Fatal(err)
	}
	_, uerr := Update(lockPath, statePath, func(st *State) error {
		st.Desired.Running = true
		return nil
	})
	if uerr == nil {
		t.Fatal("daemon 持锁时离线写必须失败")
	}
	if !isLockHeld(uerr) {
		t.Fatalf("错误应说明锁被占用: %v", uerr)
	}
	after, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatal("失败时不得改动 state.json")
	}
	daemon.Release()
	// After the daemon releases the lock the same one-shot update succeeds.
	st, err := Update(lockPath, statePath, func(st *State) error {
		st.Desired.Running = true
		return nil
	})
	if err != nil {
		t.Fatalf("释放后离线写应成功: %v", err)
	}
	if !st.Desired.Running || st.Revision != 2 {
		t.Fatalf("离线写结果不符: %+v", st)
	}
}
