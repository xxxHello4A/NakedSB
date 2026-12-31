package store

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSaveLoadRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	st := Default()
	st.Desired = Desired{Running: true, Scope: "uid", UIDs: []int{10001}, Panel: true, UIScale: 110, Autostart: true}
	st.Network = NetworkInfo{State: "up", V4: true, V6: true}
	st.Monitors = Monitors{Netlink: "up", Inotify: "up", Supervisor: true}

	saved, err := Save(path, st)
	if err != nil {
		t.Fatalf("Save: %v", err)
	}
	if saved.Revision != 1 {
		t.Fatalf("revision 应递增，实际 %d", saved.Revision)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if loaded.Revision != 1 || loaded.Desired.Scope != "uid" || len(loaded.Desired.UIDs) != 1 || loaded.Desired.UIScale != 110 {
		t.Fatalf("往返不一致: %+v", loaded)
	}
	second, err := Save(path, loaded)
	if err != nil || second.Revision != 2 {
		t.Fatalf("第二次保存失败: %v rev=%d", err, second.Revision)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("状态文件权限应为 0600，实际 %v %v", info.Mode(), err)
	}
}

func TestUnmarshalRejectsTamperedState(t *testing.T) {
	st := Default()
	st.Desired.Running = true
	data, err := st.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Unmarshal(data); err != nil {
		t.Fatalf("合法状态被拒绝: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	doc["revision"] = 99
	tampered, _ := json.Marshal(doc)
	if _, err := Unmarshal(tampered); err == nil || !strings.Contains(err.Error(), "校验和") {
		t.Fatalf("篡改后应报校验和错误，实际 %v", err)
	}
	doc["schema"] = 7
	bad, _ := json.Marshal(doc)
	if _, err := Unmarshal(bad); err == nil || !strings.Contains(err.Error(), "schema") {
		t.Fatalf("schema 错误应被拒绝，实际 %v", err)
	}
}

func TestNormalizeClampsRanges(t *testing.T) {
	st := Default()
	st.Desired.Scope = "nonsense"
	st.Desired.UIScale = 5
	st.Network.State = "weird"
	st.Monitors.Netlink = "?"
	data, err := st.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	got, err := Unmarshal(data)
	if err != nil {
		t.Fatal(err)
	}
	if got.Desired.Scope != "off" || got.Desired.UIScale != 100 || got.Network.State != "down" || got.Monitors.Netlink != "failed" {
		t.Fatalf("范围收敛失败: %+v", got)
	}
}

func TestMissingStateIsDefault(t *testing.T) {
	st, err := Load(filepath.Join(t.TempDir(), "absent.json"))
	if err != nil {
		t.Fatalf("缺失状态不应报错: %v", err)
	}
	if st.Schema != SchemaVersion || st.Desired.Running || st.Revision != 0 {
		t.Fatalf("默认状态不符: %+v", st)
	}
}

func TestLockIsExclusive(t *testing.T) {
	path := filepath.Join(t.TempDir(), "manager.lock")
	l1, err := AcquireLock(path)
	if err != nil {
		t.Fatalf("首次加锁失败: %v", err)
	}
	if _, err := AcquireLock(path); err == nil {
		t.Fatal("第二次加锁必须失败（单实例）")
	}
	l1.Release()
	l2, err := AcquireLock(path)
	if err != nil {
		t.Fatalf("释放后应可重新加锁: %v", err)
	}
	l2.Release()
}

func TestWriteFileAtomicLeavesNoTemp(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "x.json")
	if err := WriteFileAtomic(path, []byte("a"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(path, []byte("b"), 0o600); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("原子写不应留下临时文件: %d 个条目", len(entries))
	}
	data, _ := os.ReadFile(path)
	if string(data) != "b" {
		t.Fatalf("内容不符: %q", data)
	}
}
