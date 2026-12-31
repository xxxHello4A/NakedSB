package store

import (
	"path/filepath"
	"testing"
)

// v0.2.1: Save must return a State whose in-memory Digest matches the file it
// wrote (Marshal is a value receiver, so it used to stamp only its copy).
func TestSaveReturnsSealedDigest(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	st := Default()
	st.Desired.Scope = "all"
	saved, err := Save(path, st)
	if err != nil {
		t.Fatalf("Save: %v", err)
	}
	if saved.Digest == "" {
		t.Fatal("Save 返回的内存状态必须带 Digest")
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if saved.Digest != loaded.Digest {
		t.Fatalf("返回的 Digest 与落盘不一致: %q != %q", saved.Digest, loaded.Digest)
	}
	// The returned state must be usable as the next in-memory state: another
	// save of it must produce a state that still loads cleanly.
	saved2, err := Save(path, saved)
	if err != nil {
		t.Fatalf("第二次 Save: %v", err)
	}
	loaded2, err := Load(path)
	if err != nil {
		t.Fatalf("第二次 Load: %v", err)
	}
	if saved2.Digest != loaded2.Digest || loaded2.Revision != 2 {
		t.Fatalf("第二次往返异常: saved=%q loaded=%q rev=%d", saved2.Digest, loaded2.Digest, loaded2.Revision)
	}
}
