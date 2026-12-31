package store

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAutoUpdateIntervalDefaultsAndClamp(t *testing.T) {
	if Default().Desired.AutoUpdateInterval != DefaultAutoUpdateInterval {
		t.Fatalf("默认间隔应为 %d，实际 %d", DefaultAutoUpdateInterval, Default().Desired.AutoUpdateInterval)
	}
	// Missing (0), too small, too large → the 24h default.
	for _, bad := range []int{0, 14, -5, 43201, 99999} {
		st := Default()
		st.Desired.AutoUpdateInterval = bad
		body, err := st.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		back, err := Unmarshal(body)
		if err != nil {
			t.Fatalf("值 %d 归一化后应可加载: %v", bad, err)
		}
		if back.Desired.AutoUpdateInterval != DefaultAutoUpdateInterval {
			t.Errorf("值 %d 应回退到 %d，实际 %d", bad, DefaultAutoUpdateInterval, back.Desired.AutoUpdateInterval)
		}
	}
	// Valid values survive a round trip.
	for _, good := range []int{15, 60, 720, 1440, 43200} {
		path := filepath.Join(t.TempDir(), "state.json")
		st := Default()
		st.Desired.AutoUpdateInterval = good
		if _, err := Save(path, st); err != nil {
			t.Fatal(err)
		}
		back, err := Load(path)
		if err != nil {
			t.Fatalf("值 %d 应可加载: %v", good, err)
		}
		if back.Desired.AutoUpdateInterval != good {
			t.Errorf("值 %d 往返丢失: %d", good, back.Desired.AutoUpdateInterval)
		}
	}
}

// A state.json written by v0.2.1/rc5 has no auto_update_interval field. Its
// digest was computed over a payload without that field, so the field must be
// omitted when zero (omitempty); otherwise the old file would fail verification.
func TestOldStateWithoutIntervalStillLoads(t *testing.T) {
	old := Default()
	old.Desired.AutoUpdateInterval = 0 // 旧版本文件里没有这个字段
	body, err := old.payload()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), "auto_update_interval") {
		t.Fatalf("前置条件失败：零值不应出现在 payload 中: %s", body)
	}
	old.Digest = digestOf(body)
	data, err := json.MarshalIndent(old, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(path, append(data, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := Load(path)
	if err != nil {
		t.Fatalf("旧版 state.json 必须通过校验: %v", err)
	}
	if st.Desired.AutoUpdateInterval != DefaultAutoUpdateInterval {
		t.Fatalf("旧版文件加载后应回填 %d，实际 %d", DefaultAutoUpdateInterval, st.Desired.AutoUpdateInterval)
	}
	// Saving it back writes the field and a fresh digest that still loads.
	if _, err := Save(path, st); err != nil {
		t.Fatal(err)
	}
	back, err := Load(path)
	if err != nil || back.Desired.AutoUpdateInterval != DefaultAutoUpdateInterval {
		t.Fatalf("回写后加载异常: %v %+v", err, back.Desired)
	}
}
