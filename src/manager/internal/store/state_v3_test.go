package store

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

// exclude scope is a v0.3.0 intent: the UID list holds the excluded apps. The
// list is cleaned (positive, de-duplicated, sorted) like every other UID list.
func TestExcludeScopePersistsNormalizedUIDs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	st := Default()
	st.Desired.Scope = "exclude"
	st.Desired.UIDs = []int{10234, 10001, 10234, 0, -3}

	if _, err := Save(path, st); err != nil {
		t.Fatalf("Save: %v", err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if loaded.Desired.Scope != "exclude" {
		t.Fatalf("exclude 必须被接受，实际 %q", loaded.Desired.Scope)
	}
	if len(loaded.Desired.UIDs) != 2 || loaded.Desired.UIDs[0] != 10001 || loaded.Desired.UIDs[1] != 10234 {
		t.Fatalf("排除列表应去重排序: %v", loaded.Desired.UIDs)
	}
}

// An empty list never widens silently: uid collapses to off (unchanged from
// v0.2.x) while exclude collapses to all.
func TestEmptyScopeListsCollapse(t *testing.T) {
	cases := []struct {
		scope, want string
		uids        []int
	}{
		{"uid", "off", nil},
		{"exclude", "all", nil},
		{"exclude", "all", []int{0, -1}},
		{"off", "off", nil},
		{"all", "all", nil},
	}
	for _, tc := range cases {
		st := Default()
		st.Desired.Scope = tc.scope
		st.Desired.UIDs = tc.uids
		data, err := st.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		got, err := Unmarshal(data)
		if err != nil {
			t.Fatalf("%s/%v 无法解析: %v", tc.scope, tc.uids, err)
		}
		if got.Desired.Scope != tc.want {
			t.Errorf("%s/%v 应折叠为 %s，实际 %s", tc.scope, tc.uids, tc.want, got.Desired.Scope)
		}
		if len(got.Desired.UIDs) != 0 {
			t.Errorf("%s/%v 折叠后不应保留 UID 列表: %v", tc.scope, tc.uids, got.Desired.UIDs)
		}
	}
}

// tether is off by default and omitted from the document while false, so a
// v0.2.x digest keeps verifying byte for byte.
func TestTetherOmittedWhileFalseAndPersistsWhenOn(t *testing.T) {
	st := Default()
	data, err := st.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "tether") {
		t.Fatalf("默认状态不应写入 tether 字段: %s", data)
	}

	st.Desired.Tether = true
	on, err := st.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(on), `"tether": true`) && !strings.Contains(string(on), `"tether":true`) {
		t.Fatalf("开启后必须落盘: %s", on)
	}
	loaded, err := Unmarshal(on)
	if err != nil {
		t.Fatalf("含 tether 的状态无法解析: %v", err)
	}
	if !loaded.Desired.Tether {
		t.Fatal("tether 必须往返保持")
	}
}

// legacyState is the v0.2.7 document shape: no tether field, no exclude scope.
// Keeping it here lets the compatibility test prove that the v0.2.7 digest still
// verifies instead of trusting today's struct layout.
type legacyState struct {
	Schema       int         `json:"schema"`
	Revision     int64       `json:"revision"`
	Desired      legacyWant  `json:"desired"`
	Core         CoreInfo    `json:"core"`
	Config       ConfigInfo  `json:"config"`
	Network      NetworkInfo `json:"network"`
	Retry        Retry       `json:"retry"`
	Monitors     Monitors    `json:"monitors"`
	UIDEntries   []UIDEntry  `json:"uid_entries,omitempty"`
	LastVerified int64       `json:"last_verified"`
	Digest       string      `json:"digest,omitempty"`
}

type legacyWant struct {
	Mode               string `json:"mode,omitempty"`
	Running            bool   `json:"running"`
	Scope              string `json:"scope"`
	Autostart          bool   `json:"autostart"`
	AutoUpdate         bool   `json:"auto_update"`
	AutoUpdateInterval int    `json:"auto_update_interval,omitempty"`
	Panel              bool   `json:"panel"`
	UIScale            int    `json:"ui_scale"`
	UIDs               []int  `json:"uids,omitempty"`
}

// legacyPayload is the exact byte string a v0.2.7 manager digested for the
// document below (its struct had no digest-dependent field order change).
func legacyPayload(t *testing.T, s legacyState) []byte {
	t.Helper()
	s.Digest = ""
	body, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

// A v0.2.7 document (no tether field, digest computed without it) must still
// verify: the field is additive and omitted while false.
func TestLegacyDocumentWithoutTetherStillVerifies(t *testing.T) {
	old := legacyState{
		Schema: SchemaVersion, Revision: 4,
		Desired: legacyWant{Mode: "hybrid", Running: true, Scope: "uid", Autostart: true,
			AutoUpdateInterval: DefaultAutoUpdateInterval, UIScale: 100, UIDs: []int{10001}},
		Config:       ConfigInfo{SourceSaved: true, Generation: 2, UpdatedAt: 1700000000},
		Network:      NetworkInfo{State: "up", V4: true, UpdatedAt: 1700000000},
		Monitors:     Monitors{Netlink: "up", Inotify: "up", Supervisor: true},
		LastVerified: 1700000000,
	}
	// The current payload for a tether-off document must be byte-identical to
	// the v0.2.7 payload, otherwise every existing digest would fail.
	oldBody := legacyPayload(t, old)
	cur := State{Schema: old.Schema, Revision: old.Revision,
		Desired: Desired{Mode: "hybrid", Running: true, Scope: "uid", Autostart: true,
			AutoUpdateInterval: DefaultAutoUpdateInterval, UIScale: 100, UIDs: []int{10001}},
		Core: old.Core, Config: old.Config, Network: old.Network, Retry: old.Retry,
		Monitors: old.Monitors, UIDEntries: old.UIDEntries, LastVerified: old.LastVerified}
	curBody, err := cur.payload()
	if err != nil {
		t.Fatal(err)
	}
	if string(curBody) != string(oldBody) {
		t.Fatalf("tether=false 的载荷必须与 v0.2.7 逐字节一致:\n旧 %s\n新 %s", oldBody, curBody)
	}
	sum := sha256.Sum256(oldBody)
	old.Digest = hex.EncodeToString(sum[:])
	doc, err := json.Marshal(old)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Unmarshal(doc)
	if err != nil {
		t.Fatalf("旧状态必须继续通过校验: %v", err)
	}
	if got.Desired.Scope != "uid" || len(got.Desired.UIDs) != 1 || got.Desired.Tether {
		t.Fatalf("旧状态字段解析不符: %+v", got.Desired)
	}
	if got.Revision != 4 || got.Config.SourceVersion != 0 {
		t.Fatalf("旧状态保留字段不符: rev=%d srcver=%d", got.Revision, got.Config.SourceVersion)
	}
	// Saving the loaded document keeps the old intent intact.
	saved, err := Save(filepath.Join(t.TempDir(), "state.json"), got)
	if err != nil {
		t.Fatalf("保存迁移后的状态失败: %v", err)
	}
	if saved.Desired.Scope != "uid" || len(saved.Desired.UIDs) != 1 {
		t.Fatalf("迁移不得改写意图: %+v", saved.Desired)
	}
}
