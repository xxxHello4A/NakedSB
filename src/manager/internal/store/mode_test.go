package store

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestModeUpgrade023(t *testing.T) {
	old := Default()
	old.Desired.Mode = ""
	old.Desired.Autostart = true
	old.Desired.Scope = "all"
	old.Desired.Running = true
	body, _ := old.payload()
	if strings.Contains(string(body), `"mode"`) {
		t.Fatal("legacy payload changed")
	}
	old.Digest = digestOf(body)
	raw, _ := json.Marshal(old)
	loaded, e := Unmarshal(raw)
	if e != nil || loaded.Desired.Mode != "tproxy" || !loaded.Desired.Autostart || !loaded.Desired.Running || loaded.Desired.Scope != "all" {
		t.Fatalf("legacy: %+v %v", loaded, e)
	}
	newBytes, _ := loaded.Marshal()
	loaded, e = Unmarshal(newBytes)
	if e != nil || loaded.Desired.Mode != "tproxy" {
		t.Fatal("roundtrip")
	}
	if _, e = Unmarshal([]byte(strings.Replace(string(newBytes), `"tproxy"`, `"hybrid"`, 1))); e == nil {
		t.Fatal("tamper")
	}
}
