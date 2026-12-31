package main

import (
	"errors"
	"os"
	"testing"

	"nakedsb.local/manager/internal/store"
)

func writeStateForBoot(t *testing.T, p string, st store.State) {
	t.Helper()
	data, err := st.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.WriteFileAtomic(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestBootIntentIsAuthoritative(t *testing.T) {
	td := t.TempDir()
	state := td + "/state.json"
	root := td + "/data"
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	// bootIntent only needs the state path; use a Paths whose State points here.
	p := testPaths(t)
	p.State = state

	desired := func(running, autostart bool) store.Desired {
		return store.Desired{Running: running, Scope: "off", Autostart: autostart, UIScale: 100}
	}

	// 1. No state: default intent (running=false) must skip boot.
	_ = os.Remove(state)
	if err := bootIntent(p); !errors.Is(err, errSkipBoot) {
		t.Fatalf("无 state 应跳过自动启动，实际 %v", err)
	}

	// 2. autostart=false → skip.
	st := store.Default()
	st.Desired = desired(false, false)
	writeStateForBoot(t, state, st)
	if err := bootIntent(p); !errors.Is(err, errSkipBoot) {
		t.Fatalf("autostart=false 应跳过，实际 %v", err)
	}

	// 3. running=false → skip.
	st.Desired = desired(false, true)
	writeStateForBoot(t, state, st)
	if err := bootIntent(p); !errors.Is(err, errSkipBoot) {
		t.Fatalf("running=false 应跳过，实际 %v", err)
	}

	// 4. Unsigned state (no digest) must fail closed, never authorise.
	if err := os.WriteFile(state, []byte(`{"schema":1,"desired":{"running":true,"scope":"off","autostart":true,"ui_scale":100}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := bootIntent(p); err == nil || errors.Is(err, errSkipBoot) {
		t.Fatalf("无校验和的状态必须 fail-closed，实际 %v", err)
	}

	// 5. Signed running+autostart → authorised.
	st.Desired = desired(true, true)
	writeStateForBoot(t, state, st)
	if err := bootIntent(p); err != nil {
		t.Fatalf("应授权自动启动，实际 %v", err)
	}
}
