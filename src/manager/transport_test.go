package main

import (
	"context"
	"nakedsb.local/manager/internal/store"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestModeRequiresStoppedAndClean(t *testing.T) {
	p := testPaths(t)
	if err := p.EnsureDirs(); err != nil {
		t.Fatal(err)
	}
	s, _ := store.Load(p.State)
	if s.Desired.Mode != "hybrid" || s.Desired.Running || s.Desired.Scope != "off" {
		t.Fatal(s)
	}
	if r := offlineMode(p, []string{"tproxy"}); !r.OK {
		t.Fatal(r.Error)
	}
	s, _ = store.Load(p.State)
	if s.Desired.Mode != "tproxy" {
		t.Fatal("not persisted")
	}
	s.Desired.Running = true
	if _, err := store.Save(p.State, s); err != nil {
		t.Fatal(err)
	}
	if offlineMode(p, []string{"hybrid"}).OK {
		t.Fatal("accepted in use")
	}
	s.Desired.Running = false
	_, _ = store.Save(p.State, s)
	if err := os.WriteFile(p.Lease, []byte("partial"), 0600); err != nil {
		t.Fatal(err)
	}
	if offlineMode(p, []string{"hybrid"}).OK {
		t.Fatal("ignored lease")
	}
	if err := os.Remove(p.Lease); err != nil {
		t.Fatal(err)
	}
	lock, err := store.AcquireLock(p.Lock)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Release()
	if offlineMode(p, []string{"hybrid"}).OK {
		t.Fatal("second writer")
	}
}
func TestAcceptedTCPMustBelongToCore(t *testing.T) {
	p := testPaths(t)
	c := store.CoreInfo{PID: 345, StartTicks: 987}
	fd := filepath.Join(p.ProcDir, "345/fd")
	if err := os.MkdirAll(fd, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(p.ProcDir, "net"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(p.ProcDir, "345/stat"), []byte("345 (unit test) S "+strings.Repeat("0 ", 18)+"987 0"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("socket:[555]", filepath.Join(fd, "12")); err != nil {
		t.Fatal(err)
	}
	src := &net.TCPAddr{IP: net.ParseIP("10.0.0.2"), Port: 40000}
	for _, tc := range []struct {
		server, state, ino string
		hyb, ok            bool
	}{
		{"0100007F:1ED4", "01", "555", true, true}, {"010200C0:01BB", "01", "555", false, true},
		{"0100007F:1ED4", "01", "556", true, false}, {"0100007F:1ED4", "0A", "555", true, false},
		{"0100007F:1ED4", "01", "555", false, false}, {"010200C0:01BB", "01", "555", true, false}} {
		line := "0: " + tc.server + " 0200000A:9C40 " + tc.state + " 0 0 0 0 0 " + tc.ino + "\n"
		if err := os.WriteFile(filepath.Join(p.ProcDir, "net/tcp"), []byte(line), 0600); err != nil {
			t.Fatal(err)
		}
		if got := acceptedByCore(p, c, src, tc.hyb); got != tc.ok {
			t.Errorf("%+v: %v", tc, got)
		}
		wrong := c
		wrong.StartTicks++
		if acceptedByCore(p, wrong, src, tc.hyb) {
			t.Fatal("reused PID")
		}
	}
	if ok, _ := probeTransparentTCP(context.Background(), p, store.Default(), newFakeDataPlane()); ok {
		t.Fatal("sandbox probe claimed success")
	}
}
