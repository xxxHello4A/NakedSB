package main

import (
	"bytes"
	"context"
	"errors"
	"nakedsb.local/manager/internal/config"
	"nakedsb.local/manager/internal/store"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func edgeRequest(t *testing.T, d *daemon, v string, args ...string) *Response {
	t.Helper()
	ch := make(chan *Response, 1)
	d.dispatch(&req{req: Request{Verb: v, Args: args}, reply: ch})
	deadline := time.After(5 * time.Second)
	for {
		select {
		case r := <-ch:
			return r
		case op := <-d.opCh:
			d.onOpDone(op)
		case <-deadline:
			t.Fatal("没有收到回复: " + v)
		}
	}
}
func edgeRead(t *testing.T, p string) []byte {
	t.Helper()
	b, e := os.ReadFile(p)
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func TestExtraPanel(t *testing.T) {
	p, d, dp := runningDaemon(t, "all")
	writePanelUI(t, p)
	body := strings.Replace(testConfig, `"level": "info"`, `"level": "warn"`, 1)
	done := startVerifyWindow(t, p, d, body)
	g := d.liveGen
	pid := d.sup.PID()
	effective := edgeRead(t, p.Effective)
	writes := dp.applyCount() + dp.removeCount()
	for _, arg := range [][]string{{"panel", "on"}, {"restart"}, {"rollback", "core"}, {"rollback", "config"}, {"start"}, {"recover"}, {"scope", "off"}, {"update"}, {"save-url", b64url("https://example.com/another")}} {
		r := edgeRequest(t, d, arg[0], arg[1:]...)
		if r.OK || r.Error == nil || !r.Error.Retryable || r.Error.Stage != "service.busy" {
			t.Fatalf("expected busy on %s: %+v", arg[0], r)
		}
	}
	if !edgeRequest(t, d, "logs").OK || !edgeRequest(t, d, "status", "--json").OK {
		t.Fatal("read denied")
	}
	d.finishPending()
	if r := waitReply(t, done); !r.OK {
		t.Fatalf("update: %+v", r.Error)
	}
	if d.liveGen != g || d.sup.PID() != pid || !d.sup.Running() || d.st.Desired.Panel || d.st.Desired.Scope != "all" || d.st.Network.State != "up" || dp.applyCount()+dp.removeCount() != writes || string(edgeRead(t, p.Config)) != body || !bytes.Equal(effective, edgeRead(t, p.Effective)) {
		t.Fatal("successful generation was modified")
	}
}
func TestStaleVerifyCannotRollBack(t *testing.T) {
	p, d, dp := runningDaemon(t, "all")
	g := d.liveGen
	pid := d.sup.PID()
	before := dp.removeCount()
	r := make(chan *Response, 1)
	d.pending = &pendingVerify{gen: g - 1, reply: r}
	d.finishPending()
	res := waitReply(t, r)
	if res.OK || res.Error == nil || res.Error.Stage != "config.stale" || d.liveGen != g || pid != d.sup.PID() || before != dp.removeCount() || string(edgeRead(t, p.Config)) != testConfig {
		t.Fatalf("stale verify touched live service: %+v", res)
	}
}
func TestExtraBlocked(t *testing.T) {
	p := testPaths(t)
	d := newTestDaemon(t, p, false)
	writeTestConfig(t, p)
	if e := config.SaveRemote(p, "https://example.com/config"); e != nil {
		t.Fatal(e)
	}
	d.st.Desired.AutoUpdate = true
	d.st.Desired.Running = true
	d.nextUpdateAt = time.Now().Add(-time.Minute)
	d.st.Retry.Core.NextAt = 1
	d.st.Retry.Network.NextAt = 1
	var n atomic.Int32
	d.fetch = func(context.Context, string, int64) ([]byte, error) { n.Add(1); return []byte(testConfig), nil }
	d.blocked = errors.New("unverified")
	d.onTimer()
	if d.updating || !d.nextDeadline().IsZero() || n.Load() != 0 {
		t.Fatal("blocked timer started work or stayed armed")
	}
	reply := make(chan *Response, 1)
	d.startUpdate("auto", reply)
	if d.updating || waitReply(t, reply).OK {
		t.Fatal("blocked entry allowed")
	}
	if d.st.Config.Generation != 0 || d.st.Config.LastError != nil || d.sup.Running() {
		t.Fatal("blocked state modified")
	}
}
func TestBlockedAfterDownload(t *testing.T) {
	for _, why := range []string{"blocked", "exiting", "disabled", "flag"} {
		t.Run(why, func(t *testing.T) {
			p := testPaths(t)
			d := newTestDaemon(t, p, false)
			writeTestConfig(t, p)
			config.SaveRemote(p, "https://example.com/config")
			d.fetch = func(context.Context, string, int64) ([]byte, error) {
				return []byte(strings.Replace(testConfig, "info", "warn", 1)), nil
			}
			reply := make(chan *Response, 1)
			d.startUpdate("update", reply)
			r := <-d.opCh
			if r.err != nil {
				t.Fatal(r.err)
			}
			switch why {
			case "blocked":
				d.blocked = errors.New("unverified")
			case "disabled":
				d.moduleDisabled = true
			case "flag":
				os.MkdirAll(p.ModuleDir, 0700)
				if err := os.WriteFile(p.ModuleDir+"/remove", nil, 0600); err != nil {
					t.Fatal(err)
				}
			case "exiting":
				d.exitAt = time.Now().Add(time.Second)
			}
			d.onOpDone(r)
			if res := waitReply(t, reply); res.OK || d.updating || d.st.Config.Generation != 0 || string(edgeRead(t, p.Config)) != testConfig || d.st.Config.LastError != nil {
				t.Fatalf("late result: %+v", res)
			}
			if _, e := os.Stat(p.ConfigBak); !os.IsNotExist(e) {
				t.Fatal("backup touched")
			}
		})
	}
}

func TestExtraDisk(t *testing.T) {
	p, d, dp := runningDaemon(t, "all")
	d.st.Desired.AutoUpdate = false
	d.st.Desired.Autostart = false
	d.st.Desired.UIScale = 100
	d.nextUpdateAt = time.Time{}
	if e := d.persist(); e != nil {
		t.Fatal(e)
	}
	before := snapshotState(d.st)
	saved := edgeRead(t, p.State)
	writes := dp.applyCount() + dp.removeCount()
	d.p.State = p.RunDir // rename to a directory fails even as root
	simulatePackages(t, map[int]string{0: listingUser0}, nil)
	for _, a := range [][]string{{"autostart", "on"}, {"auto-update", "on"}, {"auto-update-interval", "set", "90"}, {"ui-scale", "set", "105"}, {"scope-apps", b64url(`[{"package":"com.example.browser","uid":10121,"user":0}]`)}} {
		r := edgeRequest(t, d, a[0], a[1:]...)
		if r.OK || r.Error == nil || r.Error.Stage != "state.write" {
			t.Fatalf("%s reported success or wrong failure: %+v", a[0], r.Error)
		}
		if !reflect.DeepEqual(before, d.st) || !d.nextUpdateAt.IsZero() || !bytes.Equal(edgeRead(t, p.State), saved) || dp.applyCount()+dp.removeCount() != writes {
			t.Fatalf("leaked failed preference: %s", a[0])
		}
	}
	d.ensureMaps()
	pending := &asyncOp{token: 987654321, opID: "status", verb: "status", reply: make(chan *Response, 1)}
	d.ops[pending.token] = pending
	defer delete(d.ops, pending.token)
	r := d.cmdScope([]string{"off"})
	if !pending.cancelled {
		t.Fatal("scope off 持久化失败也必须取消在途只读请求")
	}
	select {
	case pr := <-pending.reply:
		if pr.OK || pr.Error == nil || !strings.Contains(pr.Error.Cause, "已取消") {
			t.Fatalf("在途只读请求应立即收到取消回复: %+v", pr.Error)
		}
	default:
		t.Fatal("在途只读请求未收到取消回复")
	}
	if r.OK || r.Error == nil || r.Error.Stage != "state.write" || d.st.Desired.Scope != "off" || d.st.Network.State != "down" || dp.removeCount() != 1 || dp.applyCount() != 1 || !d.sup.Running() {
		t.Fatalf("must report unsaved withdrawal: %+v, scope=%v, state=%v, removes=%d", r, d.st.Desired.Scope, d.st.Network.State, dp.removeCount())
	}
	if readState(t, p).Desired.Scope != "all" {
		t.Fatal("damaged original state")
	}
	d.p.State = p.State
	if !d.cmdUIScale([]string{"set", "110"}).OK {
		t.Fatal("write after recovery failed")
	}
	after := readState(t, p)
	if after.Desired.Autostart || after.Desired.AutoUpdate || after.Desired.Scope != "off" || after.Desired.UIScale != 110 || !reflect.DeepEqual(after.UIDEntries, []store.UIDEntry(nil)) {
		t.Fatalf("delayed setting: %+v", after.Desired)
	}
}
