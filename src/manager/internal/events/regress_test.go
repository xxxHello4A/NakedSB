package events

import (
	"encoding/binary"
	"os"
	"syscall"
	"testing"
	"time"
)

// scriptedReader feeds a fixed sequence of read outcomes to the watcher and
// blocks afterwards, standing in for the netlink socket.
type scriptedReader struct {
	steps chan struct {
		buf []byte
		err error
	}
	closed chan struct{}
}

func newScriptedReader() *scriptedReader {
	return &scriptedReader{
		steps: make(chan struct {
			buf []byte
			err error
		}, 16),
		closed: make(chan struct{}),
	}
}

func (s *scriptedReader) push(buf []byte, err error) {
	s.steps <- struct {
		buf []byte
		err error
	}{buf: buf, err: err}
}

func (s *scriptedReader) read(_ *os.File, buf []byte) (int, error) {
	select {
	case st := <-s.steps:
		if st.err != nil {
			return 0, st.err
		}
		return copy(buf, st.buf), nil
	case <-s.closed:
		return 0, os.ErrClosed
	}
}

// newTestWatcher builds a watcher around the injected reader/reopener so the
// rebuild policy can be exercised without a real netlink socket.
func newTestWatcher(t *testing.T, r *scriptedReader, reopen func() (*os.File, error)) *Watcher {
	t.Helper()
	w := &Watcher{
		out:          make(chan Event, 8),
		filter:       OwnedResources(),
		debounce:     time.Millisecond,
		maxDelay:     5 * time.Millisecond,
		done:         make(chan struct{}),
		readFn:       r.read,
		reopenFn:     reopen,
		rebuildDelay: 5 * time.Millisecond,
		maxRebuild:   MaxRebuildAttempts,
	}
	w.status = WatcherStatus{State: StateUp, At: time.Now().Unix()}
	return w
}

func waitEvent(t *testing.T, w *Watcher) Event {
	t.Helper()
	select {
	case ev := <-w.Events():
		return ev
	case <-time.After(2 * time.Second):
		t.Fatal("未收到事件")
		return Event{}
	}
}

func waitStatus(t *testing.T, w *Watcher, want string, rebuild bool) WatcherStatus {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		st := w.Status()
		if st.State == want && st.Rebuild == rebuild {
			return st
		}
		if time.Now().After(deadline) {
			t.Fatalf("状态未达到 %s/rebuild=%t: %+v", want, rebuild, st)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// linkMsg builds one rtnl link change message that is relevant to the manager.
func linkMsg() []byte {
	body := make([]byte, 16)
	binary.LittleEndian.PutUint32(body[8:12], iffUp)
	binary.LittleEndian.PutUint32(body[12:16], iffUp)
	return nlMsg(rtmNewLink, body)
}

// Item 8: a read error must not silently kill the watcher. It has to signal a
// full verification, expose the failed/rebuild state, rebuild on the fixed
// deadline and verify immediately once the rebuild succeeds.
func TestNetlinkReadErrorTriggersRebuild(t *testing.T) {
	r := newScriptedReader()
	reopenCalls := 0
	reopens := make(chan struct{}, 8)
	w := newTestWatcher(t, r, func() (*os.File, error) {
		reopenCalls++
		reopens <- struct{}{}
		if reopenCalls == 1 {
			return nil, syscall.ENOMEM // first rebuild attempt fails
		}
		return nil, nil // second attempt succeeds
	})
	go w.Run()
	defer func() {
		w.Close()
		close(r.closed)
	}()

	// One healthy message first: proves the reader works before the failure.
	r.push(linkMsg(), nil)
	ev := waitEvent(t, w)
	if ev.Overflow || ev.State != StateUp || len(ev.Kinds) == 0 {
		t.Fatalf("正常事件不符: %+v", ev)
	}

	// Now the read side dies.
	r.push(nil, syscall.EIO)
	ev = waitEvent(t, w)
	if !ev.Overflow {
		t.Fatalf("读取异常必须请求一次完整核对: %+v", ev)
	}
	if ev.State != StateFailed || ev.Err == "" {
		t.Fatalf("读取异常必须带失败状态与原因: %+v", ev)
	}
	st := w.Status()
	if st.State != StateFailed || !st.Rebuild || !st.Verify || st.Err == "" {
		t.Fatalf("读取异常后的状态不符: %+v", st)
	}
	if !w.NeedRebuild() {
		t.Fatal("NeedRebuild 应为 true")
	}

	// The first rebuild attempt fails, the second succeeds.
	st = waitStatus(t, w, StateUp, false)
	if st.Attempts != 2 || reopenCalls != 2 {
		t.Fatalf("重试次数不符: attempts=%d reopen=%d", st.Attempts, reopenCalls)
	}
	if !st.Verify {
		t.Fatal("重建成功后必须要求立即核对")
	}
	ev = waitEvent(t, w)
	if !ev.Overflow || ev.State != StateUp {
		t.Fatalf("重建成功后必须立即触发核对: %+v", ev)
	}
	// The rebuilt subscription works again.
	r.push(linkMsg(), nil)
	ev = waitEvent(t, w)
	if ev.Overflow || ev.State != StateUp || len(ev.Kinds) == 0 {
		t.Fatalf("重建后的事件不符: %+v", ev)
	}
	w.MarkVerified()
	if st := w.Status(); st.Verify || st.State != StateUp {
		t.Fatalf("核对后应回到 up: %+v", st)
	}
}

// The rebuild policy is bounded: fixed deadline, at most MaxRebuildAttempts
// attempts, then failed for good with no polling fallback.
func TestNetlinkRebuildGivesUpAfterThreeAttempts(t *testing.T) {
	if MaxRebuildAttempts != 3 {
		t.Fatalf("重建次数上限应为 3，实际 %d", MaxRebuildAttempts)
	}
	if RebuildDeadline != 10*time.Second {
		t.Fatalf("重建截止时间应为 10s，实际 %v", RebuildDeadline)
	}
	r := newScriptedReader()
	reopenCalls := 0
	w := newTestWatcher(t, r, func() (*os.File, error) {
		reopenCalls++
		return nil, syscall.ENODEV
	})
	go w.Run()
	defer w.Close()
	r.push(nil, syscall.EIO)
	// First signal: full verification request.
	ev := waitEvent(t, w)
	if !ev.Overflow || ev.State != StateFailed {
		t.Fatalf("应请求核对并标记失败: %+v", ev)
	}
	st := waitStatus(t, w, StateFailed, false)
	if st.Attempts != MaxRebuildAttempts {
		t.Fatalf("应尝试 %d 次，实际 %d", MaxRebuildAttempts, st.Attempts)
	}
	if !st.Verify {
		t.Fatal("放弃重建后仍应要求核对（显示降级）")
	}
	// No further attempts happen: no polling, no periodic retry.
	time.Sleep(40 * time.Millisecond)
	if reopenCalls != MaxRebuildAttempts {
		t.Fatalf("放弃后不得继续重试: reopen=%d", reopenCalls)
	}
	if !w.isClosed() {
		// Run returned; a second Close must be harmless.
		w.Close()
	}
}

// ENOBUFS / OVERRUN are explicit signals: one full verification request plus a
// limited state, never a silent drop.
func TestNetlinkOverflowSignalsLimited(t *testing.T) {
	r := newScriptedReader()
	w := newTestWatcher(t, r, func() (*os.File, error) { return nil, nil })
	go w.Run()
	defer w.Close()

	r.push(nlMsg(nlmsgOverrun, nil), nil)
	ev := waitEvent(t, w)
	if !ev.Overflow {
		t.Fatalf("OVERRUN 必须请求完整核对: %+v", ev)
	}
	if ev.State != StateLimited {
		t.Fatalf("溢出后状态应为 limited: %+v", ev)
	}
	st := w.Status()
	if st.Overflows != 1 || !st.Verify || st.State != StateLimited || st.Rebuild {
		t.Fatalf("溢出状态不符: %+v", st)
	}
	// A second overflow increments the counter, still one signal per drain.
	r.push(nlMsg(nlmsgError, u32(^uint32(enoBufs-1))), nil)
	ev = waitEvent(t, w)
	if !ev.Overflow || w.Status().Overflows != 2 {
		t.Fatalf("ENOBUFS 状态不符: %+v %+v", ev, w.Status())
	}
	w.MarkVerified()
	if st := w.Status(); st.State != StateUp || st.Verify {
		t.Fatalf("核对后应回到 up: %+v", st)
	}
}

func fsBuf(mask uint32, name string) []byte {
	return fsEvent(mask, name)
}

// Item 9: an inotify notification is resolved against the real flag file state.
// Deleting `disable` re-enables the module; it never disables or stops it.
func TestInotifyDistinguishesDeleteReEnable(t *testing.T) {
	// disable created -> disabled
	ev, ok := ResolveFsEvent(FsEvent{File: "disable", Kind: FsDisable}, func(string) bool { return true })
	if !ok || ev.Kind != FsDisable || !ev.Exists {
		t.Fatalf("disable 存在应为 module_disable: %+v", ev)
	}
	// disable deleted -> re-enabled, never "module_disable"
	ev, ok = ResolveFsEvent(FsEvent{File: "disable", Kind: FsDisable}, func(string) bool { return false })
	if !ok || ev.Kind != FsEnable || ev.Exists {
		t.Fatalf("删除 disable 必须判定为重新启用: %+v", ev)
	}
	// A create notification for a file that is already gone resolves the same way.
	ev, ok = ResolveFsEvent(FsEvent{File: "disable", Kind: FsDisable}, func(string) bool { return false })
	if !ok || ev.Kind == FsDisable {
		t.Fatalf("竞态下的 create 也不得判为禁用: %+v", ev)
	}
	// remove file present / removed
	ev, ok = ResolveFsEvent(FsEvent{File: "remove", Kind: FsRemove}, func(string) bool { return true })
	if !ok || ev.Kind != FsRemove || !ev.Exists {
		t.Fatalf("remove 存在应为 module_remove: %+v", ev)
	}
	ev, ok = ResolveFsEvent(FsEvent{File: "remove", Kind: FsRemove}, func(string) bool { return false })
	if !ok || ev.Kind != FsRemoveCancel || ev.Exists {
		t.Fatalf("remove 被删除应取消卸载: %+v", ev)
	}
	// update is reported as is, with the observed state
	ev, ok = ResolveFsEvent(FsEvent{File: "update", Kind: FsUpdate}, func(string) bool { return false })
	if !ok || ev.Kind != FsUpdate {
		t.Fatalf("update 事件不符: %+v", ev)
	}
	// A directory deletion keeps its meaning instead of being resolved to
	// "cancelled", because the flag files cannot be read anymore.
	ev, ok = ResolveFsEvent(FsEvent{File: "remove", Kind: FsRemove, DirDeleted: true}, func(string) bool { return false })
	if !ok || ev.Kind != FsRemove {
		t.Fatalf("目录删除必须保持 module_remove: %+v", ev)
	}
	// Overflow notifications carry no action.
	if _, ok := ResolveFsEvent(FsEvent{Overflow: true}, func(string) bool { return true }); ok {
		t.Fatal("溢出事件不应解析为动作")
	}

	// Through the watcher: a delete of `disable` with the file gone emits
	// module_enable, and the watcher stats the real file.
	var buf []byte
	buf = append(buf, fsBuf(inDelete, "disable")...)
	buf = append(buf, fsBuf(inCreate, "remove")...)
	w := &FsWatcher{
		dir:    "/data/adb/modules/NakedSB",
		out:    make(chan FsEvent, 8),
		done:   make(chan struct{}),
		statFn: func(p string) bool { return p == "/data/adb/modules/NakedSB/remove" },
	}
	w.handleBuffer(buf, 123)
	if len(w.out) != 2 {
		t.Fatalf("应产生两个事件，实际 %d", len(w.out))
	}
	first := <-w.out
	second := <-w.out
	if first.Kind != FsEnable || first.File != "disable" || first.Exists {
		t.Fatalf("删除 disable 必须上报重新启用: %+v", first)
	}
	if second.Kind != FsRemove || !second.Exists {
		t.Fatalf("remove 文件存在应上报卸载: %+v", second)
	}
	if first.At != 123 || second.At != 123 {
		t.Fatalf("时间戳未填充: %+v %+v", first, second)
	}
}

// Item 10: a full inotify queue is never silent - an overflow signal reaches
// the consumer so it re-reads the flag files.
func TestFsEventOverflowSignals(t *testing.T) {
	// Pure decode of the kernel overrun flag.
	if _, overflow := ParseFsBuffer(fsEvent(inQOverflow, "")); !overflow {
		t.Fatal("IN_Q_OVERFLOW 必须被识别")
	}

	// A full channel degrades to an overflow signal instead of dropping.
	w := &FsWatcher{out: make(chan FsEvent, 1), done: make(chan struct{})}
	w.send(FsEvent{File: "update", Kind: FsUpdate, At: 1})
	w.send(FsEvent{File: "update", Kind: FsUpdate, At: 2})
	if len(w.out) != 1 {
		t.Fatalf("队列应保持在上限: %d", len(w.out))
	}
	ev := <-w.out
	if !ev.Overflow {
		t.Fatalf("队列满必须上报溢出信号: %+v", ev)
	}

	// A kernel queue overrun is reported as one overflow signal, and the
	// following events still arrive resolved.
	w2 := &FsWatcher{
		dir:    "/data/adb/modules/NakedSB",
		out:    make(chan FsEvent, 1),
		done:   make(chan struct{}),
		statFn: func(p string) bool { return false },
	}
	var buf []byte
	buf = append(buf, fsBuf(inQOverflow, "")...)
	w2.handleBuffer(buf, 5)
	if len(w2.out) != 1 {
		t.Fatal("溢出未上报")
	}
	ov := <-w2.out
	if !ov.Overflow || ov.At != 5 {
		t.Fatalf("溢出信号不符: %+v", ov)
	}

	// More events than the channel can hold: the consumer must still be told
	// to re-read the flags.
	w3 := &FsWatcher{
		dir:    "/data/adb/modules/NakedSB",
		out:    make(chan FsEvent, 1),
		done:   make(chan struct{}),
		statFn: func(p string) bool { return true },
	}
	var flood []byte
	flood = append(flood, fsBuf(inCreate, "disable")...)
	flood = append(flood, fsBuf(inCreate, "update")...)
	flood = append(flood, fsBuf(inDelete, "remove")...)
	w3.handleBuffer(flood, 7)
	pending := <-w3.out
	if !pending.Overflow && len(w3.out) > 0 {
		pending = <-w3.out
	}
	if !pending.Overflow {
		t.Fatalf("队列满时必须有一个可读的溢出信号: %+v", pending)
	}
}
