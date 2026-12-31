package events

import (
	"encoding/binary"
	"errors"
	"io"
	"os"
	"sync"
	"syscall"
	"time"
)

// inotify constants (linux/inotify.h).
const (
	inAttrib     = 0x00000004
	inCloseWrite = 0x00000008
	inMovedFrom  = 0x00000040
	inMovedTo    = 0x00000080
	inCreate     = 0x00000100
	inDelete     = 0x00000200
	inDeleteSelf = 0x00000400
	inQOverflow  = 0x00004000
	inIgnored    = 0x00008000

	// Module directory flags that matter to the manager.
	moduleMask = inCreate | inDelete | inMovedTo | inMovedFrom | inCloseWrite | inAttrib | inDeleteSelf

	inNonBlock = syscall.IN_NONBLOCK
	inCloExec  = syscall.IN_CLOEXEC
)

// FsEvent kinds reported to the daemon. The kind always reflects the real flag
// file state observed after the notification, never the notification mask: a
// deleted `disable` file re-enables the module, it does not disable it.
const (
	FsDisable      = "module_disable"       // disable 文件存在：模块被禁用
	FsEnable       = "module_enable"        // disable 文件已删除：重新启用，不得停服
	FsRemove       = "module_remove"        // remove 文件存在：模块被卸载
	FsRemoveCancel = "module_remove_cancel" // remove 文件已删除：取消卸载
	FsUpdate       = "module_update"
)

// watchedFiles are the only entries the manager reacts to. The module
// directory's logs, cache and run subdirectories are deliberately not watched.
var watchedFiles = map[string]string{
	"disable": FsDisable,
	"remove":  FsRemove,
	"update":  FsUpdate,
}

// FsEvent is one module-directory notification.
type FsEvent struct {
	File string `json:"file"`
	Kind string `json:"kind"`
	// Exists is the observed state of the flag file after the notification.
	Exists bool `json:"exists"`
	// DirDeleted marks the module directory itself having been removed, which
	// cannot be resolved against the file system anymore.
	DirDeleted bool  `json:"dir_deleted,omitempty"`
	Overflow   bool  `json:"overflow,omitempty"`
	At         int64 `json:"at"`
}

// ResolveFsEvent turns one raw notification into the action that matches the
// real flag file state: exists reports whether a flag file is present right
// now. A create of `disable` that has already been removed again resolves to
// re-enable, and a delete of `disable` always resolves to re-enable.
func ResolveFsEvent(ev FsEvent, exists func(name string) bool) (FsEvent, bool) {
	if ev.Overflow {
		return ev, false
	}
	if ev.DirDeleted {
		ev.Kind = FsRemove
		ev.Exists = false
		return ev, true
	}
	switch ev.File {
	case "disable":
		ev.Exists = exists("disable")
		if ev.Exists {
			ev.Kind = FsDisable
		} else {
			ev.Kind = FsEnable
		}
		return ev, true
	case "remove":
		ev.Exists = exists("remove")
		if ev.Exists {
			ev.Kind = FsRemove
		} else {
			ev.Kind = FsRemoveCancel
		}
		return ev, true
	case "update":
		ev.Exists = exists("update")
		ev.Kind = FsUpdate
		return ev, true
	}
	return ev, false
}

// FsWatcher watches the module directory only.
type FsWatcher struct {
	file      *os.File
	wd        int32
	dir       string
	out       chan FsEvent
	done      chan struct{}
	closeOnce sync.Once

	// statFn reports whether a flag file exists (tests inject a fake).
	statFn func(path string) bool
}

// NewFSWatcher subscribes to the module directory.
func NewFSWatcher(dir string) (*FsWatcher, error) {
	fd, err := syscall.InotifyInit1(inNonBlock | inCloExec)
	if err != nil {
		return nil, err
	}
	w, err := syscall.InotifyAddWatch(fd, dir, moduleMask)
	if err != nil {
		syscall.Close(fd)
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "inotify:"+dir)
	if f == nil {
		syscall.Close(fd)
		return nil, errors.New("inotify wrap failed")
	}
	return &FsWatcher{
		file: f, wd: int32(w), dir: dir,
		out:    make(chan FsEvent, 4),
		done:   make(chan struct{}),
		statFn: func(p string) bool { _, err := os.Stat(p); return err == nil },
	}, nil
}

// Rebuild re-adds the watch after an overflow or IN_IGNORED.
func (w *FsWatcher) Rebuild() error {
	if w.file == nil {
		return errors.New("inotify 未初始化")
	}
	wd, err := syscall.InotifyAddWatch(int(w.file.Fd()), w.dir, moduleMask)
	if err != nil {
		return err
	}
	w.wd = int32(wd)
	return nil
}

// Dir returns the watched directory.
func (w *FsWatcher) Dir() string { return w.dir }

// Events returns the notification channel.
func (w *FsWatcher) Events() <-chan FsEvent { return w.out }

// Close stops the watcher and releases the descriptor.
func (w *FsWatcher) Close() error {
	w.closeOnce.Do(func() {
		close(w.done)
		if w.file != nil {
			_ = w.file.Close()
		}
	})
	return nil
}

// flagExists reports whether a module flag file is present right now.
func (w *FsWatcher) flagExists(name string) bool {
	if w.statFn == nil {
		return false
	}
	return w.statFn(w.dir + "/" + name)
}

// ParseFsBuffer decodes an inotify read buffer into module-relevant events.
// It is pure so tests can drive it without a real filesystem watch. The kinds
// it reports are raw; ResolveFsEvent turns them into the real action.
func ParseFsBuffer(buf []byte) (events []FsEvent, overflow bool) {
	off := 0
	for off+16 <= len(buf) {
		wd := int32(binary.LittleEndian.Uint32(buf[off : off+4]))
		mask := binary.LittleEndian.Uint32(buf[off+4 : off+8])
		l := int(binary.LittleEndian.Uint32(buf[off+12 : off+16]))
		if l < 0 || 16+l > len(buf)-off {
			break
		}
		name := string(buf[off+16 : off+16+l])
		name = trimNul(name)
		// inotify events are padded to 4-byte alignment.
		off += (16 + l + 3) &^ 3
		_ = wd
		if mask&inQOverflow != 0 || mask&inIgnored != 0 {
			overflow = true
			continue
		}
		if mask&inDeleteSelf != 0 {
			events = append(events, FsEvent{File: "remove", Kind: FsRemove, DirDeleted: true})
			continue
		}
		kind, ok := watchedFiles[name]
		if !ok {
			continue
		}
		events = append(events, FsEvent{File: name, Kind: kind})
	}
	return events, overflow
}

func trimNul(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] == 0 {
			return s[:i]
		}
	}
	return s
}

// send delivers a notification to the consumer. A full queue is never silent:
// the pending event is upgraded to an overflow signal so the consumer re-reads
// the module flag files instead of acting on a partial view.
func (w *FsWatcher) send(ev FsEvent) {
	select {
	case w.out <- ev:
		return
	default:
	}
	select {
	case old := <-w.out:
		old.Overflow = true
		old.At = ev.At
		old.File = ev.File
		old.Kind = ev.Kind
		old.Exists = ev.Exists
		select {
		case w.out <- old:
		default:
		}
	default:
		// The consumer drained the queue concurrently: deliver the event, and
		// if that fails as well the loss is still covered by an overflow flag.
		ev.Overflow = true
		select {
		case w.out <- ev:
		default:
		}
	}
}

// handleBuffer decodes one inotify read buffer, resolves every notification
// against the real flag files and signals an overflow whenever the kernel queue
// or our own channel could not carry everything.
func (w *FsWatcher) handleBuffer(buf []byte, now int64) {
	events, overflow := ParseFsBuffer(buf)
	if overflow {
		// Kernel queue overrun: re-add the watch and make the consumer re-read
		// every flag file, because the missed notifications are unknown.
		_ = w.Rebuild()
		w.send(FsEvent{Overflow: true, At: now})
	}
	for _, raw := range events {
		ev, ok := ResolveFsEvent(raw, w.flagExists)
		if !ok {
			continue
		}
		ev.At = now
		w.send(ev)
	}
}

// Run reads inotify notifications until Close.
func (w *FsWatcher) Run() {
	defer close(w.out)
	type readResult struct {
		buf []byte
		n   int
		err error
	}
	readCh := make(chan readResult, 2)
	go func() {
		for {
			buf := make([]byte, 4096)
			n, err := w.file.Read(buf)
			select {
			case readCh <- readResult{buf: buf, n: n, err: err}:
			case <-w.done:
				return
			}
			if err != nil {
				return
			}
		}
	}()
	for {
		select {
		case <-w.done:
			return
		case res := <-readCh:
			if res.err != nil {
				if errors.Is(res.err, os.ErrClosed) || errors.Is(res.err, io.EOF) {
					return
				}
				// A dead read side means the module flags can no longer be
				// observed: tell the consumer to re-read them once and stop.
				w.send(FsEvent{Overflow: true, At: time.Now().Unix()})
				return
			}
			w.handleBuffer(res.buf[:res.n], time.Now().Unix())
		}
	}
}
