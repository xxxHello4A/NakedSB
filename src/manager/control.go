package main

import (
	"context"
	"errors"

	"nakedsb.local/manager/internal/config"
	"nakedsb.local/manager/internal/netrules"
	"nakedsb.local/manager/internal/store"
)

var errSkipBoot = errors.New("未授权自动启动")

func bootIntent(p config.Paths) error {
	s, err := store.Load(p.State)
	if err != nil {
		return err
	}
	if s.Digest == "" || !s.Desired.Autostart || !s.Desired.Running {
		return errSkipBoot
	}
	return nil
}

// Publish only immutable views. A read client never owns or mutates a lease.
func (d *daemon) publish() { snap := d.readSnapshot(); d.view.Store(&snap) }
func (d *daemon) busyStatus(s *readSnapshot, stage string) *Response {
	doc := describe(d.p, s.st, s.coreRunning && d.sup.Running() && d.sup.PID() == s.corePID, s.corePID, &netrules.Status{State: "unknown", Problem: netrules.ProblemUnknown})
	doc.Health = "unknown"
	doc.Error = &ErrorInfo{Stage: "service.busy", Cause: stage, Hint: "操作完成后刷新核验；不要重复提交", Retryable: true}
	js, _ := marshalJSON(doc)
	return &Response{OK: true, JSON: js, Output: statusText(doc), Revision: s.st.Revision}
}

// Runs on the authenticated client goroutine. Concurrent queries are bounded;
// the single writer is never blocked by them. If a mutation races the query,
// discard its health verdict rather than publishing a stale green status.
func (d *daemon) readDirect(r Request) *Response {
	if r.Verb == "logs" {
		return d.cmdLogs(r.Args)
	}
	if !slowReadVerbs[r.Verb] {
		return nil
	}
	s := d.view.Load()
	if s == nil {
		return &Response{Error: &ErrorInfo{Stage: "ipc.init", Cause: "服务正在初始化", Retryable: true}}
	}
	epoch := d.activity.Load()
	if r.Verb == "status" && epoch%2 == 1 {
		return d.busyStatus(s, "正在核验或切换服务，当前接管状态待确认")
	}
	select {
	case d.readSlots <- struct{}{}:
		defer func() { <-d.readSlots }()
	default:
		return &Response{Error: &ErrorInfo{Stage: "ipc.read", Cause: "已有多项核验在进行", Retryable: true}}
	}
	ctx, cancel := context.WithTimeout(context.Background(), readOpTimeout)
	defer cancel()
	result := runReadOp(ctx, d.readEnv(), r.Verb, r.Args, *s)
	if r.Verb == "status" && (d.activity.Load() != epoch || d.view.Load() != s || d.sup.Running() != s.coreRunning) {
		return d.busyStatus(d.view.Load(), "核验期间状态发生变化")
	}
	return result
}
func (d *daemon) changing(fn func()) {
	d.activity.Add(1)
	defer func() { d.publish(); d.activity.Add(1) }()
	fn()
}
