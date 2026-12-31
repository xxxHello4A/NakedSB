// Source (remote link) accounting: saving a new link must invalidate every
// download that started against the previous one. Such a result was fetched
// from an address the user has already replaced and must never reach
// config.json, the backup, the error record or the update timestamps.
//
// The source carries a monotonic version (state.Config.SourceVersion; absent in
// older documents and therefore 0). A download records the version, the
// configuration generation it is based on and the link it fetched from; the
// commit path re-checks all three before it touches anything live. The link
// itself is only compared, never logged, replied or stored in the state
// document, so no credential can leak through this bookkeeping.
package main

import (
	"fmt"
	"os"

	"nakedsb.local/manager/internal/config"
	"nakedsb.local/manager/internal/store"
)

// sourceTicket is the snapshot taken when a download starts: the source version
// and the configuration generation it is based on, plus the link it fetched
// from (compared only, never rendered).
type sourceTicket struct {
	version    int64
	generation int64
	link       string
}

// newSourceTicket records the start snapshot of a download for state and link.
func newSourceTicket(state store.State, link string) sourceTicket {
	return sourceTicket{version: state.Config.SourceVersion, generation: state.Config.Generation, link: link}
}

// staleSourceReason reports why the snapshot no longer describes the source that
// is saved right now ("" when it is still current). The link appears in the
// comparison only, never in the returned text.
func staleSourceReason(t sourceTicket, state store.State, link string) string {
	switch {
	case t.link == "" || t.link != link:
		return "远程链接已变更"
	case t.version != state.Config.SourceVersion:
		return "远程链接已重新保存"
	case t.generation != state.Config.Generation:
		return "配置代次已变化"
	}
	return ""
}

// staleSourceReason is the same question against the daemon's live state (loop
// thread only, like every other read of d.st).
func (d *daemon) staleSourceReason(t sourceTicket) string {
	return staleSourceReason(t, d.st, config.Remote(d.p))
}

// cancelStaleUpdates answers the in-flight downloads whose snapshot is no longer
// current: the caller learns at once that its download was replaced by a newer
// source, and the late result can no longer commit anything. It returns how many
// operations were cancelled.
func (d *daemon) cancelStaleUpdates(reason string) int {
	d.ensureMaps()
	n := 0
	for _, op := range d.ops {
		if op.verb != "update" || op.cancelled || !op.sourceOK {
			continue
		}
		if d.staleSourceReason(op.source) == "" {
			continue
		}
		op.sourceOK = false
		op.cancelled = true
		if op.cancel != nil {
			op.cancel()
		}
		d.updating = false
		respond(op.reply, &Response{OK: false, OpID: op.opID, Error: &ErrorInfo{
			Stage: "config.source", Cause: "更新已作废：" + reason, Retryable: true, Hint: "重新执行 sb update"}})
		n++
	}
	return n
}

// restoreRemoteSource puts the previous remote link back after a save that
// could not be committed. Only the link file is touched; the state document was
// never written, so the pair stays consistent with what the user saw.
func restoreRemoteSource(p config.Paths, prev string) error {
	if prev == "" {
		if err := os.Remove(p.Remote); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	return store.WriteFileAtomic(p.Remote, []byte(prev), 0o600)
}

// sourceVersionLine renders the public part of the source bookkeeping. The
// version is a counter, never the link: no credential can reach the output.
func sourceVersionLine(version int64) string {
	return fmt.Sprintf("source.version=%d\n", version)
}
