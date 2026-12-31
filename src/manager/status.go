package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"nakedsb.local/manager/internal/config"
	"nakedsb.local/manager/internal/core"
	"nakedsb.local/manager/internal/netrules"
	"nakedsb.local/manager/internal/store"
)

// StatusDoc is the `sb status --json` document. desired and actual are strictly
// separated: a failed takeover never rewrites the user's intent.
type StatusDoc struct {
	Desired      DesiredDoc       `json:"desired"`
	Actual       ActualDoc        `json:"actual"`
	Core         CoreDoc          `json:"core"`
	Scope        string           `json:"scope"`
	LastVerified int64            `json:"last_verified"`
	Health       string           `json:"health"`
	Error        *ErrorInfo       `json:"error"`
	Revision     int64            `json:"revision"`
	Retry        RetryDoc         `json:"retry"`
	Monitors     store.Monitors   `json:"monitors"`
	Network      *netrules.Status `json:"network_detail,omitempty"`
	Config       ConfigDoc        `json:"config"`
}

// DesiredDoc mirrors the user intent. UIDs holds the taken-over apps in uid
// scope and the excluded apps in exclude scope.
type DesiredDoc struct {
	Mode               string `json:"mode"`
	Running            bool   `json:"running"`
	Scope              string `json:"scope"`
	UIDs               []int  `json:"uids,omitempty"`
	Autostart          bool   `json:"autostart"`
	AutoUpdate         bool   `json:"auto_update"`
	AutoUpdateInterval int    `json:"auto_update_interval"`
	Panel              bool   `json:"panel"`
	UIScale            int    `json:"ui_scale"`
	Tether             bool   `json:"tether"`
}

// ActualDoc is the verified observed state.
type ActualDoc struct {
	Core    string `json:"core"`
	Network string `json:"network"`
	Panel   bool   `json:"panel"`
	// Tether is the share takeover actually recorded on the lease, never the
	// desired switch.
	Tether    bool         `json:"tether"`
	Listeners ListenersDoc `json:"listeners"`
	Detail    []string     `json:"detail,omitempty"`
}

// ListenersDoc reports the four transparent listener sockets.
type ListenersDoc struct {
	TCP4 bool `json:"tcp4"`
	UDP4 bool `json:"udp4"`
	TCP6 bool `json:"tcp6"`
	UDP6 bool `json:"udp6"`
}

// CoreDoc describes the core process and the loaded binary.
type CoreDoc struct {
	Version    string `json:"version"`
	PID        int    `json:"pid"`
	LoadedPath string `json:"loaded_path"`
	Generation int64  `json:"generation"`
}

// RetryDoc reports both independent retry budgets.
type RetryDoc struct {
	Core    store.RetryBudget `json:"core"`
	Network store.RetryBudget `json:"network"`
}

// ConfigDoc reports applied configuration state.
type ConfigDoc struct {
	SourceSaved bool    `json:"source_saved"`
	Generation  int64   `json:"generation"`
	UpdatedAt   int64   `json:"updated_at"`
	LastError   *string `json:"last_error"`
	Remote      string  `json:"remote"`
}

// describe builds the status document from the state and live observations.
func describe(p config.Paths, st store.State, coreRunning bool, corePID int, nr *netrules.Status) StatusDoc {
	doc := StatusDoc{
		Desired: DesiredDoc{
			Mode: st.Desired.Mode, Running: st.Desired.Running,
			Scope:              st.Desired.Scope,
			UIDs:               st.Desired.UIDs,
			Autostart:          st.Desired.Autostart,
			AutoUpdate:         st.Desired.AutoUpdate,
			AutoUpdateInterval: st.Desired.AutoUpdateInterval,
			Panel:              st.Desired.Panel,
			UIScale:            st.Desired.UIScale,
			Tether:             st.Desired.Tether,
		},
		Scope:        st.Desired.Scope,
		LastVerified: st.LastVerified,
		Revision:     st.Revision,
		Monitors:     st.Monitors,
		Retry:        RetryDoc{Core: st.Retry.Core, Network: st.Retry.Network},
		Core: CoreDoc{
			Version:    st.Core.Version,
			LoadedPath: p.Effective,
			Generation: st.Core.Generation,
		},
		Config: ConfigDoc{
			SourceSaved: st.Config.SourceSaved,
			Generation:  st.Config.Generation,
			UpdatedAt:   st.Config.UpdatedAt,
			LastError:   st.Config.LastError,
			Remote:      config.RedactURL(config.Remote(p)),
		},
		Actual:  ActualDoc{Core: "stopped", Network: "down"},
		Network: nr,
	}
	if coreRunning {
		doc.Actual.Core = "running"
		doc.Core.PID = corePID
		// Panel is a real, verified listener: the 127.0.0.1:9090 socket must
		// belong to this core process (start time + fd inode). A false here is
		// honest "not serving", never inferred from the desired switch.
		doc.Actual.Panel = panelOwned(p, st.Core)
	}
	if nr != nil {
		doc.Actual.Network = nr.State
		doc.Actual.Tether = nr.Tether
		doc.Actual.Detail = nr.Detail
		doc.Actual.Listeners = ListenersDoc{
			TCP4: nr.V4.Listener.TCP,
			UDP4: nr.V4.Listener.UDP,
			TCP6: nr.V6.Listener.TCP,
			UDP6: nr.V6.Listener.UDP,
		}
	} else {
		doc.Actual.Network = "unknown"
		doc.Actual.Detail = append(doc.Actual.Detail, "网络状态查询失败")
	}
	doc.Health, doc.Error = computeHealth(st, coreRunning, nr)
	return doc
}

// computeHealth maps the observation to the documented health enum:
// ok | core_only | degraded | unknown | stopped.
func computeHealth(st store.State, coreRunning bool, nr *netrules.Status) (string, *ErrorInfo) {
	if !st.Desired.Running {
		if coreRunning || (nr != nil && nr.State != "down" && nr.State != "unknown") {
			return "degraded", &ErrorInfo{Stage: "network.residue", Cause: "服务已要求停止，但仍有进程或接管残留", Hint: "执行 sb stop 后复查"}
		}
		return "stopped", nil
	}
	if nr == nil {
		return "unknown", &ErrorInfo{Stage: "status", Cause: "网络状态查询失败", Retryable: true, Hint: "执行 sb doctor"}
	}
	if nr.State == "unknown" || nr.Problem == netrules.ProblemUnknown {
		return "unknown", &ErrorInfo{Stage: "status", Cause: "网络状态未知，无法确认接管", Retryable: true, Hint: "执行 sb doctor 查看具体对象", Detail: nr.Detail}
	}
	if !coreRunning {
		e := &ErrorInfo{Stage: "core", Cause: "核心未运行", Retryable: true, Hint: "执行 sb start 或 sb recover"}
		if st.Retry.Core.Reason != nil && *st.Retry.Core.Reason != "" {
			e.Cause = "核心未运行: " + *st.Retry.Core.Reason
		}
		if st.Retry.Core.Attempts >= len(coreBackoff) {
			e.Retryable = false
			e.Hint = "重试预算已用尽，处理原因后执行 sb recover"
		}
		return "degraded", e
	}
	if st.Desired.Scope == "off" || st.Desired.Scope == "" {
		if nr.State == "down" {
			return "core_only", nil
		}
		return "degraded", &ErrorInfo{Stage: "network", Cause: "期望关闭接管但仍存在接管对象", Retryable: true, Hint: "执行 sb scope off 或 sb recover", Detail: nr.Detail}
	}
	if nr.State == "up" && scopeMatches(nr.Scope, st.Desired) {
		return "ok", nil
	}
	e := &ErrorInfo{Stage: "network", Cause: "期望接管未达成: " + nr.State, Retryable: true, Hint: "执行 sb recover 重试接管", Detail: nr.Detail}
	if st.Retry.Network.Attempts >= len(netBackoff) {
		e.Retryable = false
		e.Hint = "接管重试预算已用尽，处理原因后执行 sb recover"
	}
	if nr.Scope != "" && !scopeMatches(nr.Scope, st.Desired) {
		e.Detail = append(e.Detail, "实际范围 "+nr.Scope+" 与期望不符")
	}
	return "degraded", e
}

// scopeMatches compares the scope a verified takeover reports with the desired
// intent: off must report nothing, all must report "all", and both list kinds
// must report their kind and their UID list.
func scopeMatches(actual string, desired store.Desired) bool {
	want := desiredScopeString(desired)
	if want == "" {
		return actual == "" || actual == "off"
	}
	return actual == want
}

// statusText renders key=value lines for the default (non JSON) output.
func statusText(d StatusDoc) string {
	var b strings.Builder
	fmt.Fprintf(&b, "desired.mode=%s\n", d.Desired.Mode)
	fmt.Fprintf(&b, "desired.running=%t\n", d.Desired.Running)
	fmt.Fprintf(&b, "desired.scope=%s\n", d.Desired.Scope)
	fmt.Fprintf(&b, "desired.tether=%t\n", d.Desired.Tether)
	fmt.Fprintf(&b, "actual.core=%s\n", d.Actual.Core)
	fmt.Fprintf(&b, "actual.network=%s\n", d.Actual.Network)
	fmt.Fprintf(&b, "actual.tether=%t\n", d.Actual.Tether)
	fmt.Fprintf(&b, "actual.listener.tcp4=%t\n", d.Actual.Listeners.TCP4)
	fmt.Fprintf(&b, "actual.listener.udp4=%t\n", d.Actual.Listeners.UDP4)
	fmt.Fprintf(&b, "actual.listener.tcp6=%t\n", d.Actual.Listeners.TCP6)
	fmt.Fprintf(&b, "actual.listener.udp6=%t\n", d.Actual.Listeners.UDP6)
	fmt.Fprintf(&b, "core.version=%s\n", d.Core.Version)
	fmt.Fprintf(&b, "core.pid=%d\n", d.Core.PID)
	fmt.Fprintf(&b, "core.loaded_path=%s\n", d.Core.LoadedPath)
	fmt.Fprintf(&b, "scope=%s\n", d.Scope)
	fmt.Fprintf(&b, "last_verified=%d\n", d.LastVerified)
	fmt.Fprintf(&b, "health=%s\n", d.Health)
	fmt.Fprintf(&b, "revision=%d\n", d.Revision)
	if d.Error != nil {
		fmt.Fprintf(&b, "error.stage=%s\nerror.cause=%s\nerror.retryable=%t\nerror.hint=%s\n",
			d.Error.Stage, d.Error.Cause, d.Error.Retryable, d.Error.Hint)
	} else {
		b.WriteString("error=null\n")
	}
	for i, det := range d.Actual.Detail {
		fmt.Fprintf(&b, "detail.%d=%s\n", i, det)
	}
	return b.String()
}

// DoctorReport is the `sb doctor --json` document.
type DoctorReport struct {
	Ready       bool                  `json:"ready"`
	Checks      []DoctorCheck         `json:"checks"`
	Probe       *netrules.ProbeResult `json:"netrules_probe,omitempty"`
	Core        *core.Info            `json:"core,omitempty"`
	Config      *config.Summary       `json:"config,omitempty"`
	Daemon      bool                  `json:"daemon_running"`
	GeneratedAt int64                 `json:"generated_at"`
}

// DoctorCheck is one diagnostic line.
type DoctorCheck struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
	Hint   string `json:"hint,omitempty"`
}

// buildDoctor runs every read-only diagnostic.
func buildDoctor(ctx context.Context, p config.Paths, st store.State, daemonRunning bool, nr dataPlane) DoctorReport {
	rep := DoctorReport{Ready: true, Daemon: daemonRunning, GeneratedAt: time.Now().Unix()}
	add := func(name string, ok bool, detail, hint string) {
		rep.Checks = append(rep.Checks, DoctorCheck{Name: name, OK: ok, Detail: detail, Hint: hint})
		if !ok {
			rep.Ready = false
		}
	}

	// Core binary.
	info, err := core.Check(p.Core, core.Options{DataRoot: p.DataRoot, Config: effectiveConfigPath(p), SkipRun: false})
	if err != nil {
		ce := core.AsCheckError(err)
		add("core", false, ce.Stage+": "+ce.Cause, ce.Hint)
	} else {
		rep.Core = info
		add("core", true, "version="+info.Version+" elf="+info.ELF, "")
	}

	// Configuration.
	if data, err := os.ReadFile(p.Config); err != nil {
		add("config", false, "缺少 config.json", "执行 sb update 下载并校验配置")
	} else if doc, perr := config.Parse(data); perr != nil {
		add("config", false, "配置校验失败: "+perr.Error(), "执行 sb update 或 sb rollback config")
	} else {
		v6 := useIPv6(p)
		if err := config.ValidateForStack(doc, v6); err != nil {
			add("stack", false, err.Error(), "检查透明入站和 IPv6 系统状态")
		} else if err := config.CheckLocalRuleSets(p, doc); err != nil {
			add("config", false, err.Error(), "检查本地 rule-set 文件路径")
		} else {
			sum := config.SummarizeForStack(doc, len(data), 0, v6)
			rep.Config = &sum
			add("config", true, fmt.Sprintf("nodes=%d fakeip=%t hijack_dns=%t", sum.Nodes, sum.FakeIP, sum.HijackDNS), "")
		}
	}

	// Panel secret.
	if config.PanelSecretExists(p) {
		add("panel_key", true, "已存在", "")
	} else {
		add("panel_key", false, "尚未生成", "执行 sb panel-secret 生成")
	}

	// Data plane preflight.
	if nr != nil {
		probe, perr := nr.Probe(ctx)
		if perr != nil {
			add("netrules", false, perr.Error(), "检查 ip/iptables 是否可用")
		} else {
			rep.Probe = probe
			switch probe.State {
			case "ready":
				add("netrules", true, fmt.Sprintf("mark=%s table=%d pref=%d orphan=%t", probe.Mark, probe.Table, probe.Pref, probe.Orphan), "")
			case "conflict":
				add("netrules", false, "冲突: "+strings.Join(probe.Conflicts, "; "), "处理冲突后执行 sb recover")
			default:
				add("netrules", false, "未知: "+strings.Join(probe.Unknown, "; "), "检查 ip/iptables 权限与输出")
			}
		}
	}

	runtimeChecks(ctx, p, st, daemonRunning, nr, add)
	// Monitors.
	add("monitor.netlink", st.Monitors.Netlink == "up", "netlink="+st.Monitors.Netlink, "监听受限时执行 sb recover 重建")
	add("monitor.inotify", st.Monitors.Inotify == "up", "inotify="+st.Monitors.Inotify, "检查模块目录是否存在")
	return rep
}

// doctorText renders the doctor report as key=value lines.
func doctorText(rep DoctorReport) string {
	var b strings.Builder
	for _, c := range rep.Checks {
		fmt.Fprintf(&b, "check.%s=%s\n", c.Name, map[bool]string{true: "ok", false: "fail"}[c.OK])
		if c.Detail != "" {
			fmt.Fprintf(&b, "detail.%s=%s\n", c.Name, c.Detail)
		}
	}
	fmt.Fprintf(&b, "daemon=%t\nready=%t\n", rep.Daemon, rep.Ready)
	return b.String()
}

// marshalJSON renders a document compactly (indented for humans).
func marshalJSON(v any) ([]byte, error) {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}
