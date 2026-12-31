// Package config holds the fixed NakedSB paths, configuration schema validation,
// run-config derivation and the HTTPS download path for the remote config link.
package config

import (
	"os"
	"path/filepath"
	"strings"
)

// Fixed NakedSB identifiers. Production paths are constants and must never be
// derived from the environment; NAKEDSB_ROOT is honoured only as a test prefix.
const (
	ModuleID     = "NakedSB"
	ModuleDir    = "/data/adb/modules/NakedSB"
	DataRoot     = "/data/adb/sing-box"
	LogPrefix    = "nakedsb"
	CoreUID      = 0
	CoreMainGID  = 17999
	SocketName   = "sb.sock"
	EnvRootKey   = "NAKEDSB_ROOT"
	MangleTable  = "mangle"
	PanelSecretN = 32
)

// rootPrefix is set once at start-up from NAKEDSB_ROOT. Empty means production.
var rootPrefix = func() string {
	v := strings.TrimSpace(os.Getenv(EnvRootKey))
	if v == "" || v[0] != '/' || strings.Contains(v, "..") {
		return ""
	}
	return strings.TrimRight(v, "/")
}()

// Prefix returns the test root prefix ("" in production).
func Prefix() string { return rootPrefix }

func under(p string) string {
	if rootPrefix == "" {
		return p
	}
	return rootPrefix + p
}

// Paths is the complete fixed path set of one installation.
type Paths struct {
	TestRoot  string
	ModuleDir string
	DataRoot  string

	BinDir    string
	Core      string
	CoreBak   string
	CoreNew   string
	ConfigDir string
	Config    string
	ConfigNew string
	ConfigBak string
	Remote    string
	PanelKey  string
	CacheDir  string
	CacheDB   string
	LogsDir   string
	RunDir    string
	State     string
	Effective string
	Socket    string
	Lock      string
	Lease     string
	UIDir     string
	UIIndex   string
	ProcDir   string
	OwnerFile string
}

// Default returns the production path set, prefixed by NAKEDSB_ROOT when set.
func Default() Paths {
	p := Paths{
		TestRoot:  rootPrefix,
		ModuleDir: under(ModuleDir),
		DataRoot:  under(DataRoot),
		ProcDir:   under("/proc"),
	}
	p.BinDir = p.DataRoot + "/bin"
	p.Core = p.BinDir + "/sing-box"
	p.CoreBak = p.Core + ".bak"
	p.CoreNew = p.Core + ".new"
	p.ConfigDir = p.DataRoot + "/config"
	p.Config = p.ConfigDir + "/config.json"
	p.ConfigNew = p.Config + ".new"
	p.ConfigBak = p.Config + ".bak"
	p.Remote = p.ConfigDir + "/remote.url"
	p.PanelKey = p.ConfigDir + "/panel.key"
	p.CacheDir = p.DataRoot + "/cache"
	p.CacheDB = p.CacheDir + "/cache.db"
	p.LogsDir = p.DataRoot + "/logs"
	p.RunDir = p.DataRoot + "/run"
	p.State = p.RunDir + "/state.json"
	p.Effective = p.RunDir + "/effective.json"
	p.Socket = p.RunDir + "/" + SocketName
	p.Lock = p.RunDir + "/manager.lock"
	p.Lease = p.RunDir + "/netrules-lease.json"
	p.UIDir = p.DataRoot + "/ui"
	p.UIIndex = p.UIDir + "/index.html"
	p.OwnerFile = p.DataRoot + "/.nakedsb-owner"
	return p
}

// LogFile maps a log category to its file and returns the prefix used in lines.
func (p Paths) LogFile(category string) string {
	switch category {
	case "core", "net", "service":
	default:
		category = "service"
	}
	return filepath.Join(p.LogsDir, category+".log")
}

// EnsureDirs creates the data layout with private permissions.
func (p Paths) EnsureDirs() error {
	for _, d := range []struct {
		path string
		mode os.FileMode
	}{
		{p.DataRoot, 0o700}, {p.BinDir, 0o700}, {p.ConfigDir, 0o700},
		{p.CacheDir, 0o700}, {p.LogsDir, 0o700}, {p.RunDir, 0o700},
	} {
		if err := os.MkdirAll(d.path, d.mode); err != nil {
			return err
		}
		// Only tighten directories we own the layout of; never touch ui/.
		if err := os.Chmod(d.path, d.mode); err != nil {
			return err
		}
	}
	return nil
}

// Categorize maps a verb to its log category.
func LogCategory(verb string) string {
	switch verb {
	case "logs":
		return "service"
	case "update", "save-url", "rollback", "config-check", "config-info":
		return "service"
	case "scope", "scope-apps", "recover", "start", "stop", "restart":
		return "net"
	case "core-check", "core-info":
		return "core"
	}
	return "service"
}
