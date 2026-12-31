// Small helpers shared by the network reconciliation files.
package main

// persistNet writes the state document and reports a write failure. The network
// result is already committed on the device at this point, so a failed state
// write is logged with its reason instead of being dropped silently.
func (d *daemon) persistNet(what string) {
	if err := d.persist(); err != nil {
		d.log.Log("net", "error", "写入状态失败（%s）: %v", what, err)
	}
}

// equalStringSlices compares two string slices element by element (order
// included: the LAN exception block is ordered and compared rule by rule).
func equalStringSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
