//go:build !linux && !windows

package identity

// collectMACs returns no address. The C++ layer reads no MAC on these systems, so the host name
// is the source of the fingerprint for the three implementations alike.
func collectMACs() []string {
	return nil
}
