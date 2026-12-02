//go:build linux

package identity

import (
	"net"
	"testing"
)

func TestCollectMACsAgreesWithNetInterfaces(t *testing.T) {
	// net.Interfaces reads the same netlink messages. It leaves out the addresses that are all
	// zero (the loopback interface), so every address that it lists must be in the list here.
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Skip("net.Interfaces is not available:", err)
	}
	got := make(map[string]bool)
	for _, mac := range collectMACs() {
		got[mac] = true
	}
	for _, i := range interfaces {
		if len(i.HardwareAddr) == 0 {
			continue
		}
		if !got[i.HardwareAddr.String()] {
			t.Errorf("%s: %s is not in the list of collectMACs", i.Name, i.HardwareAddr)
		}
	}
}
