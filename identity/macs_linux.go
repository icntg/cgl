//go:build linux

package identity

import (
	"net"
	"syscall"
)

// maxLinkAddressBytes is the size of sll_addr in sockaddr_ll. getifaddrs cuts a longer link
// address to it.
const maxLinkAddressBytes = 8

// collectMACs returns the link-layer address of every interface that has one.
//
// The addresses come from the netlink message RTM_GETLINK, the data that getifaddrs reads for the
// C++ layer: an interface is listed when it has the attribute IFLA_ADDRESS, and the loopback
// interface is listed with its address of zeros.
func collectMACs() []string {
	data, err := syscall.NetlinkRIB(syscall.RTM_GETLINK, syscall.AF_UNSPEC)
	if err != nil {
		return nil
	}
	messages, err := syscall.ParseNetlinkMessage(data)
	if err != nil {
		return nil
	}
	macs := make([]string, 0, 8)
	for _, message := range messages {
		if message.Header.Type != syscall.RTM_NEWLINK || len(message.Data) < syscall.SizeofIfInfomsg {
			continue
		}
		// The function skips the ifinfomsg header of a link message on its own.
		attrs, err := syscall.ParseNetlinkRouteAttr(&message)
		if err != nil {
			continue
		}
		for _, attr := range attrs {
			if attr.Attr.Type != syscall.IFLA_ADDRESS || len(attr.Value) == 0 {
				continue
			}
			address := attr.Value
			if len(address) > maxLinkAddressBytes {
				address = address[:maxLinkAddressBytes]
			}
			macs = append(macs, net.HardwareAddr(address).String())
		}
	}
	return macs
}
