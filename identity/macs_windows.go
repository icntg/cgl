//go:build windows

package identity

import (
	"net"
	"syscall"
	"unsafe"
)

// ipAdapterInfo holds the fields of IP_ADAPTER_INFO up to Address. The rest of the structure is
// not read. iptypes.h sizes the two text fields with 4 bytes more than their maximum lengths.
type ipAdapterInfo struct {
	next          *ipAdapterInfo
	comboIndex    uint32
	adapterName   [256 + 4]byte // MAX_ADAPTER_NAME_LENGTH + 4
	description   [128 + 4]byte // MAX_ADAPTER_DESCRIPTION_LENGTH + 4
	addressLength uint32
	address       [8]byte // MAX_ADAPTER_ADDRESS_LENGTH
}

var (
	modIphlpapi         = syscall.NewLazyDLL("iphlpapi.dll")
	procGetAdaptersInfo = modIphlpapi.NewProc("GetAdaptersInfo")
)

// collectMACs returns the hardware address of every adapter that has one, through
// GetAdaptersInfo: the call that the C++ layer makes.
func collectMACs() []string {
	bufferOverflow := uintptr(syscall.ERROR_BUFFER_OVERFLOW)
	var size uint32
	// The call with an empty buffer returns ERROR_BUFFER_OVERFLOW and the size that is needed.
	ret, _, _ := procGetAdaptersInfo.Call(0, uintptr(unsafe.Pointer(&size)))
	if ret != bufferOverflow || size == 0 {
		return nil
	}
	for attempt := 0; attempt < 3; attempt++ {
		buffer := make([]byte, size)
		ret, _, _ = procGetAdaptersInfo.Call(uintptr(unsafe.Pointer(&buffer[0])), uintptr(unsafe.Pointer(&size)))
		if ret != 0 {
			// The list can grow between the calls: a new overflow brings a new size.
			if ret == bufferOverflow && size > uint32(len(buffer)) {
				continue
			}
			return nil
		}
		macs := make([]string, 0, 8)
		for info := (*ipAdapterInfo)(unsafe.Pointer(&buffer[0])); info != nil; info = info.next {
			n := int(info.addressLength)
			if n == 0 {
				continue
			}
			if n > len(info.address) {
				n = len(info.address)
			}
			macs = append(macs, net.HardwareAddr(info.address[:n]).String())
		}
		return macs
	}
	return nil
}
