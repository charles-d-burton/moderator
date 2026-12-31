package ebpfctrl

import (
	"syscall"
	"unsafe"
)

// monotonicNowNs returns CLOCK_MONOTONIC nanoseconds matching bpf_ktime_get_ns().
func monotonicNowNs() uint64 {
	var ts syscall.Timespec
	// CLOCK_MONOTONIC = 1 on Linux
	_, _, errno := syscall.Syscall(syscall.SYS_CLOCK_GETTIME, 1, uintptr(unsafe.Pointer(&ts)), 0)
	if errno != 0 {
		return 0
	}
	return uint64(ts.Sec)*1_000_000_000 + uint64(ts.Nsec)
}
