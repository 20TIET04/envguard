//go:build windows

package gitutil

import (
	"syscall"
	"unicode/utf16"
	"unsafe"
)

var procGetLongPathNameW = syscall.NewLazyDLL("kernel32.dll").NewProc("GetLongPathNameW")

// canonicalizeShortPath expands Windows 8.3 short path components (e.g. RUNNER~1
// -> runneradmin) via GetLongPathNameW without resolving symlinks or junctions.
func canonicalizeShortPath(p string) string {
	if p == "" {
		return p
	}
	src, err := syscall.UTF16PtrFromString(p)
	if err != nil {
		return p
	}
	buf := make([]uint16, len(p)+260)
	for {
		n, _, _ := procGetLongPathNameW.Call(
			uintptr(unsafe.Pointer(src)),
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(len(buf)),
		)
		if n == 0 {
			return p
		}
		if int(n) < len(buf) {
			return string(utf16.Decode(buf[:n]))
		}
		buf = make([]uint16, n+1)
	}
}
