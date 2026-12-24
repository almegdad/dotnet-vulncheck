package vulncheck

import (
	"os"
	"syscall"
)

const enableVirtualTerminalProcessing = 0x0004

var setConsoleMode = syscall.NewLazyDLL("kernel32.dll").NewProc("SetConsoleMode")

// enableTerminalColor turns on escape codes for a Windows console. It fails for
// anything that is not a console and for consoles too old to support them.
func enableTerminalColor(f *os.File) (bool, func()) {
	handle := syscall.Handle(f.Fd())
	var mode uint32
	if err := syscall.GetConsoleMode(handle, &mode); err != nil {
		return false, func() {}
	}
	if mode&enableVirtualTerminalProcessing != 0 {
		return true, func() {}
	}
	if ok, _, _ := setConsoleMode.Call(uintptr(handle), uintptr(mode|enableVirtualTerminalProcessing)); ok == 0 {
		return false, func() {}
	}
	return true, func() { setConsoleMode.Call(uintptr(handle), uintptr(mode)) }
}
