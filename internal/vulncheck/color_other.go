//go:build !windows

package vulncheck

import "os"

func enableTerminalColor(f *os.File) (bool, func()) {
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0, func() {}
}
