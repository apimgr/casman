//go:build windows

package pidfile

import (
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"

	"github.com/apimgr/casman/src/config"
)

const stillActive = 259

func processExists(pid int) bool {
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return false
	}
	defer windows.CloseHandle(handle)

	var exitCode uint32
	if err := windows.GetExitCodeProcess(handle, &exitCode); err != nil || exitCode != stillActive {
		return false
	}
	var buffer [windows.MAX_PATH]uint16
	size := uint32(len(buffer))
	if err := windows.QueryFullProcessImageName(handle, 0, &buffer[0], &size); err != nil {
		return false
	}
	name := filepath.Base(windows.UTF16ToString(buffer[:size]))
	return strings.EqualFold(name, config.ProjectName) || strings.EqualFold(name, config.ProjectName+".exe")
}
