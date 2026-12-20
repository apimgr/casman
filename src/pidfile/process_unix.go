//go:build !windows

package pidfile

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/apimgr/casman/src/config"
)

func processExists(pid int) bool {
	err := syscall.Kill(pid, 0)
	if err != nil && !errors.Is(err, syscall.EPERM) {
		return false
	}
	processName, err := processExecutableName(pid)
	if err != nil {
		return false
	}
	return isProjectExecutable(processName)
}

func processExecutableName(pid int) (string, error) {
	processExecutable, err := os.Readlink(filepath.Join("/proc", strconv.Itoa(pid), "exe"))
	if err == nil {
		return filepath.Base(strings.TrimSuffix(processExecutable, " (deleted)")), nil
	}
	output, err := exec.Command("ps", "-p", strconv.Itoa(pid), "-o", "comm=").Output()
	if err != nil {
		return "", err
	}
	return filepath.Base(strings.TrimSpace(string(output))), nil
}

func isProjectExecutable(name string) bool {
	return name == config.ProjectName
}
