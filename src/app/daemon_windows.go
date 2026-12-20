//go:build windows

package app

import (
	"fmt"
	"os"

	"github.com/apimgr/casman/src/common/i18n"
)

func daemonize(language string) (bool, error) {
	fmt.Fprintln(os.Stderr, i18n.TranslateFormat(language, "cli.startup.daemon_unsupported_windows", nil))
	fmt.Fprintln(os.Stderr, i18n.TranslateFormat(language, "cli.startup.windows_service_install_guidance", nil))
	return true, nil
}
