//go:build windows

package main

import "github.com/apimgr/casman/src/updater"

func restartUpdatedClient() error {
	return updater.RestartSelf()
}
