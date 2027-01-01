package config

import (
	"log"
	"path/filepath"
	"sync"
)

const configAreaName = "server.d"

var configWarnings sync.Map

func ConfigAreaDir(configDir string) string {
	return filepath.Join(configDir, configAreaName)
}

func warnConfigOnce(key, message string) {
	if _, loaded := configWarnings.LoadOrStore(key, struct{}{}); !loaded {
		log.Print(message)
	}
}
