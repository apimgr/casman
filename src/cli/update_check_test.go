package cli

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/apimgr/casman/src/config"
	"github.com/apimgr/casman/src/server/store"
)

func TestPersistUpdateCheckState(t *testing.T) {
	databasePath := filepath.Join(t.TempDir(), "server.db")
	appCfg := &config.Config{}
	appCfg.Server.Database.Driver = "sqlite"
	appCfg.Server.Database.Path = databasePath
	appCfg.Server.Database.URL = databasePath
	state := store.UpdateCheckState{
		Channel: "beta", CurrentVersion: "1.2.3", LatestVersion: "1.2.4",
		Available: true, CheckedAt: time.Now().UTC().Truncate(time.Second),
	}
	if err := persistUpdateCheckState(context.Background(), appCfg, state); err != nil {
		t.Fatalf("persistUpdateCheckState() error = %v", err)
	}
	database, err := store.New(databasePath)
	if err != nil {
		t.Fatalf("store.New() error = %v", err)
	}
	defer func() { _ = database.Close() }()
	got, err := database.GetUpdateCheckState(context.Background())
	if err != nil {
		t.Fatalf("GetUpdateCheckState() error = %v", err)
	}
	if got != state {
		t.Fatalf("GetUpdateCheckState() = %+v, want %+v", got, state)
	}
}

func TestPersistUpdateCheckStateRequiresConfig(t *testing.T) {
	if err := persistUpdateCheckState(context.Background(), nil, store.UpdateCheckState{}); err == nil {
		t.Fatal("persistUpdateCheckState() accepted a nil configuration")
	}
}
