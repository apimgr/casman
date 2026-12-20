package cli

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/casman/src/config"
	"github.com/apimgr/casman/src/server/store"
)

func TestPrintPersistedUpdateStatus(t *testing.T) {
	databasePath := filepath.Join(t.TempDir(), "server.db")
	appCfg := &config.Config{}
	appCfg.Server.Database.Driver = "sqlite"
	appCfg.Server.Database.Path = databasePath
	appCfg.Server.Database.URL = databasePath
	database, err := store.New(databasePath)
	if err != nil {
		t.Fatal(err)
	}
	state := store.UpdateCheckState{
		Channel: "stable", CurrentVersion: Version, LatestVersion: Version,
		CheckedAt: time.Now().UTC().Truncate(time.Second),
	}
	if err := database.SaveUpdateCheckState(context.Background(), state); err != nil {
		t.Fatal(err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	output := captureUpdateStatusOutput(t, appCfg)
	if !strings.Contains(output, "Update status: current (stable)") {
		t.Fatalf("status output = %q, want fresh current result", output)
	}
	localized := captureUpdateStatusOutput(t, appCfg, "es")
	if !strings.Contains(localized, "Estado de actualización: actual (stable)") {
		t.Fatalf("Spanish status output = %q, want localized current result", localized)
	}
	state.CheckedAt = time.Now().UTC().Add(-49 * time.Hour).Truncate(time.Second)
	if err := persistUpdateCheckState(context.Background(), appCfg, state); err != nil {
		t.Fatal(err)
	}
	output = captureUpdateStatusOutput(t, appCfg)
	if !strings.Contains(output, "Update status: unknown") || !strings.Contains(output, "Last successful check:") {
		t.Fatalf("status output = %q, want stale unknown result and timestamp", output)
	}
}

func captureUpdateStatusOutput(t *testing.T, appCfg *config.Config, languages ...string) string {
	t.Helper()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	previous := os.Stdout
	os.Stdout = writer
	language := "en"
	if len(languages) > 0 {
		language = languages[0]
	}
	printPersistedUpdateStatus(appCfg, language)
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	os.Stdout = previous
	output, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	return string(output)
}
