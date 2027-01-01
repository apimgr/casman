package server

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestMaintenanceEpisodePersistsWithPrivatePermissions(t *testing.T) {
	dataDir := t.TempDir()
	since := time.Date(2026, time.December, 31, 7, 51, 0, 0, time.FixedZone("offset", -5*60*60))
	episode, err := newMaintenanceEpisode("database_connection", since)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeMaintenanceEpisode(dataDir, episode); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(maintenanceStatePath(dataDir))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("maintenance state mode = %04o, want 0600", info.Mode().Perm())
	}
	loaded, err := readMaintenanceEpisode(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if loaded == nil || loaded.EpisodeID != episode.EpisodeID || loaded.Phase != "open" || loaded.Since.Location() != time.UTC {
		t.Fatalf("loaded episode = %#v, want persisted UTC open episode %#v", loaded, episode)
	}
	if err := removeMaintenanceEpisode(dataDir); err != nil {
		t.Fatal(err)
	}
	loaded, err = readMaintenanceEpisode(dataDir)
	if err != nil || loaded != nil {
		t.Fatalf("state after removal = %#v, %v; want no state", loaded, err)
	}
}

func TestMaintenanceEpisodeRejectsSymbolicLink(t *testing.T) {
	dataDir := t.TempDir()
	target := filepath.Join(t.TempDir(), "target")
	if err := os.WriteFile(target, []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, maintenanceStatePath(dataDir)); err != nil {
		t.Fatal(err)
	}
	episode, err := newMaintenanceEpisode("filesystem_write", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := writeMaintenanceEpisode(dataDir, episode); err == nil {
		t.Fatal("writeMaintenanceEpisode accepted a symbolic-link target")
	}
	if err := removeMaintenanceEpisode(dataDir); err == nil {
		t.Fatal("removeMaintenanceEpisode accepted a symbolic-link target")
	}
	data, err := os.ReadFile(target)
	if err != nil || string(data) != "outside" {
		t.Fatalf("symbolic-link target changed: %q, %v", data, err)
	}
}
