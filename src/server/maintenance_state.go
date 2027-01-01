package server

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/google/uuid"
	"github.com/apimgr/casman/src/config"
	"github.com/apimgr/casman/src/server/store"
)

const maintenanceStateFilename = "maintenance-state.json"

type maintenanceEpisode struct {
	EpisodeID string    `json:"episode_id"`
	Reason    string    `json:"reason"`
	Since     time.Time `json:"since"`
	Phase     string    `json:"phase"`
}

func newMaintenanceEpisode(reason string, since time.Time) (*maintenanceEpisode, error) {
	id, err := uuid.NewV7()
	if err != nil {
		return nil, fmt.Errorf("create maintenance episode ID: %w", err)
	}
	if since.IsZero() {
		since = time.Now().UTC()
	}
	if !validMaintenanceReason(reason) {
		reason = "database_connection"
	}
	return &maintenanceEpisode{EpisodeID: id.String(), Reason: reason, Since: since.UTC(), Phase: "open"}, nil
}

func validMaintenanceReason(reason string) bool {
	switch reason {
	case "database_connection", "database_write", "database_sync", "filesystem_read", "filesystem_write":
		return true
	default:
		return false
	}
}

func maintenanceStatePath(dataDir string) string {
	return filepath.Join(dataDir, maintenanceStateFilename)
}

func readMaintenanceEpisode(dataDir string) (*maintenanceEpisode, error) {
	path := maintenanceStatePath(dataDir)
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, errors.New("maintenance state is not a regular file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var episode maintenanceEpisode
	if err := json.Unmarshal(data, &episode); err != nil {
		return nil, fmt.Errorf("decode maintenance state: %w", err)
	}
	episodeID, idErr := uuid.Parse(episode.EpisodeID)
	if idErr != nil || episodeID.Version() != 7 || !validMaintenanceReason(episode.Reason) || episode.Since.IsZero() {
		return nil, errors.New("maintenance state is missing required fields")
	}
	switch episode.Phase {
	case "open", "notification_suppressed", "notification_attempted":
	default:
		return nil, fmt.Errorf("unknown maintenance state phase %q", episode.Phase)
	}
	return &episode, nil
}

func writeMaintenanceEpisode(dataDir string, episode *maintenanceEpisode) error {
	if episode == nil {
		return errors.New("maintenance state is required")
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return err
	}
	path := maintenanceStatePath(dataDir)
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return errors.New("refusing to replace symbolic-link maintenance state")
	} else if err != nil && !os.IsNotExist(err) {
		return err
	}
	data, err := json.Marshal(episode)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	temporary, err := os.CreateTemp(dataDir, ".maintenance-state-*.tmp")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if err := temporary.Chmod(0o600); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := temporary.Write(data); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return err
	}
	directory, err := os.Open(dataDir)
	if err != nil {
		return err
	}
	defer func() { _ = directory.Close() }()
	return directory.Sync()
}

func removeMaintenanceEpisode(dataDir string) error {
	path := maintenanceStatePath(dataDir)
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return errors.New("refusing to remove non-regular maintenance state")
	}
	if err := os.Remove(path); err != nil {
		return err
	}
	directory, err := os.Open(dataDir)
	if err != nil {
		return err
	}
	defer func() { _ = directory.Close() }()
	return directory.Sync()
}

func maintenanceExitAuditEvent(episode *maintenanceEpisode, ended time.Time, cause string) store.AuditEvent {
	details, _ := json.Marshal(map[string]any{
		"episode_id":       episode.EpisodeID,
		"reason":           episode.Reason,
		"since":            episode.Since.UTC().Format(time.RFC3339Nano),
		"duration_seconds": int64(ended.Sub(episode.Since).Seconds()),
		"recovery_cause":   cause,
	})
	return store.AuditEvent{
		Level: "info", Category: "system", Action: "server.maintenance_exited",
		ActorType: "system", Details: string(details), Success: true,
	}
}

func appendMaintenanceExitAudit(active *config.Config, event store.AuditEvent, episodeID string) (store.AuditEntry, error) {
	if active == nil {
		return store.AuditEntry{}, errors.New("active configuration is unavailable")
	}
	writer, err := store.OpenAuditLogWithMode(active.AuditLogPath(), auditLogFileMode(active))
	if err != nil {
		return store.AuditEntry{}, err
	}
	if err := writer.RecordChainIssue(active.AuditLogPath()); err != nil {
		return store.AuditEntry{}, err
	}
	exists, err := auditContainsMaintenanceEpisode(active.AuditLogPath(), episodeID)
	if err != nil {
		return store.AuditEntry{}, err
	}
	if exists {
		return store.AuditEntry{}, nil
	}
	return writer.Append(event)
}

func auditContainsMaintenanceEpisode(path, episodeID string) (bool, error) {
	file, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	defer func() { _ = file.Close() }()
	reader := bufio.NewScanner(file)
	reader.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for reader.Scan() {
		var entry store.AuditEntry
		if err := json.Unmarshal(reader.Bytes(), &entry); err != nil {
			return false, fmt.Errorf("read authoritative audit chain: %w", err)
		}
		if entry.Event != "server.maintenance_exited" {
			continue
		}
		if value, ok := entry.Details["episode_id"].(string); ok && value == episodeID {
			return true, nil
		}
	}
	if err := reader.Err(); err != nil {
		return false, err
	}
	return false, nil
}
