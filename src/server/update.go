package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/apimgr/casman/src/common/i18n"
	"github.com/apimgr/casman/src/config"
	"github.com/apimgr/casman/src/server/store"
	"github.com/apimgr/casman/src/updater"
)

// ErrUpdateRestart asks the service supervisor to restart after staged update.
var ErrUpdateRestart = errors.New("server update staged; restart required")

func (s *Server) runUpdateCheck(ctx context.Context, scheduled bool) error {
	if s == nil || s.handlers == nil || s.handlers.Database() == nil {
		return errors.New("server update check requires the application database")
	}
	active := s.cfg
	if snapshot := s.handlers.ConfigSnapshot(); snapshot != nil {
		active = snapshot
	}
	updateConfig := active.Server.Update
	if updateConfig == nil {
		updateConfig = &config.UpdateConfig{Branch: "stable"}
	}
	client := updater.NewServerReleaseClient(s.OutboundHTTPClient(30 * time.Second))
	releases, err := client.Fetch(ctx)
	if err != nil {
		return fmt.Errorf("check server release catalog: %w", err)
	}
	buildEpoch := time.Time{}
	if value := strings.TrimSpace(active.Build.BuildEpoch); value != "" {
		if seconds, parseErr := strconv.ParseInt(value, 10, 64); parseErr == nil && seconds > 0 {
			buildEpoch = time.Unix(seconds, 0).UTC()
		}
	}
	now := time.Now().UTC()
	selected, available, err := updater.SelectServerRelease(
		releases, updateConfig.Branch, s.version, buildEpoch, now, updateConfig.DeferDays, scheduled,
	)
	if err != nil {
		return fmt.Errorf("select server release: %w", err)
	}
	latest := s.version
	if available {
		latest = selected.Version
		if selected.AssetURL == "" || selected.ChecksumURL == "" {
			return fmt.Errorf("release %s has no valid binary or checksum for %s/%s", selected.TagName, runtime.GOOS, runtime.GOARCH)
		}
	}
	database := s.handlers.Database()
	previous, previousErr := database.GetUpdateCheckState(ctx)
	if previousErr != nil && !errors.Is(previousErr, sql.ErrNoRows) {
		return fmt.Errorf("read previous server update check: %w", previousErr)
	}
	firstCheck := errors.Is(previousErr, sql.ErrNoRows)
	state := store.UpdateCheckState{
		Channel: updateConfig.Branch, CurrentVersion: s.version, LatestVersion: latest,
		Available: available, CheckedAt: now,
	}
	if err := database.SaveUpdateCheckState(ctx, state); err != nil {
		return fmt.Errorf("persist server update check: %w", err)
	}
	if available && (firstCheck || !previous.Available || previous.LatestVersion != latest) {
		log.Printf("WARN: server update available: current=%s new=%s channel=%s", s.version, latest, updateConfig.Branch)
		if s.notifier != nil {
			s.notifier.UpdateAvailable(s.version, latest, updateConfig.Branch)
		}
	}
	if !scheduled || !updateConfig.AutoInstall || !available {
		return nil
	}
	if !s.startedElevated || runtime.GOOS == "windows" {
		details, _ := json.Marshal(map[string]string{"reason": "not_elevated", "version": latest})
		s.logAudit(store.AuditEvent{Level: "info", Category: "system", Action: "update.install_skipped", Source: "scheduler", ActorType: "system", Details: string(details), Success: true})
		return nil
	}
	failedBefore, err := s.updateVersionPreviouslyFailed(latest)
	if err != nil {
		return fmt.Errorf("check prior update attempt: %w", err)
	}
	if failedBefore {
		log.Printf("INFO: server update %s already failed; waiting for the next release", latest)
		return nil
	}
	if err := updater.StageServerRelease(ctx, selected, active.Paths.DataDir, s.OutboundHTTPClient(5*time.Minute)); err != nil {
		s.recordUpdateFailure(latest, err)
		return fmt.Errorf("stage server update %s: %w", latest, err)
	}
	details, _ := json.Marshal(map[string]string{"version": latest})
	s.logAudit(store.AuditEvent{Level: "info", Category: "system", Action: "update.staged", Source: "scheduler", ActorType: "system", Details: string(details), Success: true})
	log.Printf("INFO: server update %s staged; restarting for privileged installation", latest)
	if s.notifier != nil {
		s.notifier.UpdateStaged(latest)
	}
	s.requestUpdateRestart()
	return nil
}

func (s *Server) dispatchStartupUpdateNotice() {
	if s == nil || s.notifier == nil || s.cfg == nil || strings.TrimSpace(s.cfg.Paths.DataDir) == "" {
		return
	}
	path := filepath.Join(s.cfg.Paths.DataDir, "update", "casman.update.notice.json")
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() > 4096 {
		return
	}
	content, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var notice map[string]string
	if err := json.Unmarshal(content, &notice); err != nil {
		return
	}
	previousVersion := notice["previous_version"]
	installedVersion := notice["installed_version"]
	if !validUpdateNoticeVersion(previousVersion) || !validUpdateNoticeVersion(installedVersion) || installedVersion != s.version {
		return
	}
	details, _ := json.Marshal(map[string]string{
		"previous_version":  previousVersion,
		"installed_version": installedVersion,
	})
	s.logAudit(store.AuditEvent{
		Level: "info", Category: "system", Action: "server.updated",
		ActorType: "system", Details: string(details), Success: true,
	})
	s.notifier.UpdateInstalled(previousVersion, installedVersion)
	if err := os.Remove(path); err != nil {
		log.Printf("WARN: remove completed update notice: %v", err)
	}
}

func validUpdateNoticeVersion(version string) bool {
	return version != "" && len(version) <= 80 && strings.TrimSpace(version) == version &&
		!strings.ContainsAny(version, "\x00\r\n")
}

func (s *Server) updateVersionPreviouslyFailed(version string) (bool, error) {
	database := s.handlers.Database()
	logs, err := database.GetAuditLogs(1000, 0)
	if err != nil {
		return false, err
	}
	for _, entry := range logs {
		if entry["action"] != "update.failed" {
			continue
		}
		details, ok := entry["details"].(string)
		if !ok {
			continue
		}
		var value struct {
			Version string `json:"version"`
		}
		if json.Unmarshal([]byte(details), &value) == nil && value.Version == version {
			return true, nil
		}
	}
	return false, nil
}

func (s *Server) recordUpdateFailure(version string, failure error) {
	reason := "update failed"
	if failure != nil {
		reason = failure.Error()
	}
	details, _ := json.Marshal(map[string]string{"version": version, "reason": reason})
	s.logAudit(store.AuditEvent{Level: "error", Category: "system", Action: "update.failed", Source: "scheduler", ActorType: "system", Details: string(details), Success: false})
	log.Printf("ERROR: server update %s failed: %s", version, reason)
	if s.notifier != nil {
		s.notifier.UpdateFailed(version, reason)
	}
}

func (s *Server) dispatchWindowsRollbackNotice(notice map[string]string) {
	if s == nil {
		return
	}
	version := strings.TrimSpace(notice["version"])
	previousVersion := strings.TrimSpace(notice["previous_version"])
	failureStage := strings.TrimSpace(notice["failure_stage"])
	reason := strings.TrimSpace(notice["reason"])
	if version == "" || previousVersion == "" || failureStage == "" || reason == "" {
		log.Printf("WARNING: Windows rollback notification record is incomplete")
		return
	}
	if s.notifier == nil {
		return
	}
	localizedReason := i18n.TranslateFormat(s.cfg.Server.I18N.DefaultLanguage, "email.update_failed_context", map[string]string{
		"previous_version": previousVersion,
		"failure_stage":    failureStage,
		"reason":           reason,
	})
	s.notifier.UpdateFailed(version, localizedReason)
	if err := updater.AcknowledgeWindowsRollbackNotification(s.cfg.Paths.DataDir, version); err != nil {
		log.Printf("WARNING: could not remove Windows rollback notification marker for version %s: %v", version, err)
	}
}

func (s *Server) requestUpdateRestart() {
	if s == nil || s.updateRestart == nil {
		return
	}
	s.updateRestartOnce.Do(func() { close(s.updateRestart) })
}

func (s *Server) updateRestartRequested() bool {
	if s == nil || s.updateRestart == nil {
		return false
	}
	select {
	case <-s.updateRestart:
		return true
	default:
		return false
	}
}
