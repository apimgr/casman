//go:build windows

package updater

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/windows"
)

// UpdateRollbackError reports a manual update that entered rollback.
type UpdateRollbackError struct {
	PreviousVersion  string
	AttemptedVersion string
	FailureStage     string
	Reason           string
	RollbackFailed   bool
}

func (e *UpdateRollbackError) Error() string {
	if e == nil {
		return "server update rollback failed"
	}
	return e.Reason
}

type windowsRollbackMetadata struct {
	Filename  string    `json:"filename"`
	Version   string    `json:"version"`
	GOOS      string    `json:"goos"`
	GOARCH    string    `json:"goarch"`
	Mode      uint32    `json:"mode"`
	OwnerSID  string    `json:"owner_sid"`
	SHA256    string    `json:"sha256"`
	CreatedAt time.Time `json:"created_at"`
}

// Windows services never apply staged updates automatically.
func ApplyStagedServerUpdate(string, string, string, string, string) (string, error) { return "", nil }

// InstallManualServerRelease installs a verified release only when the current
// Windows user owns the executable and can write to its installation directory.
func InstallManualServerRelease(ctx context.Context, release ServerRelease, dataDir, configDir, currentVersion, buildEpoch, channel string, audit UpdateRollbackAudit) error {
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	pending, err := WindowsUpdateIsPending(executable)
	if err != nil {
		return fmt.Errorf("check pending Windows update: %w", err)
	}
	if pending {
		return errors.New("a prior Windows update is pending startup verification")
	}
	if audit == nil {
		return errors.New("manual Windows update requires an audit recorder")
	}
	if err := StageServerRelease(ctx, release, dataDir, nil); err != nil {
		return err
	}
	updateDir, stagedPath, staged, err := verifyWindowsStagedServerUpdate(dataDir, currentVersion, buildEpoch, channel)
	if err != nil {
		if updateDir != "" {
			removeStagedServerFiles(updateDir)
		}
		return err
	}
	defer removeStagedServerFiles(updateDir)
	if staged.Version == currentVersion {
		return errors.New("selected update is not newer than the installed server")
	}
	return installWindowsServerBinary(updateDir, configDir, stagedPath, currentVersion, staged.Version, staged.SHA256, audit)
}

func verifyWindowsStagedServerUpdate(dataDir, currentVersion, buildEpoch, channel string) (string, string, stagedServerUpdate, error) {
	updateDir, err := existingWindowsUpdateDirectory(dataDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", "", stagedServerUpdate{}, err
		}
		return "", "", stagedServerUpdate{}, err
	}
	selectorData, err := readWindowsRegularFile(filepath.Join(updateDir, stagedServerVersionSelector), 64)
	if err != nil {
		return updateDir, "", stagedServerUpdate{}, fmt.Errorf("read staged server version selector: %w", err)
	}
	selector, err := parseStagedServerVersionSelector(selectorData)
	if err != nil {
		return updateDir, "", stagedServerUpdate{}, err
	}
	metadataPath := filepath.Join(updateDir, "casman.new.json")
	data, err := readWindowsRegularFile(metadataPath, 16<<10)
	var staged stagedServerUpdate
	if err != nil {
		return updateDir, "", staged, fmt.Errorf("read staged server metadata: %w", err)
	}
	if err := json.Unmarshal(data, &staged); err != nil {
		return updateDir, "", staged, fmt.Errorf("decode staged server metadata: %w", err)
	}
	if staged.GOOS != runtime.GOOS || staged.GOARCH != runtime.GOARCH || staged.Version == "" || staged.Tag == "" {
		return updateDir, "", staged, errors.New("staged update platform or version metadata is invalid")
	}
	if selector != staged.Version || channel != staged.Channel || !validStagedServerVersion(selector, channel) {
		return updateDir, "", staged, errors.New("staged version selector does not match the active update channel")
	}
	binaryPath := filepath.Join(updateDir, "casman.new")
	binaryInfo, err := os.Lstat(binaryPath)
	if err != nil || !binaryInfo.Mode().IsRegular() || binaryInfo.Mode()&os.ModeSymlink != 0 || binaryInfo.Size() <= 0 || binaryInfo.Size() > maxServerBinarySize {
		return updateDir, "", staged, errors.New("staged server binary is missing or invalid")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	client := NewServerReleaseClient(nil)
	releases, err := client.Fetch(ctx)
	if err != nil {
		return updateDir, "", staged, err
	}
	var official ServerRelease
	for _, candidate := range releases {
		if candidate.Version == selector && candidate.Channel == channel {
			official = candidate
			break
		}
	}
	if official.TagName == "" || official.Version != selector || official.Channel != channel || official.AssetName != serverBinaryAssetName(runtime.GOOS, runtime.GOARCH) {
		return updateDir, "", staged, errors.New("staged release does not match the official release catalog")
	}
	buildTime := parseWindowsBuildEpoch(buildEpoch)
	newest, available, err := SelectServerRelease(releases, channel, currentVersion, buildTime, time.Now().UTC(), 0, false)
	if err != nil || !available || newest.TagName != staged.Tag {
		if err == nil {
			err = errors.New("staged release is no longer the newest eligible update")
		}
		return updateDir, "", staged, err
	}
	expected, err := fetchServerChecksum(ctx, client.httpClient, official.ChecksumURL, official.AssetName)
	if err != nil {
		return updateDir, "", staged, err
	}
	if err := VerifyChecksum(binaryPath, expected); err != nil {
		return updateDir, "", staged, err
	}
	if !strings.EqualFold(staged.SHA256, expected) {
		return updateDir, "", staged, errors.New("staged metadata checksum does not match the official release")
	}
	return updateDir, binaryPath, staged, nil
}

func parseWindowsBuildEpoch(value string) time.Time {
	seconds, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
	if err != nil || seconds <= 0 {
		return time.Time{}
	}
	return time.Unix(seconds, 0).UTC()
}

func existingWindowsUpdateDirectory(dataDir string) (string, error) {
	if strings.TrimSpace(dataDir) == "" {
		return "", errors.New("server data directory is required")
	}
	root, err := filepath.Abs(dataDir)
	if err != nil {
		return "", err
	}
	info, err := os.Lstat(root)
	if err != nil {
		return "", err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("server data directory must be a real directory")
	}
	updateDir := filepath.Join(root, "update")
	info, err = os.Lstat(updateDir)
	if err != nil {
		return "", err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("server update path must be a real directory")
	}
	return updateDir, nil
}

func readWindowsRegularFile(path string, limit int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() > limit {
		return nil, errors.New("file is not a supported regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	return io.ReadAll(io.LimitReader(file, limit+1))
}

func currentWindowsSID() (*windows.SID, error) {
	token, err := windows.OpenCurrentProcessToken()
	if err != nil {
		return nil, err
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil {
		return nil, err
	}
	return user.User.Sid, nil
}

func windowsOwner(path string) (*windows.SID, error) {
	descriptor, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return nil, err
	}
	owner, _, err := descriptor.Owner()
	return owner, err
}

func protectWindowsRollbackDirectory(path string) error {
	descriptor, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if err != nil {
		return err
	}
	acl, _, err := descriptor.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, acl, nil)
}

func validateWindowsManualInstall(executable string, currentSID *windows.SID) error {
	info, err := os.Lstat(executable)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("manual update requires an installed regular, non-symlink binary")
	}
	owner, err := windowsOwner(executable)
	if err != nil || owner == nil {
		return errors.New("manual update cannot verify the installed binary owner")
	}
	directory := filepath.Dir(executable)
	dirOwner, err := windowsOwner(directory)
	if err != nil || dirOwner == nil {
		return errors.New("manual update cannot verify the install directory owner")
	}
	if (!owner.Equals(currentSID) || !dirOwner.Equals(currentSID)) && !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("manual update requires ownership of the installed binary and directory, or an elevated administrator prompt")
	}
	probe, err := os.CreateTemp(directory, ".casman-update-permission-*.tmp")
	if err != nil {
		return fmt.Errorf("manual update requires a writable install directory: %w", err)
	}
	probePath := probe.Name()
	closeErr := probe.Close()
	removeErr := os.Remove(probePath)
	return errors.Join(closeErr, removeErr)
}

func installWindowsServerBinary(updateDir, configDir, stagedPath, previousVersion, newVersion, expectedHash string, audit UpdateRollbackAudit) error {
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	currentSID, err := currentWindowsSID()
	if err != nil {
		return err
	}
	if err := validateWindowsManualInstall(executable, currentSID); err != nil {
		removeStagedServerFiles(updateDir)
		return err
	}
	executableOwner, err := windowsOwner(executable)
	if err != nil || executableOwner == nil {
		return errors.New("manual update cannot verify the installed binary owner")
	}
	installDirOwner, err := windowsOwner(filepath.Dir(executable))
	if err != nil || installDirOwner == nil {
		return errors.New("manual update cannot verify the install directory owner")
	}
	systemMode := !executableOwner.Equals(currentSID) || !installDirOwner.Equals(currentSID)
	slot, err := openWindowsRollbackSlot(executable, configDir, systemMode, true, currentSID)
	if err != nil {
		return fmt.Errorf("prepare protected rollback slot: %w", err)
	}
	previousMetadata, previousMetadataBytes, previousErr := readWindowsRollbackMetadata(slot)
	if previousErr != nil && !errors.Is(previousErr, os.ErrNotExist) {
		return fmt.Errorf("read previous rollback slot: %w", previousErr)
	}
	var previousSnapshotPath string
	if previousErr == nil {
		previousSnapshotPath, err = windowsRollbackSnapshotPath(slot, previousMetadata)
		if err != nil {
			return err
		}
		if err := VerifyChecksum(previousSnapshotPath, previousMetadata.SHA256); err != nil {
			return fmt.Errorf("verify previous rollback snapshot: %w", err)
		}
	}
	installedInfo, err := os.Stat(executable)
	if err != nil {
		return err
	}
	snapshotName := slot.snapshotName
	if !slot.system {
		snapshotName = fmt.Sprintf("casman-%s-%d.bin", safeFileVersion(previousVersion), time.Now().UTC().UnixNano())
	}
	snapshotTemp := filepath.Join(slot.directory, fmt.Sprintf(".casman-rollback-%d.tmp", time.Now().UTC().UnixNano()))
	if err := copyWindowsFile(executable, snapshotTemp, 0o600); err != nil {
		return fmt.Errorf("save rollback snapshot: %w", err)
	}
	if err := protectWindowsRollbackFile(snapshotTemp); err != nil {
		_ = os.Remove(snapshotTemp)
		return fmt.Errorf("protect rollback snapshot: %w", err)
	}
	metadata := windowsRollbackMetadata{
		Filename: snapshotName, Version: previousVersion,
		GOOS: runtime.GOOS, GOARCH: runtime.GOARCH, Mode: uint32(installedInfo.Mode().Perm()),
		OwnerSID: currentSID.String(), CreatedAt: time.Now().UTC(),
	}
	metadata.SHA256, err = windowsChecksum(snapshotTemp)
	if err != nil {
		_ = os.Remove(snapshotTemp)
		return err
	}
	installCopy := filepath.Join(filepath.Dir(executable), ".casman-update-"+fmt.Sprint(time.Now().UTC().UnixNano())+".exe")
	if err := copyWindowsFile(stagedPath, installCopy, 0o700); err != nil {
		_ = os.Remove(snapshotTemp)
		return err
	}
	if err := VerifyChecksum(installCopy, expectedHash); err != nil {
		_ = os.Remove(installCopy)
		_ = os.Remove(snapshotTemp)
		return fmt.Errorf("verify install copy: %w", err)
	}
	if err := protectWindowsRollbackFile(installCopy); err != nil {
		_ = os.Remove(installCopy)
		_ = os.Remove(snapshotTemp)
		return fmt.Errorf("protect candidate binary: %w", err)
	}
	snapshotPath, err := windowsRollbackSnapshotPath(slot, metadata)
	if err != nil {
		_ = os.Remove(installCopy)
		_ = os.Remove(snapshotTemp)
		return err
	}
	backupPath := ""
	if slot.system && previousErr == nil {
		backupPath = windowsRollbackBackupPath(slot)
		if err := copyWindowsFile(previousSnapshotPath, backupPath, 0o600); err != nil {
			_ = os.Remove(installCopy)
			_ = os.Remove(snapshotTemp)
			return fmt.Errorf("preserve previous system rollback snapshot: %w", err)
		}
		if err := protectWindowsRollbackFile(backupPath); err != nil {
			_ = os.Remove(installCopy)
			_ = os.Remove(snapshotTemp)
			_ = os.Remove(backupPath)
			return err
		}
	} else if slot.system {
		if _, err := os.Lstat(snapshotPath); err == nil {
			_ = os.Remove(installCopy)
			_ = os.Remove(snapshotTemp)
			return errors.New("system rollback snapshot exists without valid metadata")
		} else if !errors.Is(err, os.ErrNotExist) {
			_ = os.Remove(installCopy)
			_ = os.Remove(snapshotTemp)
			return err
		}
	}
	journal := rollbackActivationJournal{Version: 1, CandidateSHA256: expectedHash, NewFilename: metadata.Filename}
	if previousErr == nil {
		journal.HadPrevious = true
		journal.PreviousFilename = previousMetadata.Filename
		journal.PreviousMetadata = append(json.RawMessage(nil), previousMetadataBytes...)
	}
	journalBytes, err := json.Marshal(journal)
	if err == nil {
		err = writeWindowsPrivateAtomic(slot.journalPath, append(journalBytes, '\n'))
	}
	if err != nil {
		_ = os.Remove(installCopy)
		_ = os.Remove(snapshotTemp)
		_ = os.Remove(backupPath)
		return fmt.Errorf("write rollback activation journal: %w", err)
	}
	if err := replaceWindowsRollbackFile(snapshotTemp, snapshotPath); err != nil {
		_ = recoverWindowsRollbackSlot(slot)
		_ = os.Remove(installCopy)
		_ = os.Remove(snapshotTemp)
		return fmt.Errorf("install rollback snapshot: %w", err)
	}
	if err := writeWindowsRollbackMetadata(slot, metadata); err != nil {
		_ = restoreWindowsRollbackSlot(slot, snapshotPath, backupPath, previousMetadataBytes, previousErr)
		_ = os.Remove(installCopy)
		return err
	}
	if err := BeginWindowsUpdateAttempt(executable, filepath.Dir(updateDir), previousVersion, newVersion); err != nil {
		_ = restoreWindowsSnapshot(executable, snapshotPath, metadata.SHA256)
		storeErr := restoreWindowsRollbackSlot(slot, snapshotPath, backupPath, previousMetadataBytes, previousErr)
		_ = os.Remove(installCopy)
		return errors.Join(err, storeErr)
	}
	serviceStopped, err := stopWindowsServiceForUpdate()
	if err != nil {
		_ = removeWindowsUpdateHandoff(executable, updateDir, newVersion)
		_ = restoreWindowsSnapshot(executable, snapshotPath, metadata.SHA256)
		storeErr := restoreWindowsRollbackSlot(slot, snapshotPath, backupPath, previousMetadataBytes, previousErr)
		_ = os.Remove(installCopy)
		return errors.Join(err, storeErr)
	}
	if err := ReplaceBinary(executable, installCopy); err != nil {
		_ = removeWindowsUpdateHandoff(executable, updateDir, newVersion)
		_ = os.Remove(installCopy)
		_ = restoreWindowsSnapshot(executable, snapshotPath, metadata.SHA256)
		storeErr := restoreWindowsRollbackSlot(slot, snapshotPath, backupPath, previousMetadataBytes, previousErr)
		if serviceStopped {
			storeErr = errors.Join(storeErr, startWindowsServiceAfterUpdate())
		}
		return errors.Join(err, storeErr)
	}
	if serviceStopped {
		if err := startWindowsServiceAfterUpdate(); err != nil {
			return rollbackUnhealthyWindowsCandidate(executable, configDir, updateDir, previousVersion, newVersion, "service_start", err, audit)
		}
		readyPath := filepath.Join(updateDir, newVersion+".ready")
		if err := waitForWindowsUpdateReady(readyPath, newVersion, 90*time.Second); err != nil {
			return rollbackUnhealthyWindowsCandidate(executable, configDir, updateDir, previousVersion, newVersion, "readiness", err, audit)
		}
		_ = audit("update.installed", map[string]string{
			"previous_version": previousVersion,
			"new_version":      newVersion,
		}, true)
		if err := finalizeWindowsUpdateAttempt(executable+".update-pending.json", readyPath, configDir, true); err != nil {
			return fmt.Errorf("candidate became ready but Windows update finalization failed: %w", err)
		}
		return nil
	}
	if err := RestartServer(); err != nil {
		_ = restoreWindowsSnapshot(executable, snapshotPath, metadata.SHA256)
		storeErr := restoreWindowsRollbackSlot(slot, snapshotPath, backupPath, previousMetadataBytes, previousErr)
		return errors.Join(err, storeErr)
	}
	if backupPath != "" {
		_ = os.Remove(backupPath)
	}
	_ = os.Remove(slot.journalPath)
	if previousErr == nil && previousMetadata.Filename != metadata.Filename {
		_ = os.Remove(previousSnapshotPath)
	}
	return fmt.Errorf("restart returned without replacing the current process for version %s", newVersion)
}

func rollbackUnhealthyWindowsCandidate(executable, configDir, updateDir, previousVersion, version, failureStage string, cause error, audit UpdateRollbackAudit) error {
	_ = cause
	details := map[string]string{
		"previous_version":  previousVersion,
		"attempted_version": version,
		"failure_stage":     failureStage,
		"reason":            windowsRollbackReason(failureStage),
	}
	startedAuditErr := audit("update.rollback_started", details, true)
	failed := func(stage, reason string) error {
		failureDetails := map[string]string{
			"previous_version":  previousVersion,
			"attempted_version": version,
			"failure_stage":     stage,
			"reason":            reason,
		}
		_ = audit("update.rollback_failed", failureDetails, false)
		return &UpdateRollbackError{PreviousVersion: previousVersion, AttemptedVersion: version, FailureStage: stage, Reason: reason, RollbackFailed: true}
	}
	pendingPath := executable + ".update-pending.json"
	pendingData, err := readWindowsRegularFile(pendingPath, 16<<10)
	var record windowsUpdatePending
	if err != nil || json.Unmarshal(pendingData, &record) != nil || record.AttemptedVersion != version {
		return failed("restore_binary", "Windows update rollback metadata could not be verified.")
	}
	previousVersion = record.PreviousVersion
	details["previous_version"] = previousVersion
	_, stopErr := stopWindowsServiceForUpdate()
	if stopErr != nil {
		return failed("stop_service", "The unhealthy server could not be stopped for rollback.")
	}
	readyPath := filepath.Join(updateDir, version+".ready")
	if rollbackErr := recoverPendingWindowsUpdate(executable, configDir, pendingPath, readyPath); rollbackErr != nil {
		return failed("restore_binary", "The previous server binary could not be restored.")
	}
	if startedAuditErr != nil {
		failure := failed("audit_log", "Rollback audit events could not be recorded.")
		_ = startWindowsServiceAfterUpdate()
		return failure
	}
	if err := audit("update.rolled_back", details, true); err != nil {
		failure := failed("audit_log", "Rollback audit events could not be recorded.")
		_ = startWindowsServiceAfterUpdate()
		return failure
	}
	if err := writeWindowsRollbackNotification(updateDir, windowsRollbackNotification{
		PreviousVersion: record.PreviousVersion, Version: record.AttemptedVersion,
		FailureStage: failureStage, Reason: windowsRollbackReason(failureStage),
	}); err != nil {
		failure := failed("notification_marker", "The rollback notification could not be recorded.")
		_ = startWindowsServiceAfterUpdate()
		return failure
	}
	if restartErr := startWindowsServiceAfterUpdate(); restartErr != nil {
		return failed("restart_service", "The previous server was restored but could not be restarted.")
	}
	return &UpdateRollbackError{PreviousVersion: record.PreviousVersion, AttemptedVersion: record.AttemptedVersion, FailureStage: failureStage, Reason: windowsRollbackReason(failureStage)}
}

func windowsRollbackReason(stage string) string {
	switch stage {
	case "service_start":
		return "The updated server could not be started and was rolled back."
	case "readiness":
		return "The updated server did not become ready and was rolled back."
	default:
		return ""
	}
}

func removeWindowsUpdateHandoff(executable, updateDir, version string) error {
	paths := []string{
		executable + ".update-pending.json",
		filepath.Join(updateDir, version+".attempt"),
		filepath.Join(updateDir, version+".attempt.consumed"),
		filepath.Join(updateDir, version+".ready"),
	}
	var result error
	for _, path := range paths {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			result = errors.Join(result, err)
		}
	}
	return result
}

func RollbackServerBinary(configDir string) error {
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	currentSID, err := currentWindowsSID()
	if err != nil {
		return err
	}
	owner, err := windowsOwner(executable)
	if err != nil || owner == nil {
		return errors.New("rollback cannot verify the installed binary owner")
	}
	directoryOwner, err := windowsOwner(filepath.Dir(executable))
	if err != nil || directoryOwner == nil {
		return errors.New("rollback cannot verify the install directory owner")
	}
	_, sidecarErr := os.Lstat(executable + ".previous.json")
	systemMode := sidecarErr == nil || windows.GetCurrentProcessToken().IsElevated() && (!owner.Equals(currentSID) || !directoryOwner.Equals(currentSID))
	slot, err := openWindowsRollbackSlot(executable, configDir, systemMode, false, currentSID)
	if err != nil {
		return err
	}
	metadata, _, err := readWindowsRollbackMetadata(slot)
	if err != nil {
		return fmt.Errorf("read rollback metadata: %w", err)
	}
	if err := validateWindowsManualInstall(executable, currentSID); err != nil {
		return err
	}
	snapshot, err := windowsRollbackSnapshotPath(slot, metadata)
	if err != nil {
		return err
	}
	snapshotInfo, err := os.Lstat(snapshot)
	if err != nil || !snapshotInfo.Mode().IsRegular() || snapshotInfo.Mode()&os.ModeSymlink != 0 {
		return errors.New("rollback snapshot is missing or invalid")
	}
	snapshotOwner, err := windowsOwner(snapshot)
	if err != nil || !snapshotOwner.Equals(slot.ownerSID) {
		return errors.New("rollback snapshot ownership is invalid")
	}
	if err := VerifyChecksum(snapshot, metadata.SHA256); err != nil {
		return err
	}
	if err := restoreWindowsSnapshot(executable, snapshot, metadata.SHA256); err != nil {
		return err
	}
	return RestartServer()
}

// CleanupServerRollbackSlot removes stale snapshots after a successful
// process replacement and keeps the metadata-referenced rollback target.
func CleanupServerRollbackSlot(configDir string, systemMode bool) error {
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	sid, err := currentWindowsSID()
	if err != nil {
		return err
	}
	slot, err := openWindowsRollbackSlot(executable, configDir, systemMode, false, sid)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	metadata, _, err := readWindowsRollbackMetadata(slot)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	snapshotPath, err := windowsRollbackSnapshotPath(slot, metadata)
	if err != nil {
		return err
	}
	if err := VerifyChecksum(snapshotPath, metadata.SHA256); err != nil {
		return fmt.Errorf("verify rollback snapshot during cleanup: %w", err)
	}
	if slot.system {
		return nil
	}
	entries, err := os.ReadDir(slot.directory)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		if name == metadata.Filename || !strings.HasPrefix(name, "casman-") || !strings.HasSuffix(name, ".bin") {
			continue
		}
		path := filepath.Join(slot.directory, name)
		fileInfo, err := os.Lstat(path)
		if err != nil || !fileInfo.Mode().IsRegular() || fileInfo.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("unreferenced rollback snapshot %q is not a regular file", name)
		}
		fileOwner, err := windowsOwner(path)
		if err != nil || !fileOwner.Equals(sid) {
			return fmt.Errorf("unreferenced rollback snapshot %q has unexpected ownership", name)
		}
		if err := os.Remove(path); err != nil {
			return fmt.Errorf("remove unreferenced rollback snapshot %q: %w", name, err)
		}
	}
	return nil
}

func restoreWindowsSnapshot(executable, snapshot, expectedHash string) error {
	copyPath := filepath.Join(filepath.Dir(executable), ".casman-rollback-"+fmt.Sprint(time.Now().UTC().UnixNano())+".exe")
	if err := copyWindowsFile(snapshot, copyPath, 0o700); err != nil {
		return err
	}
	if err := VerifyChecksum(copyPath, expectedHash); err != nil {
		_ = os.Remove(copyPath)
		return err
	}
	if err := ReplaceBinary(executable, copyPath); err != nil {
		_ = os.Remove(copyPath)
		return err
	}
	return nil
}

func restoreWindowsMetadata(path string, previous []byte, previousErr error) error {
	if errors.Is(previousErr, os.ErrNotExist) {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	return writePrivateAtomic(path, previous)
}

func copyWindowsFile(source, destination string, mode os.FileMode) error {
	input, err := os.Open(source)
	if err != nil {
		return err
	}
	defer func() { _ = input.Close() }()
	output, err := os.OpenFile(destination, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(output, input)
	syncErr := output.Sync()
	closeErr := output.Close()
	return errors.Join(copyErr, syncErr, closeErr)
}

func windowsChecksum(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = file.Close() }()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}
