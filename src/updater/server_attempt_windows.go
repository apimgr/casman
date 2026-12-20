//go:build windows

package updater

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"github.com/casapps/casman/src/service"
	"golang.org/x/sys/windows"
	windowsvc "golang.org/x/sys/windows/svc"
)

type windowsUpdatePending struct {
	PreviousVersion  string `json:"previous_version"`
	AttemptedVersion string `json:"attempted_version"`
	InstallPath      string `json:"install_path"`
	Attempt          string `json:"attempt"`
	WriterSID        string `json:"writer_sid"`
}

type windowsRollbackNotification struct {
	PreviousVersion string `json:"previous_version"`
	Version         string `json:"version"`
	FailureStage    string `json:"failure_stage"`
	Reason          string `json:"reason"`
}

// WindowsUpdateIsPending reports whether startup still needs to finalize or roll back an update.
func WindowsUpdateIsPending(executable string) (bool, error) {
	absolute, err := filepath.Abs(executable)
	if err != nil {
		return false, err
	}
	absolute, err = filepath.EvalSymlinks(absolute)
	if err != nil {
		return false, err
	}
	info, err := os.Lstat(absolute + ".update-pending.json")
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() > 16<<10 {
		return false, errors.New("Windows update handoff record is invalid")
	}
	return true, nil
}

// BeginWindowsUpdateAttempt creates the protected one-shot SCM handoff record.
func BeginWindowsUpdateAttempt(executable, dataDir, previousVersion, attemptedVersion string) error {
	installPath, err := filepath.Abs(executable)
	if err != nil {
		return err
	}
	installPath, err = filepath.EvalSymlinks(installPath)
	if err != nil {
		return err
	}
	if strings.TrimSpace(previousVersion) == "" || strings.TrimSpace(attemptedVersion) == "" || filepath.Base(installPath) == "." {
		return errors.New("Windows update versions and install path are required")
	}
	writerSID, err := currentWindowsSID()
	if err != nil {
		return err
	}
	updateDir, err := prepareServerUpdateDirectory(dataDir)
	if err != nil {
		return err
	}
	readyPath := filepath.Join(updateDir, attemptedVersion+".ready")
	if err := os.Remove(readyPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove stale Windows update readiness marker: %w", err)
	}
	attemptPath := filepath.Join(updateDir, attemptedVersion+".attempt")
	consumedAttemptPath := attemptPath + ".consumed"
	for _, markerPath := range []string{attemptPath, consumedAttemptPath} {
		if _, err := os.Lstat(markerPath); err == nil {
			return errors.New("a Windows update attempt marker already exists")
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	record := windowsUpdatePending{
		PreviousVersion: previousVersion, AttemptedVersion: attemptedVersion,
		InstallPath: installPath, Attempt: attemptedVersion, WriterSID: writerSID.String(),
	}
	encoded, err := json.Marshal(record)
	if err != nil {
		return err
	}
	path := installPath + ".update-pending.json"
	if _, err := os.Lstat(path); err == nil {
		return errors.New("a Windows update is already pending")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := writeWindowsPrivateAtomic(path, append(encoded, '\n')); err != nil {
		return fmt.Errorf("write Windows update handoff record: %w", err)
	}
	if err := protectWindowsUpdatePendingFile(path); err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("protect Windows update handoff record: %w", err)
	}
	if err := writeWindowsAttemptMarker(attemptPath, attemptedVersion); err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("write one-shot Windows update attempt marker: %w", err)
	}
	return nil
}

// PrepareWindowsUpdateStartup consumes one candidate start, finalizes a ready
// update, or restores the previous binary after a failed candidate start.
func PrepareWindowsUpdateStartup(executable, dataDir, configDir, runningVersion string, elevated bool) (bool, error) {
	path, err := filepath.Abs(executable)
	if err != nil {
		return false, err
	}
	path, err = filepath.EvalSymlinks(path)
	if err != nil {
		return false, err
	}
	pendingPath := path + ".update-pending.json"
	info, err := os.Lstat(pendingPath)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() > 16<<10 {
		return false, errors.New("Windows update handoff record is not a regular bounded file")
	}
	data, err := readWindowsRegularFile(pendingPath, 16<<10)
	if err != nil {
		return false, err
	}
	var record windowsUpdatePending
	if err := json.Unmarshal(data, &record); err != nil {
		return false, errors.New("Windows update handoff record is invalid")
	}
	if record.AttemptedVersion == "" || record.Attempt != record.AttemptedVersion || record.PreviousVersion == "" || filepath.Clean(record.InstallPath) != filepath.Clean(path) {
		return false, errors.New("Windows update handoff record does not match the installed binary")
	}
	if err := verifyWindowsUpdatePendingOwner(pendingPath, record); err != nil {
		return false, err
	}
	updateDir, err := prepareServerUpdateDirectory(dataDir)
	if err != nil {
		return false, err
	}
	readyPath := filepath.Join(updateDir, record.AttemptedVersion+".ready")
	attemptPath := filepath.Join(updateDir, record.AttemptedVersion+".attempt")
	consumedAttemptPath := attemptPath + ".consumed"
	if record.AttemptedVersion == runningVersion {
		if _, err := os.Lstat(attemptPath); err == nil {
			if _, consumedErr := os.Lstat(consumedAttemptPath); !errors.Is(consumedErr, os.ErrNotExist) {
				return false, errors.New("Windows update attempt marker has already been consumed")
			}
			if !windowsUpdateAttemptMarker(attemptPath, record.AttemptedVersion) {
				return false, errors.New("Windows update attempt marker is invalid")
			}
			if err := os.Rename(attemptPath, consumedAttemptPath); err != nil {
				return false, fmt.Errorf("consume Windows update attempt marker: %w", err)
			}
			return true, nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return false, err
		}
		if _, err := os.Lstat(consumedAttemptPath); err == nil {
			if !windowsUpdateAttemptMarker(consumedAttemptPath, record.AttemptedVersion) {
				return false, errors.New("consumed Windows update attempt marker is invalid")
			}
			if windowsUpdateReady(readyPath, record.AttemptedVersion) {
				return false, nil
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return false, err
		}
	}
	if !elevated {
		return false, errors.New("an unhealthy Windows update requires an elevated startup for rollback")
	}
	serviceWasRunning, err := stopWindowsServiceForUpdate()
	if err != nil {
		return false, err
	}
	if err := recoverPendingWindowsUpdate(path, configDir, pendingPath, readyPath); err != nil {
		return false, fmt.Errorf("restore previous Windows server binary: %w", err)
	}
	if serviceWasRunning {
		if err := startWindowsServiceAfterUpdate(); err != nil {
			return false, err
		}
		return false, ErrWindowsUpdateRecovered
	}
	if err := RestartServer(); err != nil {
		return false, fmt.Errorf("restart restored Windows server binary: %w", err)
	}
	return false, ErrWindowsUpdateRecovered
}

func recoverPendingWindowsUpdate(executable, configDir, pendingPath, readyPath string) error {
	sid, err := currentWindowsSID()
	if err != nil {
		return err
	}
	owner, err := windowsOwner(executable)
	if err != nil || owner == nil {
		return errors.New("cannot verify installed binary owner during rollback")
	}
	_, metadataErr := os.Lstat(executable + ".previous.json")
	systemMode := metadataErr == nil || windows.GetCurrentProcessToken().IsElevated() && !owner.Equals(sid)
	slot, err := openWindowsRollbackSlot(executable, configDir, systemMode, false, sid)
	if err != nil {
		return err
	}
	metadata, _, err := readWindowsRollbackMetadata(slot)
	if err != nil {
		return err
	}
	snapshot, err := windowsRollbackSnapshotPath(slot, metadata)
	if err != nil {
		return err
	}
	if err := VerifyChecksum(snapshot, metadata.SHA256); err != nil {
		return fmt.Errorf("verify previous Windows server binary: %w", err)
	}
	if err := restoreWindowsSnapshot(executable, snapshot, metadata.SHA256); err != nil {
		return err
	}
	version := strings.TrimSuffix(filepath.Base(readyPath), ".ready")
	updateDir := filepath.Dir(readyPath)
	paths := []string{pendingPath, pendingPath + ".consumed", readyPath, filepath.Join(updateDir, version+".attempt"), filepath.Join(updateDir, version+".attempt.consumed"), snapshot, slot.metadataPath, slot.journalPath}
	if slot.system {
		paths = append(paths, windowsRollbackBackupPath(slot))
	}
	for _, path := range paths {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove completed Windows update recovery state: %w", err)
		}
	}
	return nil
}

func windowsUpdateAttemptMarker(path, version string) bool {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() > 128 {
		return false
	}
	data, err := readWindowsRegularFile(path, 128)
	if err != nil || strings.TrimSuffix(string(data), "\n") != version {
		return false
	}
	owner, err := windowsOwner(path)
	current, currentErr := currentWindowsSID()
	return err == nil && currentErr == nil && owner != nil && owner.Equals(current)
}

func writeWindowsAttemptMarker(path, version string) error {
	if strings.TrimSpace(version) == "" || filepath.Base(version) != version {
		return errors.New("Windows update attempt version is invalid")
	}
	if err := writeWindowsPrivateAtomic(path, []byte(version+"\n")); err != nil {
		return err
	}
	if err := protectWindowsUpdateReadyFile(path); err != nil {
		_ = os.Remove(path)
		return err
	}
	serviceSID, err := configuredWindowsServiceSID()
	if err != nil {
		_ = os.Remove(path)
		return err
	}
	if serviceSID != nil {
		if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, serviceSID, nil, nil, nil); err != nil {
			_ = os.Remove(path)
			return err
		}
	}
	return nil
}

// MarkWindowsUpdateReady records that the candidate bound and started serving.
func MarkWindowsUpdateReady(dataDir, version string) error {
	if strings.TrimSpace(version) == "" || filepath.Base(version) != version {
		return errors.New("Windows update version is invalid")
	}
	updateDir, err := prepareServerUpdateDirectory(dataDir)
	if err != nil {
		return err
	}
	path := filepath.Join(updateDir, version+".ready")
	if err := writeWindowsPrivateAtomic(path, []byte(version+"\n")); err != nil {
		return fmt.Errorf("write Windows update readiness marker: %w", err)
	}
	return protectWindowsUpdateReadyFile(path)
}

func stopWindowsServiceForUpdate() (bool, error) {
	manager := service.New("casman")
	status, err := manager.Status()
	if err != nil {
		if strings.Contains(status, "1060") || strings.Contains(strings.ToLower(status), "does not exist") {
			return false, nil
		}
		return false, fmt.Errorf("inspect Windows service state: %w", err)
	}
	state := windowsServiceState(status)
	if state == "STOPPED" {
		return false, nil
	}
	if state == "" {
		return false, errors.New("Windows service state is unrecognized")
	}
	if err := manager.Stop(); err != nil {
		return false, fmt.Errorf("stop Windows service for update: %w", err)
	}
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		status, err = manager.Status()
		if err != nil {
			return false, fmt.Errorf("wait for Windows service stop: %w", err)
		}
		if windowsServiceState(status) == "STOPPED" {
			return true, nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return false, errors.New("Windows service did not stop before update")
}

func windowsServiceState(status string) string {
	for _, line := range strings.Split(status, "\n") {
		fields := strings.Fields(strings.ToUpper(strings.TrimSpace(line)))
		if len(fields) >= 4 && fields[0] == "STATE" && fields[1] == ":" {
			return fields[len(fields)-1]
		}
	}
	return ""
}

func startWindowsServiceAfterUpdate() error {
	if err := service.New("casman").Start(); err != nil {
		return fmt.Errorf("start Windows service after update: %w", err)
	}
	return nil
}

func protectWindowsUpdatePendingFile(path string) error {
	if err := protectWindowsUpdateReadyFile(path); err != nil {
		return err
	}
	serviceSID, err := configuredWindowsServiceSID()
	if err != nil {
		return err
	}
	if serviceSID == nil {
		return nil
	}
	admins, err := windows.StringToSid("S-1-5-32-544")
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION, admins, nil, nil, nil)
}

func protectWindowsUpdateReadyFile(path string) error {
	sid, err := currentWindowsSID()
	if err != nil {
		return err
	}
	sddl := fmt.Sprintf("D:P(A;;FA;;;%s)(A;;FA;;;SY)(A;;FA;;;BA)", sid.String())
	serviceSID, err := configuredWindowsServiceSID()
	if err != nil {
		return fmt.Errorf("resolve Windows virtual service account: %w", err)
	}
	if serviceSID != nil {
		sddl = fmt.Sprintf("D:P(A;;FA;;;%s)(A;;FA;;;%s)(A;;FA;;;SY)(A;;FA;;;BA)", sid.String(), serviceSID.String())
	}
	descriptor, err := windows.SecurityDescriptorFromString(sddl)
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

func configuredWindowsServiceSID() (*windows.SID, error) {
	serviceSID, lookupErr := windowsServiceSID()
	if lookupErr == nil {
		return serviceSID, nil
	}
	isService, serviceErr := windowsvc.IsWindowsService()
	if serviceErr == nil && isService {
		return nil, lookupErr
	}
	if windows.GetCurrentProcessToken().IsElevated() {
		output, err := exec.Command("sc", "query", "casman").CombinedOutput()
		if err == nil || !strings.Contains(string(output), "1060") {
			return nil, lookupErr
		}
	}
	return nil, nil
}

func windowsUpdateReady(path, version string) bool {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() > 128 {
		return false
	}
	data, err := readWindowsRegularFile(path, 128)
	return err == nil && strings.TrimSpace(string(data)) == version
}

func waitForWindowsUpdateReady(path, version string, timeout time.Duration) error {
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		if windowsUpdateReady(path, version) {
			return nil
		}
		select {
		case <-deadline.C:
			return errors.New("candidate readiness deadline expired")
		case <-ticker.C:
		}
	}
}

func finalizeWindowsUpdateAttempt(pendingPath, readyPath, configDir string, elevated bool) error {
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	sid, err := currentWindowsSID()
	if err != nil {
		return err
	}
	owner, err := windowsOwner(executable)
	if err != nil || owner == nil {
		return errors.New("cannot verify installed binary owner while finalizing update")
	}
	systemMode := windows.GetCurrentProcessToken().IsElevated() && !owner.Equals(sid)
	if systemMode && !elevated {
		return errors.New("finalizing a system Windows update requires elevated startup")
	}
	slot, err := openWindowsRollbackSlot(executable, configDir, systemMode, false, sid)
	if err != nil {
		return err
	}
	metadata, _, err := readWindowsRollbackMetadata(slot)
	if err != nil {
		return err
	}
	snapshotPath, err := windowsRollbackSnapshotPath(slot, metadata)
	if err != nil {
		return err
	}
	version := strings.TrimSuffix(filepath.Base(readyPath), ".ready")
	updateDir := filepath.Dir(readyPath)
	paths := []string{
		snapshotPath, slot.metadataPath, slot.journalPath, pendingPath,
		pendingPath + ".consumed", readyPath,
		filepath.Join(updateDir, version+".attempt"),
		filepath.Join(updateDir, version+".attempt.consumed"),
	}
	if slot.system {
		paths = append(paths, windowsRollbackBackupPath(slot))
	}
	for _, path := range paths {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

// ReadWindowsRollbackNotification returns the pending one-shot rollback notice.
func ReadWindowsRollbackNotification(dataDir string) (map[string]string, bool, error) {
	updateDir, err := existingWindowsUpdateDirectory(dataDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	entries, err := os.ReadDir(updateDir)
	if err != nil {
		return nil, false, err
	}
	var marker string
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".rolled_back") {
			if marker == "" {
				marker = entry.Name()
			}
		}
	}
	if marker == "" {
		return nil, false, nil
	}
	version := strings.TrimSuffix(marker, ".rolled_back")
	if strings.TrimSpace(version) == "" || filepath.Base(version) != version || len(version) > 64 {
		return nil, false, errors.New("Windows rollback notification filename is invalid")
	}
	path := filepath.Join(updateDir, marker)
	info, err := os.Lstat(path)
	if err != nil {
		return nil, false, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() > 4096 {
		return nil, false, errors.New("Windows rollback notification is not a regular bounded file")
	}
	owner, err := windowsOwner(path)
	current, sidErr := currentWindowsSID()
	if err != nil || sidErr != nil || owner == nil || !owner.Equals(current) {
		return nil, false, errors.New("Windows rollback notification owner is invalid")
	}
	data, err := readWindowsRegularFile(path, 4096)
	if err != nil {
		return nil, false, err
	}
	var notice windowsRollbackNotification
	if err := json.Unmarshal(data, &notice); err != nil || notice.Version != version || strings.TrimSpace(notice.PreviousVersion) == "" || len(notice.PreviousVersion) > 64 || windowsRollbackReason(notice.FailureStage) == "" || notice.Reason != windowsRollbackReason(notice.FailureStage) {
		return nil, false, errors.New("Windows rollback notification contents are invalid")
	}
	return map[string]string{
		"previous_version": notice.PreviousVersion,
		"version":          notice.Version,
		"failure_stage":    notice.FailureStage,
		"reason":           notice.Reason,
	}, true, nil
}

// AcknowledgeWindowsRollbackNotification removes a notice after dispatch.
func AcknowledgeWindowsRollbackNotification(dataDir, attemptedVersion string) error {
	notice, found, err := ReadWindowsRollbackNotification(dataDir)
	if err != nil {
		return err
	}
	if !found {
		return nil
	}
	if notice["version"] != attemptedVersion {
		return errors.New("Windows rollback notification version does not match")
	}
	path := filepath.Join(dataDir, "update", attemptedVersion+".rolled_back")
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func writeWindowsRollbackNotification(updateDir string, notice windowsRollbackNotification) error {
	if strings.TrimSpace(notice.Version) == "" || filepath.Base(notice.Version) != notice.Version || windowsRollbackReason(notice.FailureStage) == "" || notice.Reason != windowsRollbackReason(notice.FailureStage) || strings.TrimSpace(notice.PreviousVersion) == "" {
		return errors.New("Windows rollback notification fields are invalid")
	}
	data, err := json.Marshal(notice)
	if err != nil {
		return err
	}
	path := filepath.Join(updateDir, notice.Version+".rolled_back")
	if err := writeWindowsPrivateAtomic(path, append(data, '\n')); err != nil {
		return err
	}
	if err := protectWindowsUpdateReadyFile(path); err != nil {
		_ = os.Remove(path)
		return err
	}
	owner, err := configuredWindowsServiceSID()
	if err != nil {
		_ = os.Remove(path)
		return err
	}
	if owner == nil {
		owner, err = currentWindowsSID()
		if err != nil {
			_ = os.Remove(path)
			return err
		}
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, owner, nil, nil, nil); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}

func verifyWindowsUpdatePendingOwner(path string, record windowsUpdatePending) error {
	owner, err := windowsOwner(path)
	if err != nil || owner == nil {
		return errors.New("Windows update handoff owner cannot be verified")
	}
	if record.WriterSID == "" {
		return errors.New("Windows update handoff writer identity is missing")
	}
	writer, err := windows.StringToSid(record.WriterSID)
	if err != nil {
		return errors.New("Windows update handoff writer identity is invalid")
	}
	system, _ := windows.StringToSid("S-1-5-18")
	admins, _ := windows.StringToSid("S-1-5-32-544")
	if owner.Equals(writer) || system != nil && owner.Equals(system) || admins != nil && owner.Equals(admins) {
		return nil
	}
	return errors.New("Windows update handoff owner is invalid")
}

func windowsServiceSID() (*windows.SID, error) {
	account, err := windows.UTF16PtrFromString(`NT SERVICE\casman`)
	if err != nil {
		return nil, err
	}
	var sidSize, domainSize uint32
	var use uint32
	_ = windows.LookupAccountName(nil, account, nil, &sidSize, nil, &domainSize, &use)
	if sidSize == 0 || domainSize == 0 {
		return nil, errors.New("Windows service account SID is unavailable")
	}
	sidBuffer := make([]byte, sidSize)
	domainBuffer := make([]uint16, domainSize)
	sid := (*windows.SID)(unsafe.Pointer(&sidBuffer[0]))
	if err := windows.LookupAccountName(nil, account, sid, &sidSize, &domainBuffer[0], &domainSize, &use); err != nil {
		return nil, err
	}
	return sid, nil
}
