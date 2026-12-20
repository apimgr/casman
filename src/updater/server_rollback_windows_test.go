//go:build windows

package updater

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func windowsTestHash(data []byte) string {
	hash := sha256.Sum256(data)
	return hex.EncodeToString(hash[:])
}

func TestWindowsUserRollbackSlotPersistsProtectedSnapshot(t *testing.T) {
	configDir := t.TempDir()
	sid, err := currentWindowsSID()
	if err != nil {
		t.Fatal(err)
	}
	slot, err := openWindowsRollbackSlot(filepath.Join(configDir, "casman.exe"), configDir, false, true, sid)
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(configDir, "update", "rollback"); slot.directory != want {
		t.Fatalf("rollback directory = %q, want %q", slot.directory, want)
	}

	snapshotPath := filepath.Join(slot.directory, "casman-v1.0.0-1.bin")
	if err := os.WriteFile(snapshotPath, []byte("previous binary"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := protectWindowsRollbackFile(snapshotPath); err != nil {
		t.Fatal(err)
	}
	hash, err := windowsChecksum(snapshotPath)
	if err != nil {
		t.Fatal(err)
	}
	metadata := windowsRollbackMetadata{
		Filename: filepath.Base(snapshotPath), Version: "v1.0.0", GOOS: runtime.GOOS,
		GOARCH: runtime.GOARCH, Mode: 0o700, OwnerSID: sid.String(), SHA256: hash,
		CreatedAt: time.Now().UTC(),
	}
	if err := writeWindowsRollbackMetadata(slot, metadata); err != nil {
		t.Fatal(err)
	}
	loaded, _, err := readWindowsRollbackMetadata(slot)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Filename != metadata.Filename || loaded.SHA256 != hash {
		t.Fatalf("loaded rollback metadata = %+v, want filename %q and digest %q", loaded, metadata.Filename, hash)
	}
	owner, err := windowsOwner(snapshotPath)
	if err != nil || !owner.Equals(sid) {
		t.Fatalf("snapshot owner = %v, error = %v; want %s", owner, err, sid.String())
	}
	if err := VerifyChecksum(snapshotPath, loaded.SHA256); err != nil {
		t.Fatalf("snapshot checksum validation failed: %v", err)
	}
}

func TestWindowsUpdateAttemptMarkerIsConsumedOnce(t *testing.T) {
	dataDir := t.TempDir()
	configDir := t.TempDir()
	updateDir := filepath.Join(dataDir, "update")
	if err := os.Mkdir(updateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	executable := filepath.Join(t.TempDir(), "casman.exe")
	if err := os.WriteFile(executable, []byte("candidate"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := BeginWindowsUpdateAttempt(executable, dataDir, "v1.2.2", "v1.2.3"); err != nil {
		t.Fatal(err)
	}
	started, err := PrepareWindowsUpdateStartup(executable, dataDir, configDir, "v1.2.3", false)
	if err != nil || !started {
		t.Fatalf("first candidate startup = (%t, %v), want (true, nil)", started, err)
	}
	if _, err := os.Lstat(filepath.Join(updateDir, "v1.2.3.attempt")); !os.IsNotExist(err) {
		t.Fatalf("unconsumed attempt marker remains: %v", err)
	}
	if !windowsUpdateAttemptMarker(filepath.Join(updateDir, "v1.2.3.attempt.consumed"), "v1.2.3") {
		t.Fatal("consumed attempt marker is missing or invalid")
	}
	if err := MarkWindowsUpdateReady(dataDir, "v1.2.3"); err != nil {
		t.Fatal(err)
	}
	started, err = PrepareWindowsUpdateStartup(executable, dataDir, configDir, "v1.2.3", false)
	if err != nil || started {
		t.Fatalf("ready candidate restart = (%t, %v), want (false, nil)", started, err)
	}
}

func TestWindowsRollbackNotificationIsValidatedAndAcknowledgedOnce(t *testing.T) {
	dataDir := t.TempDir()
	updateDir := filepath.Join(dataDir, "update")
	if err := os.Mkdir(updateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	notice := windowsRollbackNotification{
		PreviousVersion: "v1.2.2", Version: "v1.2.3", FailureStage: "readiness",
		Reason: "The updated server did not become ready and was rolled back.",
	}
	if err := writeWindowsRollbackNotification(updateDir, notice); err != nil {
		t.Fatal(err)
	}
	values, found, err := ReadWindowsRollbackNotification(dataDir)
	if err != nil || !found {
		t.Fatalf("read rollback notification = (%v, %t, %v), want found", values, found, err)
	}
	if values["previous_version"] != "v1.2.2" || values["version"] != "v1.2.3" || values["failure_stage"] != "readiness" {
		t.Fatalf("rollback notification values = %#v", values)
	}
	if err := AcknowledgeWindowsRollbackNotification(dataDir, "v1.2.2"); err == nil {
		t.Fatal("acknowledged a notification for a different version")
	}
	values, found, err = ReadWindowsRollbackNotification(dataDir)
	if err != nil || !found || values["version"] != "v1.2.3" {
		t.Fatalf("mismatched acknowledgement removed notification: values=%v found=%t err=%v", values, found, err)
	}
	if err := AcknowledgeWindowsRollbackNotification(dataDir, "v1.2.3"); err != nil {
		t.Fatal(err)
	}
	if _, found, err := ReadWindowsRollbackNotification(dataDir); err != nil || found {
		t.Fatalf("notification remains after acknowledgement: found=%t err=%v", found, err)
	}
	serviceStartNotice := windowsRollbackNotification{
		PreviousVersion: "v1.2.3", Version: "v1.2.4", FailureStage: "service_start",
		Reason: windowsRollbackReason("service_start"),
	}
	if err := writeWindowsRollbackNotification(updateDir, serviceStartNotice); err != nil {
		t.Fatal(err)
	}
	values, found, err = ReadWindowsRollbackNotification(dataDir)
	if err != nil || !found || values["failure_stage"] != "service_start" {
		t.Fatalf("service-start rollback notification = (%v, %t, %v)", values, found, err)
	}
}

func TestWindowsRollbackNotificationRejectsUnsafePayload(t *testing.T) {
	dataDir := t.TempDir()
	updateDir := filepath.Join(dataDir, "update")
	if err := os.Mkdir(updateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(updateDir, "v1.2.3.rolled_back")
	unsafe := windowsRollbackNotification{
		PreviousVersion: "v1.2.2", Version: "v1.2.3", FailureStage: "readiness",
		Reason: `failed at C:\Program Files\casman\casman.exe`,
	}
	data, err := json.Marshal(unsafe)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeWindowsPrivateAtomic(path, append(data, '\n')); err != nil {
		t.Fatal(err)
	}
	if _, found, err := ReadWindowsRollbackNotification(dataDir); err == nil || found {
		t.Fatalf("unsafe notification accepted: found=%t err=%v", found, err)
	}
}

func TestWindowsRollbackActivationRecoversBeforeReplacement(t *testing.T) {
	configDir := t.TempDir()
	installedPath := filepath.Join(configDir, "casman.exe")
	installed := []byte("installed binary")
	candidate := []byte("candidate binary")
	if err := os.WriteFile(installedPath, installed, 0o700); err != nil {
		t.Fatal(err)
	}
	sid, err := currentWindowsSID()
	if err != nil {
		t.Fatal(err)
	}
	slot, err := openWindowsRollbackSlot(installedPath, configDir, false, true, sid)
	if err != nil {
		t.Fatal(err)
	}
	previousBytes := []byte("previous rollback binary")
	previous := windowsRollbackMetadata{
		Filename: "casman-v1.2.2-1.bin", Version: "1.2.2", GOOS: runtime.GOOS,
		GOARCH: runtime.GOARCH, Mode: 0o700, OwnerSID: sid.String(),
		SHA256: windowsTestHash(previousBytes), CreatedAt: time.Now().UTC(),
	}
	previousPath := filepath.Join(slot.directory, previous.Filename)
	if err := os.WriteFile(previousPath, previousBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := protectWindowsRollbackFile(previousPath); err != nil {
		t.Fatal(err)
	}
	previousMetadataBytes, err := json.Marshal(previous)
	if err != nil {
		t.Fatal(err)
	}
	previousMetadataBytes = append(previousMetadataBytes, '\n')
	newBytes := installed
	newMetadata := windowsRollbackMetadata{
		Filename: "casman-v1.2.3-2.bin", Version: "1.2.3", GOOS: runtime.GOOS,
		GOARCH: runtime.GOARCH, Mode: 0o700, OwnerSID: sid.String(),
		SHA256: windowsTestHash(newBytes), CreatedAt: time.Now().UTC(),
	}
	newPath := filepath.Join(slot.directory, newMetadata.Filename)
	if err := os.WriteFile(newPath, newBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := protectWindowsRollbackFile(newPath); err != nil {
		t.Fatal(err)
	}
	if err := writeWindowsRollbackMetadata(slot, newMetadata); err != nil {
		t.Fatal(err)
	}
	journal := rollbackActivationJournal{
		Version: 1, CandidateSHA256: windowsTestHash(candidate), NewFilename: newMetadata.Filename,
		HadPrevious: true, PreviousFilename: previous.Filename, PreviousMetadata: json.RawMessage(previousMetadataBytes),
	}
	journalBytes, err := json.Marshal(journal)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeWindowsPrivateAtomic(slot.journalPath, append(journalBytes, '\n')); err != nil {
		t.Fatal(err)
	}
	recovered, err := openWindowsRollbackSlot(installedPath, configDir, false, false, sid)
	if err != nil {
		t.Fatalf("recover interrupted activation: %v", err)
	}
	gotMetadata, err := os.ReadFile(recovered.metadataPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotMetadata) != string(previousMetadataBytes) {
		t.Fatalf("prior metadata after recovery = %q, want %q", gotMetadata, previousMetadataBytes)
	}
	if _, err := os.Lstat(newPath); !os.IsNotExist(err) {
		t.Fatalf("uncommitted snapshot remains after recovery: %v", err)
	}
}

func TestWindowsRollbackActivationFinalizesAfterReplacement(t *testing.T) {
	configDir := t.TempDir()
	installedPath := filepath.Join(configDir, "casman.exe")
	installed := []byte("installed binary")
	candidate := []byte("candidate binary")
	if err := os.WriteFile(installedPath, candidate, 0o700); err != nil {
		t.Fatal(err)
	}
	sid, err := currentWindowsSID()
	if err != nil {
		t.Fatal(err)
	}
	slot, err := openWindowsRollbackSlot(installedPath, configDir, false, true, sid)
	if err != nil {
		t.Fatal(err)
	}
	previousBytes := []byte("previous rollback binary")
	previous := windowsRollbackMetadata{
		Filename: "casman-v1.2.2-1.bin", Version: "1.2.2", GOOS: runtime.GOOS,
		GOARCH: runtime.GOARCH, Mode: 0o700, OwnerSID: sid.String(),
		SHA256: windowsTestHash(previousBytes), CreatedAt: time.Now().UTC(),
	}
	previousPath := filepath.Join(slot.directory, previous.Filename)
	if err := os.WriteFile(previousPath, previousBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := protectWindowsRollbackFile(previousPath); err != nil {
		t.Fatal(err)
	}
	newMetadata := windowsRollbackMetadata{
		Filename: "casman-v1.2.3-2.bin", Version: "1.2.3", GOOS: runtime.GOOS,
		GOARCH: runtime.GOARCH, Mode: 0o700, OwnerSID: sid.String(),
		SHA256: windowsTestHash(installed), CreatedAt: time.Now().UTC(),
	}
	newPath := filepath.Join(slot.directory, newMetadata.Filename)
	if err := os.WriteFile(newPath, installed, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := protectWindowsRollbackFile(newPath); err != nil {
		t.Fatal(err)
	}
	if err := writeWindowsRollbackMetadata(slot, newMetadata); err != nil {
		t.Fatal(err)
	}
	previousMetadataBytes, err := json.Marshal(previous)
	if err != nil {
		t.Fatal(err)
	}
	journal := rollbackActivationJournal{
		Version: 1, CandidateSHA256: windowsTestHash(candidate), NewFilename: newMetadata.Filename,
		HadPrevious: true, PreviousFilename: previous.Filename, PreviousMetadata: json.RawMessage(previousMetadataBytes),
	}
	journalBytes, err := json.Marshal(journal)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeWindowsPrivateAtomic(slot.journalPath, append(journalBytes, '\n')); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(previousPath); err != nil {
		t.Fatal(err)
	}
	recovered, err := openWindowsRollbackSlot(installedPath, configDir, false, false, sid)
	if err != nil {
		t.Fatalf("finalize committed activation: %v", err)
	}
	metadata, _, err := readWindowsRollbackMetadata(recovered)
	if err != nil {
		t.Fatal(err)
	}
	if metadata.Filename != newMetadata.Filename {
		t.Fatalf("current rollback filename = %q, want %q", metadata.Filename, newMetadata.Filename)
	}
	if _, err := os.Lstat(previousPath); !os.IsNotExist(err) {
		t.Fatalf("previous snapshot remains after commit recovery: %v", err)
	}
}

func TestWindowsRollbackRestoreKeepsRecoveryEvidenceOnSnapshotFailure(t *testing.T) {
	directory := t.TempDir()
	sid, err := currentWindowsSID()
	if err != nil {
		t.Fatal(err)
	}
	slot := windowsRollbackSlot{
		directory: directory, metadataPath: filepath.Join(directory, "rollback.json"),
		journalPath: filepath.Join(directory, "rollback.transaction.json"), ownerSID: sid,
	}
	backupPath := windowsRollbackBackupPath(windowsRollbackSlot{
		directory: directory, snapshotName: "casman.exe.previous",
	})
	if err := os.Mkdir(backupPath, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeWindowsPrivateAtomic(slot.journalPath, []byte("transaction")); err != nil {
		t.Fatal(err)
	}
	err = restoreWindowsRollbackSlot(slot, filepath.Join(directory, "casman.exe.previous"), backupPath, nil, nil)
	if err == nil {
		t.Fatal("restore succeeded with an unreadable transaction backup")
	}
	for _, path := range []string{slot.journalPath, backupPath} {
		if _, statErr := os.Lstat(path); statErr != nil {
			t.Errorf("recovery evidence %q was removed after restore failure: %v", path, statErr)
		}
	}
}

func TestWindowsUserRollbackRejectsSymlinkedUpdateParent(t *testing.T) {
	configDir := t.TempDir()
	sid, err := currentWindowsSID()
	if err != nil {
		t.Fatal(err)
	}
	target := t.TempDir()
	if err := os.Symlink(target, filepath.Join(configDir, "update")); err != nil {
		t.Skipf("creating a directory symlink is unavailable: %v", err)
	}
	if _, err := openWindowsRollbackSlot(filepath.Join(configDir, "casman.exe"), configDir, false, false, sid); err == nil {
		t.Fatal("openWindowsRollbackSlot accepted a symlinked update parent")
	}
}
