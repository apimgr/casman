//go:build !windows

package updater

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestWriteStartupUpdateNotice(t *testing.T) {
	directory := t.TempDir()
	if err := writeStartupUpdateNotice(directory, "1.2.3", "1.2.4"); err != nil {
		t.Fatalf("writeStartupUpdateNotice() error = %v", err)
	}
	path := filepath.Join(directory, "casman.update.notice.json")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat() error = %v", err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("notice mode = %o, want 644", info.Mode().Perm())
	}
	var notice map[string]string
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &notice); err != nil {
		t.Fatal(err)
	}
	if notice["previous_version"] != "1.2.3" || notice["installed_version"] != "1.2.4" {
		t.Fatalf("notice = %v, want previous and installed release versions", notice)
	}
}

func TestVerifyStagedServerUpdateRejectsInactiveChannel(t *testing.T) {
	dataDir := t.TempDir()
	updateDir := filepath.Join(dataDir, "update")
	if err := os.Mkdir(updateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	metadata, err := json.Marshal(stagedServerUpdate{
		Version: "1.2.3", Tag: "v1.2.3", Channel: BranchStable,
		GOOS: runtime.GOOS, GOARCH: runtime.GOARCH,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(updateDir, "casman.new.json"), metadata, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(updateDir, stagedServerVersionSelector), []byte("1.2.3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, _, err = verifyStagedServerUpdate(dataDir, "1.2.2", "", BranchBeta)
	if err == nil || !strings.Contains(err.Error(), "active update channel") {
		t.Fatalf("verifyStagedServerUpdate() error = %v, want inactive-channel rejection", err)
	}
}

func TestCopyVerifiedToInstallDirectory(t *testing.T) {
	sourceDirectory := t.TempDir()
	installDirectory := t.TempDir()
	source := filepath.Join(sourceDirectory, "staged")
	content := []byte("verified update binary")
	if err := os.WriteFile(source, content, 0o600); err != nil {
		t.Fatal(err)
	}
	expected, err := checksumFile(source)
	if err != nil {
		t.Fatal(err)
	}
	copyPath, err := copyVerifiedToInstallDirectory(source, installDirectory, expected)
	if err != nil {
		t.Fatalf("copyVerifiedToInstallDirectory() error = %v", err)
	}
	if filepath.Dir(copyPath) != installDirectory {
		t.Fatalf("copied path directory = %q, want %q", filepath.Dir(copyPath), installDirectory)
	}
	got, err := os.ReadFile(copyPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, content) {
		t.Fatalf("copied bytes = %q, want %q", got, content)
	}
	wrongHash := "0" + expected[1:]
	if wrongHash == expected {
		wrongHash = "1" + expected[1:]
	}
	if _, err := copyVerifiedToInstallDirectory(source, installDirectory, wrongHash); err == nil {
		t.Fatal("copyVerifiedToInstallDirectory() accepted a mismatched digest")
	}
}

func TestValidateManualInstallDirectory(t *testing.T) {
	directory := t.TempDir()
	if err := validateManualInstallDirectory(directory); err != nil {
		t.Fatalf("validateManualInstallDirectory() error = %v", err)
	}
	if err := os.Chmod(directory, 0o500); err != nil {
		t.Fatal(err)
	}
	if err := validateManualInstallDirectory(directory); err == nil {
		t.Fatal("validateManualInstallDirectory() accepted a non-writable directory")
	}
}

func TestValidateManualInstallDirectoryRejectsSymlink(t *testing.T) {
	target := t.TempDir()
	link := filepath.Join(t.TempDir(), "install")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if err := validateManualInstallDirectory(link); err == nil {
		t.Fatal("validateManualInstallDirectory() accepted a symlink")
	}
}

func TestCleanupServerRollbackSlotKeepsReferencedSnapshot(t *testing.T) {
	configDir := t.TempDir()
	rollbackDir := filepath.Join(configDir, "update", "rollback")
	if err := os.MkdirAll(rollbackDir, 0o700); err != nil {
		t.Fatal(err)
	}
	activeName := "casman-current.bin"
	activePath := filepath.Join(rollbackDir, activeName)
	if err := os.WriteFile(activePath, []byte("active"), 0o600); err != nil {
		t.Fatal(err)
	}
	oldPath := filepath.Join(rollbackDir, "casman-orphan.bin")
	if err := os.WriteFile(oldPath, []byte("orphan"), 0o600); err != nil {
		t.Fatal(err)
	}
	activeHash, err := checksumFile(activePath)
	if err != nil {
		t.Fatal(err)
	}
	directoryInfo, err := os.Stat(rollbackDir)
	if err != nil {
		t.Fatal(err)
	}
	ownerUID, ownerGID, err := unixFileOwner(directoryInfo)
	if err != nil {
		t.Fatal(err)
	}
	metadata := serverRollbackMetadata{
		Filename: activeName, Version: "1.2.3", GOOS: runtime.GOOS, GOARCH: runtime.GOARCH,
		OwnerUID: ownerUID, OwnerGID: ownerGID, Mode: 0o755, SHA256: activeHash, CreatedAt: time.Now().UTC(),
	}
	content, err := json.Marshal(metadata)
	if err != nil {
		t.Fatal(err)
	}
	if err := writePrivateAtomic(filepath.Join(rollbackDir, "rollback.json"), append(content, '\n')); err != nil {
		t.Fatal(err)
	}
	if err := CleanupServerRollbackSlot(configDir, false); err != nil {
		t.Fatalf("CleanupServerRollbackSlot() error = %v", err)
	}
	if _, err := os.Stat(activePath); err != nil {
		t.Fatalf("active rollback snapshot missing: %v", err)
	}
	if _, err := os.Stat(oldPath); !os.IsNotExist(err) {
		t.Fatalf("orphan snapshot remains: stat error = %v", err)
	}
}

func TestRestoreBinaryFromSnapshotRestoresVerifiedBytes(t *testing.T) {
	installDir := t.TempDir()
	currentPath := filepath.Join(installDir, "casman")
	snapshotPath := filepath.Join(t.TempDir(), "snapshot")
	if err := os.WriteFile(currentPath, []byte("new binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	want := []byte("previous verified binary")
	if err := os.WriteFile(snapshotPath, want, 0o600); err != nil {
		t.Fatal(err)
	}
	hash, err := checksumFile(snapshotPath)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(currentPath)
	if err != nil {
		t.Fatal(err)
	}
	uid, gid, err := unixFileOwner(info)
	if err != nil {
		t.Fatal(err)
	}
	metadata := serverRollbackMetadata{OwnerUID: uid, OwnerGID: gid, Mode: 0o755, SHA256: hash}

	if err := restoreBinaryFromSnapshot(currentPath, snapshotPath, metadata); err != nil {
		t.Fatalf("restoreBinaryFromSnapshot() error = %v", err)
	}
	got, err := os.ReadFile(currentPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("restored bytes = %q, want %q", got, want)
	}
	info, err = os.Stat(currentPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o755 {
		t.Fatalf("restored mode = %o, want 755", info.Mode().Perm())
	}
}

func TestRestoreBinaryFromSnapshotRejectsCorruptSnapshotWithoutChangingInstall(t *testing.T) {
	currentPath := filepath.Join(t.TempDir(), "casman")
	snapshotPath := filepath.Join(t.TempDir(), "snapshot")
	installed := []byte("installed binary")
	if err := os.WriteFile(currentPath, installed, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(snapshotPath, []byte("corrupted snapshot"), 0o600); err != nil {
		t.Fatal(err)
	}
	metadata := serverRollbackMetadata{SHA256: "0000000000000000000000000000000000000000000000000000000000000000"}

	if err := restoreBinaryFromSnapshot(currentPath, snapshotPath, metadata); err == nil {
		t.Fatal("restoreBinaryFromSnapshot() accepted a snapshot with a mismatched digest")
	}
	got, err := os.ReadFile(currentPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, installed) {
		t.Fatalf("installed bytes after rejected rollback = %q, want %q", got, installed)
	}
}

func TestRestorePreviousRollbackMetadataPreservesPreviousSlot(t *testing.T) {
	rollbackDir := t.TempDir()
	if err := os.Chmod(rollbackDir, 0o700); err != nil {
		t.Fatal(err)
	}
	previous := []byte("{\"filename\":\"casman-previous.bin\"}\n")
	if err := writePrivateAtomic(filepath.Join(rollbackDir, "rollback.json"), []byte("replacement metadata\n")); err != nil {
		t.Fatal(err)
	}
	if err := restorePreviousRollbackMetadata(rollbackDir, previous, nil); err != nil {
		t.Fatalf("restorePreviousRollbackMetadata() error = %v", err)
	}
	got, err := os.ReadFile(filepath.Join(rollbackDir, "rollback.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, previous) {
		t.Fatalf("rollback metadata = %q, want previous slot %q", got, previous)
	}

	if err := restorePreviousRollbackMetadata(rollbackDir, nil, os.ErrNotExist); err != nil {
		t.Fatalf("restorePreviousRollbackMetadata() removing absent previous slot: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(rollbackDir, "rollback.json")); !os.IsNotExist(err) {
		t.Fatalf("rollback metadata remains after restoring absent slot: stat error = %v", err)
	}
}

func TestApplyVerifiedServerBinaryInstallsAndRetainsRollbackSnapshot(t *testing.T) {
	dataDir := t.TempDir()
	configDir := t.TempDir()
	updateDir := filepath.Join(dataDir, "update")
	if err := os.Mkdir(updateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	installDir := t.TempDir()
	installedPath := filepath.Join(installDir, "casman")
	oldBinary := []byte("old server binary")
	newBinary := []byte("new verified server binary")
	if err := os.WriteFile(installedPath, oldBinary, 0o755); err != nil {
		t.Fatal(err)
	}
	stagedPath := filepath.Join(updateDir, "casman.new")
	if err := os.WriteFile(stagedPath, newBinary, 0o600); err != nil {
		t.Fatal(err)
	}
	hash, err := checksumFile(stagedPath)
	if err != nil {
		t.Fatal(err)
	}
	var restarted bool
	gotVersion, err := applyVerifiedServerBinaryWithHooks(updateDir, configDir, stagedPath, "1.2.4", hash, false,
		func() error { restarted = true; return nil },
		func() (string, error) { return installedPath, nil },
		func(destination, source string) error { return os.Rename(source, destination) },
	)
	if err != nil {
		t.Fatalf("applyVerifiedServerBinaryWithHooks() error = %v", err)
	}
	if gotVersion != "1.2.4" || !restarted {
		t.Fatalf("version/restarted = %q/%t, want 1.2.4/true", gotVersion, restarted)
	}
	got, err := os.ReadFile(installedPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, newBinary) {
		t.Fatalf("installed bytes = %q, want %q", got, newBinary)
	}
	rollbackDir := filepath.Join(configDir, "update", "rollback")
	slot, err := openServerRollbackSlot(installedPath, configDir, false, false)
	if err != nil {
		t.Fatal(err)
	}
	metadata, _, err := readServerRollbackMetadata(slot)
	if err != nil {
		t.Fatalf("read installed rollback metadata: %v", err)
	}
	snapshot, err := os.ReadFile(filepath.Join(rollbackDir, metadata.Filename))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(snapshot, oldBinary) {
		t.Fatalf("rollback snapshot = %q, want %q", snapshot, oldBinary)
	}
	if slot.directory != rollbackDir {
		t.Fatalf("user rollback directory = %q, want configured private path %q", slot.directory, rollbackDir)
	}
	if _, err := os.Lstat(stagedPath); !os.IsNotExist(err) {
		t.Fatalf("staged binary remains after successful update: %v", err)
	}
}

func TestApplyVerifiedServerBinaryUsesSystemSidecarRollbackSlot(t *testing.T) {
	dataDir := t.TempDir()
	updateDir := filepath.Join(dataDir, "update")
	if err := os.Mkdir(updateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	installDir := t.TempDir()
	installedPath := filepath.Join(installDir, "casman")
	oldBinary := []byte("system server binary before update")
	newBinary := []byte("verified system server binary")
	if err := os.WriteFile(installedPath, oldBinary, 0o755); err != nil {
		t.Fatal(err)
	}
	stagedPath := filepath.Join(updateDir, "casman.new")
	if err := os.WriteFile(stagedPath, newBinary, 0o600); err != nil {
		t.Fatal(err)
	}
	hash, err := checksumFile(stagedPath)
	if err != nil {
		t.Fatal(err)
	}
	_, err = applyVerifiedServerBinaryWithHooks(updateDir, "", stagedPath, "1.2.4", hash, true,
		func() error { return nil },
		func() (string, error) { return installedPath, nil },
		func(destination, source string) error { return os.Rename(source, destination) },
	)
	if err != nil {
		t.Fatalf("applyVerifiedServerBinaryWithHooks() error = %v", err)
	}
	snapshotPath := installedPath + ".previous"
	metadataPath := installedPath + ".previous.json"
	for _, path := range []string{snapshotPath, metadataPath} {
		info, err := os.Lstat(path)
		if err != nil {
			t.Fatalf("system rollback sidecar %q missing: %v", path, err)
		}
		if info.Mode().Perm() != 0o600 || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			t.Fatalf("system rollback sidecar %q has unsafe mode/type: %v", path, info.Mode())
		}
	}
	snapshot, err := os.ReadFile(snapshotPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(snapshot, oldBinary) {
		t.Fatalf("system rollback snapshot = %q, want %q", snapshot, oldBinary)
	}
	metadataBytes, err := os.ReadFile(metadataPath)
	if err != nil {
		t.Fatal(err)
	}
	var metadata serverRollbackMetadata
	if err := json.Unmarshal(metadataBytes, &metadata); err != nil {
		t.Fatal(err)
	}
	if metadata.Filename != filepath.Base(snapshotPath) || metadata.Version != "1.2.4" || metadata.SHA256 != hashBytesForTest(t, oldBinary) {
		t.Fatalf("system rollback metadata = %#v", metadata)
	}
}

func TestApplyVerifiedServerBinarySystemReplacementFailurePreservesPreviousSidecars(t *testing.T) {
	dataDir := t.TempDir()
	updateDir := filepath.Join(dataDir, "update")
	if err := os.Mkdir(updateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	installDir := t.TempDir()
	installedPath := filepath.Join(installDir, "casman")
	installed := []byte("installed system binary")
	if err := os.WriteFile(installedPath, installed, 0o755); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(installedPath)
	if err != nil {
		t.Fatal(err)
	}
	uid, gid, err := unixFileOwner(info)
	if err != nil {
		t.Fatal(err)
	}
	priorSnapshot := []byte("prior system rollback binary")
	priorSnapshotPath := installedPath + ".previous"
	if err := os.WriteFile(priorSnapshotPath, priorSnapshot, 0o600); err != nil {
		t.Fatal(err)
	}
	priorMetadata := serverRollbackMetadata{
		Filename: filepath.Base(priorSnapshotPath), Version: "1.2.2", GOOS: runtime.GOOS, GOARCH: runtime.GOARCH,
		OwnerUID: uid, OwnerGID: gid, Mode: 0o755, SHA256: hashBytesForTest(t, priorSnapshot), CreatedAt: time.Now().UTC(),
	}
	priorMetadataBytes, err := json.Marshal(priorMetadata)
	if err != nil {
		t.Fatal(err)
	}
	priorMetadataBytes = append(priorMetadataBytes, '\n')
	priorMetadataPath := installedPath + ".previous.json"
	if err := writePrivateAtomic(priorMetadataPath, priorMetadataBytes); err != nil {
		t.Fatal(err)
	}
	stagedPath := filepath.Join(updateDir, "casman.new")
	if err := os.WriteFile(stagedPath, []byte("candidate system binary"), 0o600); err != nil {
		t.Fatal(err)
	}
	hash, err := checksumFile(stagedPath)
	if err != nil {
		t.Fatal(err)
	}
	_, err = applyVerifiedServerBinaryWithHooks(updateDir, "", stagedPath, "1.2.4", hash, true,
		func() error { return nil },
		func() (string, error) { return installedPath, nil },
		func(string, string) error { return os.ErrPermission },
	)
	if err == nil {
		t.Fatal("applyVerifiedServerBinaryWithHooks() succeeded after replacement failure")
	}
	gotInstalled, err := os.ReadFile(installedPath)
	if err != nil {
		t.Fatal(err)
	}
	gotSnapshot, err := os.ReadFile(priorSnapshotPath)
	if err != nil {
		t.Fatal(err)
	}
	gotMetadata, err := os.ReadFile(priorMetadataPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotInstalled, installed) || !bytes.Equal(gotSnapshot, priorSnapshot) || !bytes.Equal(gotMetadata, priorMetadataBytes) {
		t.Fatalf("failed replacement changed an existing binary or sidecar: installed=%q snapshot=%q metadata=%q", gotInstalled, gotSnapshot, gotMetadata)
	}
}

func TestRollbackActivationRecoveryRestoresPreviousSlotBeforeReplacement(t *testing.T) {
	installDir := t.TempDir()
	installedPath := filepath.Join(installDir, "casman")
	installed := []byte("installed binary")
	if err := os.WriteFile(installedPath, installed, 0o700); err != nil {
		t.Fatal(err)
	}
	configDir := t.TempDir()
	slot, err := openServerRollbackSlot(installedPath, configDir, false, true)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(installedPath)
	if err != nil {
		t.Fatal(err)
	}
	uid, gid, err := unixFileOwner(info)
	if err != nil {
		t.Fatal(err)
	}
	previous := []byte("previous rollback binary")
	previousMetadata := serverRollbackMetadata{
		Filename: "casman-v1.2.2-1.bin", Version: "1.2.2", GOOS: runtime.GOOS,
		GOARCH: runtime.GOARCH, OwnerUID: uid, OwnerGID: gid, Mode: 0o700,
		SHA256: hashBytesForTest(t, previous), CreatedAt: time.Now().UTC(),
	}
	previousPath := filepath.Join(slot.directory, previousMetadata.Filename)
	if err := os.WriteFile(previousPath, previous, 0o600); err != nil {
		t.Fatal(err)
	}
	previousMetadataBytes, err := json.Marshal(previousMetadata)
	if err != nil {
		t.Fatal(err)
	}
	previousMetadataBytes = append(previousMetadataBytes, '\n')
	if err := writePrivateAtomic(slot.metadataPath, previousMetadataBytes); err != nil {
		t.Fatal(err)
	}
	currentMetadata, tempPath, err := snapshotServerBinary(slot, installedPath, "1.2.3", info, uid, gid)
	if err != nil {
		t.Fatal(err)
	}
	candidateHash := hashBytesForTest(t, []byte("candidate binary"))
	newPath, _, err := activateServerRollbackSnapshot(slot, currentMetadata, tempPath, previousMetadataBytes, nil, candidateHash)
	if err != nil {
		t.Fatal(err)
	}
	if newPath == previousPath {
		t.Fatal("new user snapshot replaced the prior snapshot path")
	}
	recovered, err := openServerRollbackSlot(installedPath, configDir, false, false)
	if err != nil {
		t.Fatalf("recover interrupted activation: %v", err)
	}
	metadataBytes, err := os.ReadFile(recovered.metadataPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(metadataBytes, previousMetadataBytes) {
		t.Fatalf("prior rollback metadata after recovery = %q, want %q", metadataBytes, previousMetadataBytes)
	}
	gotPrevious, err := os.ReadFile(previousPath)
	if err != nil || !bytes.Equal(gotPrevious, previous) {
		t.Fatalf("prior rollback snapshot after recovery = %q, error = %v", gotPrevious, err)
	}
	if _, err := os.Lstat(newPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("uncommitted new snapshot remains after recovery: %v", err)
	}
	if _, err := os.Lstat(recovered.journalPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("activation journal remains after recovery: %v", err)
	}
}

func TestSystemRollbackActivationRecoveryRestoresPreviousSidecar(t *testing.T) {
	installDir := t.TempDir()
	installedPath := filepath.Join(installDir, "casman")
	installed := []byte("installed system binary")
	if err := os.WriteFile(installedPath, installed, 0o700); err != nil {
		t.Fatal(err)
	}
	slot, err := openServerRollbackSlot(installedPath, "", true, true)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(installedPath)
	if err != nil {
		t.Fatal(err)
	}
	uid, gid, err := unixFileOwner(info)
	if err != nil {
		t.Fatal(err)
	}
	previous := []byte("prior system rollback binary")
	previousMetadata := serverRollbackMetadata{
		Filename: slot.snapshotName, Version: "1.2.2", GOOS: runtime.GOOS,
		GOARCH: runtime.GOARCH, OwnerUID: uid, OwnerGID: gid, Mode: 0o700,
		SHA256: hashBytesForTest(t, previous), CreatedAt: time.Now().UTC(),
	}
	previousPath, err := serverRollbackSnapshotPath(slot, previousMetadata)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(previousPath, previous, 0o600); err != nil {
		t.Fatal(err)
	}
	previousMetadataBytes, err := json.Marshal(previousMetadata)
	if err != nil {
		t.Fatal(err)
	}
	previousMetadataBytes = append(previousMetadataBytes, '\n')
	if err := writePrivateAtomic(slot.metadataPath, previousMetadataBytes); err != nil {
		t.Fatal(err)
	}
	newMetadata, tempPath, err := snapshotServerBinary(slot, installedPath, "1.2.3", info, uid, gid)
	if err != nil {
		t.Fatal(err)
	}
	candidateHash := hashBytesForTest(t, []byte("candidate system binary"))
	if _, _, err := activateServerRollbackSnapshot(slot, newMetadata, tempPath, previousMetadataBytes, nil, candidateHash); err != nil {
		t.Fatal(err)
	}
	recovered, err := openServerRollbackSlot(installedPath, "", true, false)
	if err != nil {
		t.Fatalf("recover interrupted system activation: %v", err)
	}
	gotSnapshot, err := os.ReadFile(previousPath)
	if err != nil || !bytes.Equal(gotSnapshot, previous) {
		t.Fatalf("prior system snapshot after recovery = %q, error = %v", gotSnapshot, err)
	}
	gotMetadata, err := os.ReadFile(recovered.metadataPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotMetadata, previousMetadataBytes) {
		t.Fatalf("prior system metadata after recovery = %q, want %q", gotMetadata, previousMetadataBytes)
	}
	for _, path := range []string{recovered.journalPath, serverRollbackBackupPath(recovered)} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("transaction artifact %q remains after recovery: %v", path, err)
		}
	}
}

func TestRollbackActivationRecoveryKeepsSnapshotAfterReplacement(t *testing.T) {
	installDir := t.TempDir()
	installedPath := filepath.Join(installDir, "casman")
	installed := []byte("installed binary")
	if err := os.WriteFile(installedPath, installed, 0o700); err != nil {
		t.Fatal(err)
	}
	configDir := t.TempDir()
	slot, err := openServerRollbackSlot(installedPath, configDir, false, true)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(installedPath)
	if err != nil {
		t.Fatal(err)
	}
	uid, gid, err := unixFileOwner(info)
	if err != nil {
		t.Fatal(err)
	}
	currentMetadata, tempPath, err := snapshotServerBinary(slot, installedPath, "1.2.3", info, uid, gid)
	if err != nil {
		t.Fatal(err)
	}
	candidate := []byte("candidate binary")
	candidateHash := hashBytesForTest(t, candidate)
	newPath, _, err := activateServerRollbackSnapshot(slot, currentMetadata, tempPath, nil, os.ErrNotExist, candidateHash)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(installedPath, candidate, 0o700); err != nil {
		t.Fatal(err)
	}
	previous := serverRollbackMetadata{
		Filename: "casman-v1.2.2-1.bin", Version: "1.2.2", GOOS: runtime.GOOS,
		GOARCH: runtime.GOARCH, OwnerUID: uid, OwnerGID: gid, Mode: 0o700,
		SHA256: hashBytesForTest(t, []byte("previous rollback binary")), CreatedAt: time.Now().UTC(),
	}
	previousPath := filepath.Join(slot.directory, previous.Filename)
	if err := os.WriteFile(previousPath, []byte("previous rollback binary"), 0o600); err != nil {
		t.Fatal(err)
	}
	previousMetadata, err := json.Marshal(previous)
	if err != nil {
		t.Fatal(err)
	}
	journalBytes, err := os.ReadFile(slot.journalPath)
	if err != nil {
		t.Fatal(err)
	}
	journal, err := decodeRollbackActivationJournal(journalBytes)
	if err != nil {
		t.Fatal(err)
	}
	journal.HadPrevious = true
	journal.PreviousFilename = previous.Filename
	journal.PreviousMetadata = previousMetadata
	journalBytes, err = json.Marshal(journal)
	if err != nil {
		t.Fatal(err)
	}
	if err := writePrivateAtomic(slot.journalPath, append(journalBytes, '\n')); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(previousPath); err != nil {
		t.Fatal(err)
	}
	recovered, err := openServerRollbackSlot(installedPath, configDir, false, false)
	if err != nil {
		t.Fatalf("recover committed activation: %v", err)
	}
	metadata, _, err := readServerRollbackMetadata(recovered)
	if err != nil {
		t.Fatal(err)
	}
	if metadata.Filename != filepath.Base(newPath) || metadata.SHA256 != hashBytesForTest(t, installed) {
		t.Fatalf("committed rollback metadata = %#v", metadata)
	}
	if _, err := os.Lstat(recovered.journalPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("activation journal remains after commit recovery: %v", err)
	}
}

func TestRollbackRestoreKeepsRecoveryEvidenceOnSnapshotFailure(t *testing.T) {
	installDir := t.TempDir()
	installedPath := filepath.Join(installDir, "casman")
	if err := os.WriteFile(installedPath, []byte("installed binary"), 0o700); err != nil {
		t.Fatal(err)
	}
	slot, err := openServerRollbackSlot(installedPath, "", true, true)
	if err != nil {
		t.Fatal(err)
	}
	backupPath := serverRollbackBackupPath(slot)
	if err := os.Mkdir(backupPath, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writePrivateAtomic(slot.journalPath, []byte("transaction")); err != nil {
		t.Fatal(err)
	}
	err = restoreServerRollbackSlot(slot, filepath.Join(installDir, slot.snapshotName), backupPath, nil, nil)
	if err == nil {
		t.Fatal("restore succeeded with an unreadable transaction backup")
	}
	for _, path := range []string{slot.journalPath, backupPath} {
		if _, statErr := os.Lstat(path); statErr != nil {
			t.Errorf("recovery evidence %q was removed after restore failure: %v", path, statErr)
		}
	}
}

func hashBytesForTest(t *testing.T, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "hash-input")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	hash, err := checksumFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return hash
}

func TestApplyVerifiedServerBinaryFailedReplacementPreservesInstallAndRollbackSlot(t *testing.T) {
	dataDir := t.TempDir()
	configDir := t.TempDir()
	updateDir := filepath.Join(dataDir, "update")
	if err := os.Mkdir(updateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	installDir := t.TempDir()
	installedPath := filepath.Join(installDir, "casman")
	oldBinary := []byte("old server binary")
	if err := os.WriteFile(installedPath, oldBinary, 0o755); err != nil {
		t.Fatal(err)
	}
	rollbackDir := filepath.Join(configDir, "update", "rollback")
	if err := os.MkdirAll(rollbackDir, 0o700); err != nil {
		t.Fatal(err)
	}
	priorSnapshotName := "casman-prior.bin"
	priorSnapshotPath := filepath.Join(rollbackDir, priorSnapshotName)
	priorSnapshot := []byte("prior rollback binary")
	if err := os.WriteFile(priorSnapshotPath, priorSnapshot, 0o600); err != nil {
		t.Fatal(err)
	}
	priorHash, err := checksumFile(priorSnapshotPath)
	if err != nil {
		t.Fatal(err)
	}
	priorInfo, err := os.Stat(rollbackDir)
	if err != nil {
		t.Fatal(err)
	}
	uid, gid, err := unixFileOwner(priorInfo)
	if err != nil {
		t.Fatal(err)
	}
	priorMetadata := serverRollbackMetadata{
		Filename: priorSnapshotName, Version: "1.2.2", GOOS: runtime.GOOS, GOARCH: runtime.GOARCH,
		OwnerUID: uid, OwnerGID: gid, Mode: 0o755, SHA256: priorHash, CreatedAt: time.Now().UTC(),
	}
	priorMetadataBytes, err := json.Marshal(priorMetadata)
	if err != nil {
		t.Fatal(err)
	}
	metadataPath := filepath.Join(rollbackDir, "rollback.json")
	priorMetadataBytes = append(priorMetadataBytes, '\n')
	if err := writePrivateAtomic(metadataPath, priorMetadataBytes); err != nil {
		t.Fatal(err)
	}
	stagedPath := filepath.Join(updateDir, "casman.new")
	if err := os.WriteFile(stagedPath, []byte("candidate binary"), 0o600); err != nil {
		t.Fatal(err)
	}
	hash, err := checksumFile(stagedPath)
	if err != nil {
		t.Fatal(err)
	}
	_, err = applyVerifiedServerBinaryWithHooks(updateDir, configDir, stagedPath, "1.2.4", hash, false,
		func() error { return nil },
		func() (string, error) { return installedPath, nil },
		func(string, string) error { return os.ErrPermission },
	)
	if err == nil {
		t.Fatal("applyVerifiedServerBinaryWithHooks() succeeded after replacement failure")
	}
	got, err := os.ReadFile(installedPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, oldBinary) {
		t.Fatalf("installed bytes after failure = %q, want %q", got, oldBinary)
	}
	gotMetadata, err := os.ReadFile(metadataPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotMetadata, priorMetadataBytes) {
		t.Fatalf("prior rollback metadata changed: got %q, want %q", gotMetadata, priorMetadataBytes)
	}
	gotSnapshot, err := os.ReadFile(priorSnapshotPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotSnapshot, priorSnapshot) {
		t.Fatalf("prior rollback snapshot changed: got %q, want %q", gotSnapshot, priorSnapshot)
	}
	if _, err := os.Lstat(stagedPath); !os.IsNotExist(err) {
		t.Fatalf("staged binary remains after failed update: %v", err)
	}
}
