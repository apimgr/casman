//go:build !windows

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
	"syscall"
	"time"
)

type serverRollbackMetadata struct {
	Filename  string    `json:"filename"`
	Version   string    `json:"version"`
	GOOS      string    `json:"goos"`
	GOARCH    string    `json:"goarch"`
	OwnerUID  uint32    `json:"owner_uid"`
	OwnerGID  uint32    `json:"owner_gid"`
	Mode      uint32    `json:"mode"`
	SHA256    string    `json:"sha256"`
	CreatedAt time.Time `json:"created_at"`
}

// ApplyStagedServerUpdate verifies a staged release against GitHub and applies
// it before the root startup phase does any other work. A returned version and
// error identify a failed staged update while leaving the old binary running.
func ApplyStagedServerUpdate(dataDir, configDir, currentVersion, buildEpoch, channel string) (string, error) {
	if os.Geteuid() != 0 {
		return "", errors.New("staged server update requires root startup")
	}
	updateDir, binaryPath, staged, err := verifyStagedServerUpdate(dataDir, currentVersion, buildEpoch, channel)
	if err != nil {
		if updateDir != "" {
			removeStagedServerFiles(updateDir)
		}
		return staged.Version, err
	}
	if updateDir == "" || staged.Tag == "" {
		return "", nil
	}
	restart := func() error {
		if err := writeStartupUpdateNotice(updateDir, currentVersion, staged.Version); err != nil {
			return err
		}
		return RestartSelf()
	}
	_, err = applyVerifiedServerBinary(updateDir, configDir, binaryPath, currentVersion, staged.SHA256, true, restart)
	if err != nil {
		_ = os.Remove(filepath.Join(updateDir, "casman.update.notice.json"))
	}
	return staged.Version, err
}

func writeStartupUpdateNotice(updateDir, previousVersion, installedVersion string) error {
	content, err := json.Marshal(map[string]string{
		"previous_version":  previousVersion,
		"installed_version": installedVersion,
	})
	if err != nil {
		return err
	}
	path := filepath.Join(updateDir, "casman.update.notice.json")
	if err := writePrivateAtomic(path, append(content, '\n')); err != nil {
		return err
	}
	if err := os.Chmod(path, 0o644); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}

// InstallManualServerRelease downloads, verifies, installs, and restarts into
// the newest release selected by an explicit operator request.
func InstallManualServerRelease(ctx context.Context, release ServerRelease, dataDir, configDir, currentVersion, buildEpoch, channel string, _ UpdateRollbackAudit) error {
	if err := StageServerRelease(ctx, release, dataDir, nil); err != nil {
		return err
	}
	updateDir, binaryPath, staged, err := verifyStagedServerUpdate(dataDir, currentVersion, buildEpoch, channel)
	if err != nil {
		if updateDir != "" {
			removeStagedServerFiles(updateDir)
		}
		return err
	}
	if staged.Version == currentVersion {
		removeStagedServerFiles(updateDir)
		return errors.New("selected update is not newer than the installed server")
	}
	return installManualServerBinary(updateDir, configDir, binaryPath, staged.Version, staged.SHA256)
}

func verifyStagedServerUpdate(dataDir, currentVersion, buildEpoch, channel string) (string, string, stagedServerUpdate, error) {
	updateDir, err := existingUpdateDirectory(dataDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", "", stagedServerUpdate{}, nil
		}
		return "", "", stagedServerUpdate{}, err
	}
	versionBytes, err := readStagedServerVersionSelector(updateDir)
	if errors.Is(err, os.ErrNotExist) {
		for _, name := range []string{"casman.new", "casman.new.sha256", "casman.new.json"} {
			if _, statErr := os.Lstat(filepath.Join(updateDir, name)); !errors.Is(statErr, os.ErrNotExist) {
				return updateDir, "", stagedServerUpdate{}, errors.New("staged server version selector is missing")
			}
		}
		return updateDir, "", stagedServerUpdate{}, nil
	}
	if err != nil {
		return updateDir, "", stagedServerUpdate{}, fmt.Errorf("read staged server version selector: %w", err)
	}
	version, err := parseStagedServerVersionSelector(versionBytes)
	if err != nil {
		return updateDir, "", stagedServerUpdate{}, err
	}
	metadataPath := filepath.Join(updateDir, "casman.new.json")
	metadataBytes, err := readPrivateRegularFile(metadataPath, 16<<10)
	var staged stagedServerUpdate
	if err != nil {
		return updateDir, "", staged, fmt.Errorf("read staged server metadata: %w", err)
	}
	if err := json.Unmarshal(metadataBytes, &staged); err != nil {
		return updateDir, "", staged, fmt.Errorf("decode staged server metadata: %w", err)
	}
	if staged.GOOS != runtime.GOOS || staged.GOARCH != runtime.GOARCH || staged.Tag == "" || staged.Version == "" {
		return updateDir, "", staged, errors.New("staged update platform or version metadata is invalid")
	}
	if version != staged.Version || channel != staged.Channel || !validStagedServerVersion(version, channel) {
		return updateDir, "", staged, errors.New("staged version selector does not match the active update channel")
	}
	binaryPath := filepath.Join(updateDir, "casman.new")
	binaryInfo, err := os.Lstat(binaryPath)
	if err != nil || !binaryInfo.Mode().IsRegular() || binaryInfo.Mode()&os.ModeSymlink != 0 || binaryInfo.Size() <= 0 || binaryInfo.Size() > maxServerBinarySize {
		if err == nil {
			err = errors.New("staged server binary is not a supported regular file")
		}
		return updateDir, "", staged, fmt.Errorf("inspect staged server binary: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	release, releases, err := fetchServerReleaseByVersion(ctx, version, channel)
	if err != nil {
		return updateDir, "", staged, fmt.Errorf("verify staged server release version: %w", err)
	}
	if release.Version != version || release.Channel != channel {
		return updateDir, "", staged, errors.New("staged version does not match the official release metadata")
	}
	buildTime := parseBuildEpoch(buildEpoch)
	if !isServerReleaseNewer(release, releases, currentVersion, buildTime) {
		return updateDir, "", staged, errors.New("staged release is not newer than the running server")
	}
	client := NewServerReleaseClient(nil)
	expected, err := fetchServerChecksum(ctx, client.httpClient, release.ChecksumURL, release.AssetName)
	if err != nil {
		return updateDir, "", staged, fmt.Errorf("refetch official server checksum: %w", err)
	}
	if err := VerifyChecksum(binaryPath, expected); err != nil {
		return updateDir, "", staged, fmt.Errorf("verify staged server binary: %w", err)
	}
	if !strings.EqualFold(staged.SHA256, expected) {
		return updateDir, "", staged, errors.New("staged metadata checksum does not match the official release")
	}
	return updateDir, binaryPath, staged, nil
}

func fetchServerReleaseByVersion(ctx context.Context, version, channel string) (ServerRelease, []ServerRelease, error) {
	client := NewServerReleaseClient(nil)
	releases, err := client.Fetch(ctx)
	if err != nil {
		return ServerRelease{}, nil, err
	}
	for _, release := range releases {
		if release.Version == version && release.Channel == channel {
			if release.AssetURL == "" || release.ChecksumURL == "" {
				return ServerRelease{}, nil, errors.New("official release is missing its platform binary or checksum")
			}
			return release, releases, nil
		}
	}
	return ServerRelease{}, nil, fmt.Errorf("official release version %q was not found for channel %q", version, channel)
}

func readStagedServerVersionSelector(updateDir string) ([]byte, error) {
	path := filepath.Join(updateDir, stagedServerVersionSelector)
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), path)
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > 64 || info.Mode().Perm() != 0o600 {
		return nil, errors.New("staged server version selector is not a private regular file")
	}
	selectorUID, _, err := unixFileOwner(info)
	if err != nil {
		return nil, err
	}
	directoryInfo, err := os.Lstat(updateDir)
	if err != nil {
		return nil, err
	}
	directoryUID, _, err := unixFileOwner(directoryInfo)
	if err != nil {
		return nil, err
	}
	if selectorUID != directoryUID {
		return nil, errors.New("staged server version selector has an unexpected owner")
	}
	return io.ReadAll(io.LimitReader(file, 65))
}

func parseBuildEpoch(value string) time.Time {
	seconds, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
	if err != nil || seconds <= 0 {
		return time.Time{}
	}
	return time.Unix(seconds, 0).UTC()
}

func existingUpdateDirectory(dataDir string) (string, error) {
	if strings.TrimSpace(dataDir) == "" {
		return "", errors.New("server data directory is required")
	}
	root, err := filepath.Abs(dataDir)
	if err != nil {
		return "", err
	}
	rootInfo, err := os.Lstat(root)
	if err != nil {
		return "", err
	}
	if !rootInfo.IsDir() || rootInfo.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("server data directory must be a real directory")
	}
	updateDir := filepath.Join(root, "update")
	info, err := os.Lstat(updateDir)
	if err != nil {
		return "", err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("server update path must be a real directory")
	}
	return updateDir, nil
}

func readPrivateRegularFile(path string, limit int64) ([]byte, error) {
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

func applyVerifiedServerBinary(updateDir, configDir, stagedPath, version, expectedHash string, systemMode bool, restart func() error) (string, error) {
	return applyVerifiedServerBinaryWithHooks(updateDir, configDir, stagedPath, version, expectedHash, systemMode, restart, os.Executable, ReplaceBinary)
}

func applyVerifiedServerBinaryWithHooks(updateDir, configDir, stagedPath, version, expectedHash string, systemMode bool, restart func() error, executablePath func() (string, error), replaceBinary func(string, string) error) (string, error) {
	if executablePath == nil {
		executablePath = os.Executable
	}
	if replaceBinary == nil {
		replaceBinary = ReplaceBinary
	}
	executable, err := executablePath()
	if err != nil {
		removeStagedServerFiles(updateDir)
		return version, fmt.Errorf("locate installed server binary: %w", err)
	}
	info, err := os.Lstat(executable)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		removeStagedServerFiles(updateDir)
		if err == nil {
			err = errors.New("installed server binary is not a regular non-symlink file")
		}
		return version, fmt.Errorf("inspect installed server binary: %w", err)
	}
	ownerUID, ownerGID, err := unixFileOwner(info)
	if err != nil {
		removeStagedServerFiles(updateDir)
		return version, err
	}
	if !systemMode {
		if int(ownerUID) != os.Geteuid() {
			removeStagedServerFiles(updateDir)
			return version, errors.New("manual update requires the effective user to own the installed server binary")
		}
		if err := validateManualInstallDirectory(filepath.Dir(executable)); err != nil {
			removeStagedServerFiles(updateDir)
			return version, err
		}
	}
	rollbackSlot, err := openServerRollbackSlot(executable, configDir, systemMode, true)
	if err != nil {
		removeStagedServerFiles(updateDir)
		return version, fmt.Errorf("prepare protected rollback slot: %w", err)
	}
	previousMetadata, previousMetadataBytes, previousErr := readServerRollbackMetadata(rollbackSlot)
	if previousErr != nil && !errors.Is(previousErr, os.ErrNotExist) {
		removeStagedServerFiles(updateDir)
		return version, fmt.Errorf("read previous rollback slot: %w", previousErr)
	}
	if previousErr == nil {
		previousPath, pathErr := serverRollbackSnapshotPath(rollbackSlot, previousMetadata)
		if pathErr != nil {
			removeStagedServerFiles(updateDir)
			return version, pathErr
		}
		previousInfo, statErr := os.Lstat(previousPath)
		if statErr != nil || !previousInfo.Mode().IsRegular() || previousInfo.Mode()&os.ModeSymlink != 0 || previousInfo.Mode().Perm() != 0o600 {
			removeStagedServerFiles(updateDir)
			return version, errors.New("previous rollback snapshot is missing or invalid")
		}
		if err := VerifyChecksum(previousPath, previousMetadata.SHA256); err != nil {
			removeStagedServerFiles(updateDir)
			return version, fmt.Errorf("verify previous rollback snapshot: %w", err)
		}
	}
	currentMetadata, snapshotTemp, err := snapshotServerBinary(rollbackSlot, executable, version, info, ownerUID, ownerGID)
	if err != nil {
		removeStagedServerFiles(updateDir)
		return version, fmt.Errorf("write rollback snapshot: %w", err)
	}
	verifiedPath, err := copyVerifiedToInstallDirectory(stagedPath, filepath.Dir(executable), expectedHash)
	if err != nil {
		_ = os.Remove(snapshotTemp)
		removeStagedServerFiles(updateDir)
		return version, fmt.Errorf("prepare verified update binary: %w", err)
	}
	if err := os.Chown(verifiedPath, int(ownerUID), int(ownerGID)); err != nil {
		_ = os.Remove(verifiedPath)
		_ = os.Remove(snapshotTemp)
		removeStagedServerFiles(updateDir)
		return version, fmt.Errorf("set updated binary ownership: %w", err)
	}
	snapshotPath, snapshotBackup, err := activateServerRollbackSnapshot(rollbackSlot, currentMetadata, snapshotTemp, previousMetadataBytes, previousErr, expectedHash)
	if err != nil {
		_ = os.Remove(verifiedPath)
		removeStagedServerFiles(updateDir)
		return version, err
	}
	if err := replaceBinary(executable, verifiedPath); err != nil {
		_ = os.Remove(verifiedPath)
		restoreErr := restoreBinaryFromSnapshot(executable, snapshotPath, currentMetadata)
		storeErr := restoreServerRollbackSlot(rollbackSlot, snapshotPath, snapshotBackup, previousMetadataBytes, previousErr)
		removeStagedServerFiles(updateDir)
		if restoreErr != nil || storeErr != nil {
			return version, fmt.Errorf("replace installed server binary: %v; restore old binary: %w", err, errors.Join(restoreErr, storeErr))
		}
		return version, fmt.Errorf("replace installed server binary: %w", err)
	}
	removeStagedServerFiles(updateDir)
	if restart == nil {
		restart = RestartSelf
	}
	if err := restart(); err != nil {
		restoreErr := restoreBinaryFromSnapshot(executable, snapshotPath, currentMetadata)
		storeErr := restoreServerRollbackSlot(rollbackSlot, snapshotPath, snapshotBackup, previousMetadataBytes, previousErr)
		if restoreErr != nil || storeErr != nil {
			return version, fmt.Errorf("restart updated server: %v; restore old binary: %w", err, errors.Join(restoreErr, storeErr))
		}
		return version, fmt.Errorf("restart updated server: %w", err)
	}
	if snapshotBackup != "" {
		_ = os.Remove(snapshotBackup)
	}
	_ = os.Remove(rollbackSlot.journalPath)
	_ = syncDirectory(rollbackSlot.directory)
	if previousErr == nil && previousMetadata.Filename != currentMetadata.Filename {
		previousPath, _ := serverRollbackSnapshotPath(rollbackSlot, previousMetadata)
		_ = os.Remove(previousPath)
	}
	return version, nil
}

func installManualServerBinary(updateDir, configDir, stagedPath, version, expectedHash string) error {
	if err := validateManualInstall(); err != nil {
		removeStagedServerFiles(updateDir)
		return err
	}
	executable, err := os.Executable()
	if err != nil {
		removeStagedServerFiles(updateDir)
		return err
	}
	info, err := os.Lstat(executable)
	if err != nil {
		removeStagedServerFiles(updateDir)
		return err
	}
	ownerUID, _, err := unixFileOwner(info)
	if err != nil {
		removeStagedServerFiles(updateDir)
		return err
	}
	systemMode := os.Geteuid() == 0 && ownerUID == 0
	_, err = applyVerifiedServerBinary(updateDir, configDir, stagedPath, version, expectedHash, systemMode, RestartServer)
	return err
}

func copyVerifiedToInstallDirectory(source, directory, expectedHash string) (string, error) {
	temp, err := os.CreateTemp(directory, ".casman-update-*.tmp")
	if err != nil {
		return "", err
	}
	path := temp.Name()
	cleanup := func() { _ = os.Remove(path) }
	if err := temp.Chmod(0o600); err != nil {
		_ = temp.Close()
		cleanup()
		return "", err
	}
	input, err := os.Open(source)
	if err != nil {
		_ = temp.Close()
		cleanup()
		return "", err
	}
	_, copyErr := io.Copy(temp, input)
	inputCloseErr := input.Close()
	syncErr := temp.Sync()
	closeErr := temp.Close()
	if err := errors.Join(copyErr, inputCloseErr, syncErr, closeErr); err != nil {
		cleanup()
		return "", err
	}
	if err := VerifyChecksum(path, expectedHash); err != nil {
		cleanup()
		return "", err
	}
	return path, nil
}

func validateManualInstall() error {
	executable, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locate installed server binary: %w", err)
	}
	info, err := os.Lstat(executable)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("manual update requires an installed regular, non-symlink binary")
	}
	uid, _, err := unixFileOwner(info)
	if err != nil {
		return err
	}
	if int(uid) != os.Geteuid() {
		return errors.New("manual update requires the effective user to own the installed server binary")
	}
	return validateManualInstallDirectory(filepath.Dir(executable))
}

func validateManualInstallDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("manual update requires a real install directory")
	}
	uid, _, err := unixFileOwner(info)
	if err != nil {
		return err
	}
	if int(uid) != os.Geteuid() || info.Mode().Perm()&0o200 == 0 {
		return errors.New("manual update requires an install directory owned and writable by the effective user")
	}
	return nil
}

func checksumFile(path string) (string, error) {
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

func restorePreviousRollbackMetadata(dir string, content []byte, previousErr error) error {
	path := filepath.Join(dir, "rollback.json")
	if errors.Is(previousErr, os.ErrNotExist) {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	return writePrivateAtomic(path, content)
}

func restoreBinaryFromSnapshot(currentPath, snapshotPath string, metadata serverRollbackMetadata) error {
	verifiedPath, err := copyVerifiedToInstallDirectory(snapshotPath, filepath.Dir(currentPath), metadata.SHA256)
	if err != nil {
		return err
	}
	if err := os.Chown(verifiedPath, int(metadata.OwnerUID), int(metadata.OwnerGID)); err != nil {
		_ = os.Remove(verifiedPath)
		return err
	}
	if err := ReplaceBinary(currentPath, verifiedPath); err != nil {
		_ = os.Remove(verifiedPath)
		return err
	}
	if err := os.Chown(currentPath, int(metadata.OwnerUID), int(metadata.OwnerGID)); err != nil {
		return err
	}
	return os.Chmod(currentPath, os.FileMode(metadata.Mode))
}

func unixFileOwner(info os.FileInfo) (uint32, uint32, error) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, errors.New("filesystem does not expose numeric file ownership")
	}
	return stat.Uid, stat.Gid, nil
}

// RollbackServerBinary restores the previous protected snapshot and restarts.
func RollbackServerBinary(configDir string) error {
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	info, err := os.Lstat(executable)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("rollback requires an installed regular, non-symlink binary")
	}
	ownerUID, _, err := unixFileOwner(info)
	if err != nil {
		return err
	}
	systemMode := os.Geteuid() == 0 && ownerUID == 0
	slot, err := openServerRollbackSlot(executable, configDir, systemMode, false)
	if err != nil {
		return err
	}
	if err := validateManualInstall(); err != nil {
		return err
	}
	metadata, _, err := readServerRollbackMetadata(slot)
	if err != nil {
		return fmt.Errorf("read rollback metadata: %w", err)
	}
	if metadata.GOOS != runtime.GOOS || metadata.GOARCH != runtime.GOARCH {
		return errors.New("rollback binary is incompatible with this platform")
	}
	if metadata.Mode&^uint32(0o777) != 0 || metadata.Mode&0o111 == 0 {
		return errors.New("rollback metadata contains an invalid executable mode")
	}
	snapshotPath, err := serverRollbackSnapshotPath(slot, metadata)
	if err != nil {
		return err
	}
	snapshotInfo, err := os.Lstat(snapshotPath)
	if err != nil || !snapshotInfo.Mode().IsRegular() || snapshotInfo.Mode()&os.ModeSymlink != 0 {
		return errors.New("rollback snapshot is missing or is not a regular file")
	}
	if err := VerifyChecksum(snapshotPath, metadata.SHA256); err != nil {
		return fmt.Errorf("verify rollback snapshot: %w", err)
	}
	snapshotOwner, _, err := unixFileOwner(snapshotInfo)
	if err != nil || snapshotOwner != slot.ownerUID || snapshotInfo.Mode().Perm() != 0o600 {
		return errors.New("rollback snapshot ownership or permissions are invalid")
	}
	copyPath := filepath.Join(filepath.Dir(executable), "."+filepath.Base(executable)+fmt.Sprintf(".rollback-%d", time.Now().UTC().UnixNano()))
	if err := copyPrivateFile(snapshotPath, copyPath); err != nil {
		return fmt.Errorf("prepare rollback binary: %w", err)
	}
	if err := ReplaceBinary(executable, copyPath); err != nil {
		_ = os.Remove(copyPath)
		return fmt.Errorf("restore rollback binary: %w", err)
	}
	if err := os.Chown(executable, int(metadata.OwnerUID), int(metadata.OwnerGID)); err != nil {
		return err
	}
	if err := os.Chmod(executable, os.FileMode(metadata.Mode)); err != nil {
		return err
	}
	return RestartServer()
}

// CleanupServerRollbackSlot removes only unreferenced snapshots left by an
// update whose process replacement succeeded before cleanup could run.
func CleanupServerRollbackSlot(configDir string, systemMode bool) error {
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	slot, err := openServerRollbackSlot(executable, configDir, systemMode, false)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	metadata, _, err := readServerRollbackMetadata(slot)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	snapshotPath, err := serverRollbackSnapshotPath(slot, metadata)
	if err != nil {
		return err
	}
	snapshotInfo, err := os.Lstat(snapshotPath)
	if err != nil || !snapshotInfo.Mode().IsRegular() || snapshotInfo.Mode()&os.ModeSymlink != 0 || snapshotInfo.Mode().Perm() != 0o600 {
		return errors.New("rollback snapshot is missing or invalid")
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
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0o600 {
			return fmt.Errorf("unreferenced rollback snapshot %q is not a private regular file", name)
		}
		snapshotOwner, _, err := unixFileOwner(info)
		if err != nil || snapshotOwner != slot.ownerUID {
			return fmt.Errorf("unreferenced rollback snapshot %q has unexpected ownership", name)
		}
		if err := os.Remove(path); err != nil {
			return fmt.Errorf("remove unreferenced rollback snapshot %q: %w", name, err)
		}
	}
	return nil
}

func copyPrivateFile(source, destination string) error {
	input, err := os.Open(source)
	if err != nil {
		return err
	}
	defer func() { _ = input.Close() }()
	output, err := os.OpenFile(destination, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(output, input)
	syncErr := output.Sync()
	closeErr := output.Close()
	return errors.Join(copyErr, syncErr, closeErr)
}
