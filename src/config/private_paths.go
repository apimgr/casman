package config

import (
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

func enforcePrivate(paths PathConfig) error {
	if err := EnforceConfigPrivatePaths(paths.ConfigDir); err != nil {
		return err
	}
	privatePaths := []string{
		filepath.Join(paths.DataDir, "security"),
		filepath.Join(paths.DataDir, "assets"),
		filepath.Join(paths.DataDir, "tor"),
	}
	if runtime.GOOS == "windows" {
		if !isPrivilegedContext() {
			return nil
		}
		for _, path := range privatePaths {
			path, err := resolvePrivatePath(path)
			if err != nil || path == "" {
				if err != nil {
					return err
				}
				continue
			}
			if _, err := os.Lstat(path); os.IsNotExist(err) {
				continue
			} else if err != nil {
				return fmt.Errorf("inspect private path %s: %w", path, err)
			}
			args := []string{path, "/inheritance:r", "/grant:r", `NT SERVICE\` + ProjectName + ":(OI)(CI)F", "NT AUTHORITY\\SYSTEM:(OI)(CI)F", "BUILTIN\\Administrators:(OI)(CI)F", "/T", "/C", "/Q"}
			if output, err := exec.Command("icacls", args...).CombinedOutput(); err != nil {
				return fmt.Errorf("secure private path %s with icacls: %w: %s", path, err, strings.TrimSpace(string(output)))
			}
		}
		return nil
	}
	for _, path := range privatePaths {
		resolved, err := resolvePrivatePath(path)
		if err != nil {
			return err
		}
		if resolved == "" {
			continue
		}
		if err := enforcePrivateTree(resolved); err != nil {
			return err
		}
	}
	return nil
}

// EnforceConfigPrivatePaths applies private permissions before configuration
// values are read to resolve the remaining app paths.
func EnforceConfigPrivatePaths(configDir string) error {
	privatePaths := []string{
		filepath.Join(configDir, "server.yml"),
		filepath.Join(configDir, "secrets.yml"),
		filepath.Join(configDir, "assets"),
		filepath.Join(configDir, "ssl"),
		filepath.Join(configDir, "tor"),
		filepath.Join(configDir, "i2p"),
		filepath.Join(configDir, "security"),
	}
	if runtime.GOOS == "windows" {
		if !isPrivilegedContext() {
			return nil
		}
		privatePaths = append(privatePaths, ConfigAreaDir(configDir))
		for _, path := range privatePaths {
			resolved, err := resolvePrivatePath(path)
			if err != nil || resolved == "" {
				if err != nil {
					return err
				}
				continue
			}
			args := []string{resolved, "/inheritance:r", "/grant:r", `NT SERVICE\` + ProjectName + ":(OI)(CI)F", "NT AUTHORITY\\SYSTEM:(OI)(CI)F", "BUILTIN\\Administrators:(OI)(CI)F", "/T", "/C", "/Q"}
			if output, err := exec.Command("icacls", args...).CombinedOutput(); err != nil {
				return fmt.Errorf("secure private path %s with icacls: %w: %s", path, err, strings.TrimSpace(string(output)))
			}
		}
		return nil
	}
	for _, path := range privatePaths {
		resolved, err := resolvePrivatePath(path)
		if err != nil {
			return err
		}
		if resolved == "" {
			continue
		}
		if err := enforcePrivateTree(resolved); err != nil {
			return err
		}
	}
	return enforceConfigAreaDirectory(ConfigAreaDir(configDir))
}

func resolvePrivatePath(path string) (string, error) {
	resolved, err := filepath.EvalSymlinks(path)
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("resolve private path %s: %w", path, err)
	}
	return resolved, nil
}

func enforceConfigAreaDirectory(path string) error {
	info, err := os.Stat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect private path %s: %w", path, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("config area path %s must be a directory", path)
	}
	if info.Mode().Perm() != 0o700 {
		if err := os.Chmod(path, 0o700); err != nil {
			if info.Mode().Perm()&0o022 != 0 {
				return fmt.Errorf("config area directory %s is group or world writable and cannot be secured: %w", path, err)
			}
			log.Printf("WARNING: using read-only config area directory %s: %v", path, err)
		}
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return fmt.Errorf("read private directory %s: %w", path, err)
	}
	for _, entry := range entries {
		entryPath := filepath.Join(path, entry.Name())
		resolved, err := filepath.EvalSymlinks(entryPath)
		if err != nil {
			log.Printf("WARNING: ignoring config area entry %s: %v", entryPath, err)
			continue
		}
		target, err := os.Stat(resolved)
		if err != nil {
			log.Printf("WARNING: ignoring config area entry %s: %v", entryPath, err)
			continue
		}
		if !target.Mode().IsRegular() {
			continue
		}
		linkInfo, err := os.Lstat(entryPath)
		if err != nil {
			log.Printf("WARNING: ignoring config area entry %s: %v", entryPath, err)
			continue
		}
		if linkInfo.Mode()&os.ModeSymlink != 0 {
			if target.Mode().Perm()&0o022 != 0 {
				return fmt.Errorf("symlinked config area file %s targets a non-private file with mode %04o", entryPath, target.Mode().Perm())
			}
			continue
		}
		if target.Mode().Perm() != 0o600 {
			if err := os.Chmod(resolved, 0o600); err != nil {
				if target.Mode().Perm()&0o022 != 0 {
					log.Printf("WARNING: ignoring config area file %s with unsafe permissions: %v", entryPath, err)
					continue
				}
				log.Printf("WARNING: using read-only config area file %s: %v", entryPath, err)
			}
		}
	}
	return nil
}

// EnforcePrivatePaths applies the private-path mode and symlink checks before
// the server drops privileges.
func EnforcePrivatePaths(paths PathConfig) error { return enforcePrivate(paths) }

func enforcePrivateTree(path string) error {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect private path %s: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil
	}
	if !info.IsDir() && !info.Mode().IsRegular() {
		return fmt.Errorf("private path %s has unsupported mode %s", path, info.Mode().Type())
	}
	want := os.FileMode(0o600)
	if info.IsDir() {
		want = 0o700
	}
	if info.Mode().Perm() != want {
		if err := os.Chmod(path, want); err != nil {
			return fmt.Errorf("set private path %s mode to %04o: %w", path, want, err)
		}
	}
	if !info.IsDir() {
		return nil
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return fmt.Errorf("read private directory %s: %w", path, err)
	}
	for _, entry := range entries {
		if err := enforcePrivateTree(filepath.Join(path, entry.Name())); err != nil {
			return err
		}
	}
	return nil
}
