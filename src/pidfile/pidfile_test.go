package pidfile

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/casman/src/config"
)

func TestAcquireWritesAndRemovesCurrentPID(t *testing.T) {
	path := filepath.Join(t.TempDir(), "runtime", "server.pid")
	release, err := Acquire(path)
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read PID file: %v", err)
	}
	if got, want := strings.TrimSpace(string(data)), strconv.Itoa(os.Getpid()); got != want {
		t.Fatalf("PID file = %q, want %q", got, want)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat PID file: %v", err)
	}
	wantMode := os.FileMode(0o600)
	if os.Geteuid() == 0 {
		wantMode = 0o644
	}
	if info.Mode().Perm() != wantMode {
		t.Fatalf("PID file mode = %04o, want %04o", info.Mode().Perm(), wantMode)
	}
	dirInfo, err := os.Stat(filepath.Dir(path))
	if err != nil {
		t.Fatalf("stat PID directory: %v", err)
	}
	wantDirMode := os.FileMode(0o700)
	if os.Geteuid() == 0 {
		wantDirMode = 0o755
	}
	if dirInfo.Mode().Perm() != wantDirMode {
		t.Fatalf("PID directory mode = %04o, want %04o", dirInfo.Mode().Perm(), wantDirMode)
	}
	release()
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("PID file remains after release: %v", err)
	}
}

func TestAcquireRejectsRunningProcess(t *testing.T) {
	if os.Getenv("CASMAN_PIDFILE_HELPER") == "1" {
		if readyFile := os.Getenv("CASMAN_PIDFILE_READY"); readyFile != "" {
			if err := os.WriteFile(readyFile, []byte("ready"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		time.Sleep(time.Minute)
		return
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	projectExecutable := filepath.Join(t.TempDir(), config.ProjectName)
	if runtime.GOOS == "windows" {
		projectExecutable += ".exe"
	}
	contents, err := os.ReadFile(executable)
	if err != nil {
		t.Fatalf("read test executable: %v", err)
	}
	if err := os.WriteFile(projectExecutable, contents, 0o700); err != nil {
		t.Fatalf("copy project-named test executable: %v", err)
	}
	readyFile := filepath.Join(t.TempDir(), "child-ready")
	command := exec.Command(projectExecutable, "-test.run=^TestAcquireRejectsRunningProcess$")
	command.Env = append(os.Environ(), "CASMAN_PIDFILE_HELPER=1", "CASMAN_PIDFILE_READY="+readyFile)
	if err := command.Start(); err != nil {
		t.Fatalf("start project-named process: %v", err)
	}
	t.Cleanup(func() {
		_ = command.Process.Kill()
		_ = command.Wait()
	})
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(readyFile); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("child process did not become ready")
		}
		time.Sleep(5 * time.Millisecond)
	}
	path := filepath.Join(t.TempDir(), "server.pid")
	if err := os.WriteFile(path, []byte(fmt.Sprintf("%d\n", command.Process.Pid)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Acquire(path); err == nil || !strings.Contains(err.Error(), "already running") {
		t.Fatalf("Acquire error = %v, want already-running error", err)
	}
}

func TestAcquireReplacesStalePID(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.pid")
	if err := os.WriteFile(path, []byte("2147483647\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	release, err := Acquire(path)
	if err != nil {
		t.Fatalf("Acquire stale PID: %v", err)
	}
	defer release()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read replacement PID: %v", err)
	}
	if got, want := strings.TrimSpace(string(data)), strconv.Itoa(os.Getpid()); got != want {
		t.Fatalf("replacement PID = %q, want %q", got, want)
	}
}

func TestAcquireRefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	path := filepath.Join(dir, "server.pid")
	if err := os.WriteFile(target, []byte(strconv.Itoa(os.Getpid())), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, err := Acquire(path); err == nil || !strings.Contains(err.Error(), "non-regular PID file") {
		t.Fatalf("Acquire symlink error = %v, want refusal", err)
	}
}
