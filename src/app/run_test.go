package app

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/casman/src/config"
)

func TestRunWithListenerServesAndStopsOnContextCancel(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root listener startup requires a prepared startup plan")
	}
	configDir := t.TempDir()
	dataDir := t.TempDir()
	secrets := fmt.Sprintf(`server:
  operator_token: adm_%s
  security:
    encryption_key: %064d
    encryption_key_version: 1
  metrics:
    auth:
      tokens:
        prometheus: mtr_%s
        grafana: mtr_%s
        loki: mtr_%s
`, strings.Repeat("a", 32), 0, strings.Repeat("b", 32), strings.Repeat("c", 32), strings.Repeat("d", 32))
	if err := os.WriteFile(filepath.Join(configDir, "secrets.yml"), []byte(secrets), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(configDir, dataDir)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	cfg.Server.Address = "127.0.0.1"
	cfg.Server.Port = "0"
	cfg.Server.Metrics.Enabled = false
	cfg.Server.GeoIP = nil
	cfg.Server.PIDFile = true
	cfg.Paths.PIDFile = filepath.Join(dataDir, "runtime", "casman.pid")

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	ready := make(chan struct{})
	go func() { result <- RunWithReady(ctx, cfg, listener, ready) }()
	select {
	case <-ready:
	case <-time.After(15 * time.Second):
		t.Fatal("server did not signal readiness")
	}
	pidData, err := os.ReadFile(cfg.Paths.PIDFile)
	if err != nil {
		t.Fatalf("read active server PID file: %v", err)
	}
	if got, want := strings.TrimSpace(string(pidData)), fmt.Sprint(os.Getpid()); got != want {
		t.Fatalf("active PID file = %q, want %q", got, want)
	}

	client := &http.Client{Timeout: 10 * time.Second}
	response, err := client.Get("http://" + listener.Addr().String() + "/llms.txt")
	if err != nil {
		t.Fatalf("request server discovery endpoint: %v", err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("discovery status = %d, want %d", response.StatusCode, http.StatusOK)
	}
	serverConfig, err := os.ReadFile(filepath.Join(configDir, "server.yml"))
	if err != nil {
		t.Fatalf("read persisted server config: %v", err)
	}
	selectedPort := strings.TrimPrefix(listener.Addr().String(), "127.0.0.1:")
	if !strings.Contains(string(serverConfig), `port: "`+selectedPort+`"`) {
		t.Fatalf("persisted server config does not contain selected listener port %s: %s", selectedPort, serverConfig)
	}
	cancel()
	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("run returned error after cancellation: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server did not stop after context cancellation")
	}
	if _, err := os.Stat(cfg.Paths.PIDFile); !os.IsNotExist(err) {
		t.Fatalf("PID file remains after shutdown: %v", err)
	}
}

func TestRunWithStartupRejectsUnpreparedRootStartup(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root startup guard applies only to privileged processes")
	}
	listener, listenErr := net.Listen("tcp", "127.0.0.1:0")
	if listenErr != nil {
		t.Fatal(listenErr)
	}
	defer func() {
		if err := listener.Close(); err != nil {
			t.Errorf("close listener: %v", err)
		}
	}()
	err := RunWithStartup(context.Background(), &config.Config{}, listener, nil, nil)
	if err == nil || !strings.Contains(err.Error(), "prepared startup plan") {
		t.Fatalf("RunWithStartup error = %v, want an early startup-plan error", err)
	}
}
