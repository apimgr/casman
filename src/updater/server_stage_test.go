package updater

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type serverUpdateRoundTripper func(*http.Request) (*http.Response, error)

func (roundTrip serverUpdateRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	return roundTrip(request)
}

func TestStageServerReleasePublishesVerifiedBinary(t *testing.T) {
	binary := []byte("verified test binary")
	digest := sha256.Sum256(binary)
	checksum := hex.EncodeToString(digest[:])
	client := &http.Client{Transport: serverUpdateRoundTripper(func(request *http.Request) (*http.Response, error) {
		body := string(binary)
		if strings.HasSuffix(request.URL.Path, "sha256.txt") {
			body = fmt.Sprintf("%s  %s\n", checksum, serverBinaryAssetName(runtimeGOOS(), runtimeGOARCH()))
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header), Request: request}, nil
	})}
	dataDir := t.TempDir()
	if err := os.Chmod(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	release := ServerRelease{
		TagName: "v1.2.3", Version: "1.2.3", Channel: BranchStable,
		AssetName:   serverBinaryAssetName(runtimeGOOS(), runtimeGOARCH()),
		AssetURL:    "https://github.com/casapps/casman/releases/download/v1.2.3/binary",
		ChecksumURL: "https://github.com/casapps/casman/releases/download/v1.2.3/sha256.txt",
		Published:   time.Now().UTC(),
	}
	if err := StageServerRelease(context.Background(), release, dataDir, client); err != nil {
		t.Fatalf("StageServerRelease(): %v", err)
	}
	updateDir := filepath.Join(dataDir, "update")
	gotBinary, err := os.ReadFile(filepath.Join(updateDir, "casman.new"))
	if err != nil {
		t.Fatal(err)
	}
	if string(gotBinary) != string(binary) {
		t.Fatalf("staged binary = %q, want %q", gotBinary, binary)
	}
	metadataBytes, err := os.ReadFile(filepath.Join(updateDir, "casman.new.json"))
	if err != nil {
		t.Fatal(err)
	}
	var metadata stagedServerUpdate
	if err := json.Unmarshal(metadataBytes, &metadata); err != nil {
		t.Fatal(err)
	}
	if metadata.Version != "1.2.3" || metadata.SHA256 != checksum || metadata.Channel != BranchStable {
		t.Fatalf("staged metadata = %#v", metadata)
	}
	versionSelectorPath := filepath.Join(updateDir, stagedServerVersionSelector)
	versionSelector, err := os.ReadFile(versionSelectorPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(versionSelector) != "1.2.3\n" {
		t.Fatalf("staged version selector = %q, want %q", versionSelector, "1.2.3\n")
	}
	for path, wantMode := range map[string]os.FileMode{
		updateDir:                                     0o700,
		filepath.Join(updateDir, "casman.new"):        0o600,
		filepath.Join(updateDir, "casman.new.json"):   0o600,
		filepath.Join(updateDir, "casman.new.sha256"): 0o600,
		versionSelectorPath:                           0o600,
	} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat %s: %v", path, err)
		}
		if info.Mode().Perm() != wantMode {
			t.Errorf("mode for %s = %04o, want %04o", path, info.Mode().Perm(), wantMode)
		}
	}
}

func TestStageServerReleaseRejectsChecksumMismatch(t *testing.T) {
	client := &http.Client{Transport: serverUpdateRoundTripper(func(request *http.Request) (*http.Response, error) {
		body := "binary"
		if strings.HasSuffix(request.URL.Path, "sha256.txt") {
			body = strings.Repeat("0", 64) + "  " + serverBinaryAssetName(runtimeGOOS(), runtimeGOARCH()) + "\n"
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header), Request: request}, nil
	})}
	dataDir := t.TempDir()
	updateDir := filepath.Join(dataDir, "update")
	if err := os.Mkdir(updateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(updateDir, stagedServerVersionSelector), []byte("1.2.2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	release := ServerRelease{
		TagName: "v1.2.3", Version: "1.2.3", Channel: BranchStable,
		AssetName:   serverBinaryAssetName(runtimeGOOS(), runtimeGOARCH()),
		AssetURL:    "https://github.com/casapps/casman/releases/download/v1.2.3/binary",
		ChecksumURL: "https://github.com/casapps/casman/releases/download/v1.2.3/sha256.txt",
	}
	if err := StageServerRelease(context.Background(), release, dataDir, client); err == nil {
		t.Fatal("StageServerRelease() accepted a checksum mismatch")
	}
	for _, name := range []string{"casman.new", "casman.new.sha256", "casman.new.json", stagedServerVersionSelector} {
		if _, err := os.Stat(filepath.Join(updateDir, name)); !os.IsNotExist(err) {
			t.Errorf("staged file %s exists after mismatch, stat error = %v", name, err)
		}
	}
}

func TestParseStagedServerVersionSelector(t *testing.T) {
	for _, test := range []struct {
		name string
		data []byte
		want string
		fail bool
	}{
		{name: "stable version", data: []byte("1.2.3\n"), want: "1.2.3"},
		{name: "beta version", data: []byte("20261218030000-beta\n"), want: "20261218030000-beta"},
		{name: "development version", data: []byte("devel\n"), want: "devel"},
		{name: "missing newline", data: []byte("1.2.3"), fail: true},
		{name: "extra line", data: []byte("1.2.3\nother\n"), fail: true},
		{name: "empty version", data: []byte("\n"), fail: true},
		{name: "oversized", data: []byte(strings.Repeat("x", 64) + "\n"), fail: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := parseStagedServerVersionSelector(test.data)
			if test.fail {
				if err == nil {
					t.Fatalf("parseStagedServerVersionSelector(%q) succeeded", test.data)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseStagedServerVersionSelector(): %v", err)
			}
			if got != test.want {
				t.Fatalf("version = %q, want %q", got, test.want)
			}
		})
	}
}
