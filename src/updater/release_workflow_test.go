package updater

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

func TestStableReleaseWorkflowsSelectPreviousStableTag(t *testing.T) {
	_, sourceFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("locate updater test source")
	}
	repositoryRoot := filepath.Clean(filepath.Join(filepath.Dir(sourceFile), "..", ".."))
	workflowPaths := []string{
		".github/workflows/release.yml",
		".gitea/workflows/release.yml",
		".forgejo/workflows/release.yml",
	}
	selectorPattern := regexp.MustCompile(`git describe --tags --abbrev=0 --match '[^']+' --match '[^']+' --match '[^']+' --exclude '\*-beta' "\$\{RELEASE_TAG\}\^"`)
	selectors := make([]string, 0, len(workflowPaths))
	for _, relativePath := range workflowPaths {
		data, err := os.ReadFile(filepath.Join(repositoryRoot, relativePath))
		if err != nil {
			t.Fatalf("read release workflow %s: %v", relativePath, err)
		}
		selector := selectorPattern.FindString(string(data))
		if selector == "" {
			t.Fatalf("release workflow %s does not use the stable-tag selector", relativePath)
		}
		if !strings.Contains(selector, "--exclude '*-beta'") {
			t.Fatalf("release workflow %s does not exclude beta tags", relativePath)
		}
		selectors = append(selectors, selector)
	}
	for index := 1; index < len(selectors); index++ {
		if selectors[index] != selectors[0] {
			t.Fatalf("release workflow selectors differ: %q != %q", selectors[index], selectors[0])
		}
	}

	repository := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		command := exec.Command("git", append([]string{"-C", repository}, args...)...)
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, strings.TrimSpace(string(output)))
		}
	}
	runGit("init", "--quiet")
	runGit("config", "user.name", "Release Workflow Test")
	runGit("config", "user.email", "release-workflow-test@example.invalid")
	commitTag := func(tag string) {
		t.Helper()
		path := filepath.Join(repository, "release-state")
		if err := os.WriteFile(path, []byte(tag), 0o600); err != nil {
			t.Fatalf("write release state for %s: %v", tag, err)
		}
		runGit("add", "release-state")
		runGit("commit", "--quiet", "-m", tag)
		runGit("tag", tag)
	}
	for _, tag := range []string{"1.0.0", "v1.1.0", "V1.2.0", "1.3.0-beta", "1.3.0", "v1.4.0", "V1.5.0"} {
		commitTag(tag)
	}
	checkPrevious := func(releaseTag, want string) {
		t.Helper()
		commandText := "PREV=$( " + selectors[0] + " 2>/dev/null || true ); printf '%s' \"$PREV\""
		command := exec.Command("bash", "-c", commandText)
		command.Dir = repository
		command.Env = append(os.Environ(), "RELEASE_TAG="+releaseTag)
		output, err := command.CombinedOutput()
		if err != nil {
			t.Fatalf("select previous tag for %s: %v: %s", releaseTag, err, strings.TrimSpace(string(output)))
		}
		if got := string(output); got != want {
			t.Fatalf("previous stable tag for %s = %q, want %q", releaseTag, got, want)
		}
	}
	checkPrevious("1.3.0", "V1.2.0")
	checkPrevious("v1.4.0", "1.3.0")
	checkPrevious("V1.5.0", "v1.4.0")
}
