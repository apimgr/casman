package updater

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"strings"
	"testing"
	"time"
)

func testServerRelease(tag, channel string, published time.Time) ServerRelease {
	release := ServerRelease{TagName: tag, Channel: channel, Published: published.UTC()}
	release.Version = strings.TrimPrefix(tag, "v")
	return release
}

func TestSelectServerReleaseStableUsesSemver(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	releases := []ServerRelease{
		testServerRelease("v1.9.0", BranchStable, now.Add(-48*time.Hour)),
		testServerRelease("v1.10.0", BranchStable, now.Add(-72*time.Hour)),
		testServerRelease("20261129120000-beta", BranchBeta, now.Add(-time.Hour)),
	}
	got, available, err := SelectServerRelease(releases, BranchStable, "1.8.0", time.Time{}, now, 0, false)
	if err != nil || !available || got.TagName != "v1.10.0" {
		t.Fatalf("SelectServerRelease() = (%q, %v, %v), want v1.10.0, true, nil", got.TagName, available, err)
	}
}

func TestStagedReleaseValidationRequiresNewerButNotNewest(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	current := testServerRelease("v1.1.0", BranchStable, now.Add(-72*time.Hour))
	staged := testServerRelease("v1.2.0", BranchStable, now.Add(-48*time.Hour))
	later := testServerRelease("v1.3.0", BranchStable, now.Add(-24*time.Hour))
	if !isServerReleaseNewer(staged, []ServerRelease{current, staged, later}, current.TagName, time.Time{}) {
		t.Fatal("staged release newer than the running version was rejected because a later release exists")
	}
	if isServerReleaseNewer(current, []ServerRelease{current, staged}, current.TagName, time.Time{}) {
		t.Fatal("the running release was accepted as a newer staged release")
	}
}

func TestSelectServerReleaseBetaUsesPublicationTimeAndStableWinsTies(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	stable := testServerRelease("v2.0.0", BranchStable, now.Add(-24*time.Hour))
	newBeta := testServerRelease("20261129150000-beta", BranchBeta, now.Add(-time.Hour))
	current := testServerRelease("v1.9.0", BranchStable, now.Add(-72*time.Hour))
	releases := []ServerRelease{stable, newBeta, current}
	got, available, err := SelectServerRelease(releases, BranchBeta, "v1.9.0", time.Time{}, now, 0, false)
	if err != nil || !available || got.TagName != newBeta.TagName {
		t.Fatalf("newer beta result = (%q, %v, %v)", got.TagName, available, err)
	}
	newBeta.Published = stable.Published
	got, available, err = SelectServerRelease([]ServerRelease{stable, newBeta, current}, BranchBeta, "v1.9.0", time.Time{}, now, 0, false)
	if err != nil || !available || got.TagName != stable.TagName {
		t.Fatalf("publication tie result = (%q, %v, %v), want stable", got.TagName, available, err)
	}
}

func TestSelectServerReleaseScheduledDefersPerRelease(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	old := testServerRelease("v1.2.0", BranchStable, now.Add(-40*24*time.Hour))
	fresh := testServerRelease("v1.3.0", BranchStable, now.Add(-5*24*time.Hour))
	current := testServerRelease("v1.1.0", BranchStable, now.Add(-60*24*time.Hour))
	all := []ServerRelease{current, old, fresh}
	got, available, err := SelectServerRelease(all, BranchStable, "v1.1.0", time.Time{}, now, 30, true)
	if err != nil || !available || got.TagName != old.TagName {
		t.Fatalf("scheduled candidate = (%q, %v, %v), want eligible v1.2.0", got.TagName, available, err)
	}
	got, available, err = SelectServerRelease(all, BranchStable, "v1.1.0", time.Time{}, now, 30, false)
	if err != nil || !available || got.TagName != fresh.TagName {
		t.Fatalf("manual candidate = (%q, %v, %v), want v1.3.0", got.TagName, available, err)
	}
}

func TestSelectServerReleaseCrossFormatRequiresCurrentMetadataOrBuildEpoch(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	current := testServerRelease("v1.2.0", BranchStable, now.Add(-48*time.Hour))
	candidate := testServerRelease("20261129120000-beta", BranchBeta, now.Add(-24*time.Hour))
	got, available, err := SelectServerRelease([]ServerRelease{current, candidate}, BranchBeta, "v1.2.0", time.Time{}, now, 0, false)
	if err != nil || !available || got.TagName != candidate.TagName {
		t.Fatalf("metadata comparison = (%q, %v, %v)", got.TagName, available, err)
	}
	got, available, err = SelectServerRelease([]ServerRelease{candidate}, "devel", "devel", time.Time{}, now, 0, false)
	if err != nil || available {
		t.Fatalf("missing build epoch must not imply update: (%q, %v, %v)", got.TagName, available, err)
	}
	got, available, err = SelectServerRelease([]ServerRelease{candidate}, "devel", "devel", now.Add(-48*time.Hour), now, 365, true)
	if err != nil || !available || got.TagName != candidate.TagName {
		t.Fatalf("devel build epoch comparison = (%q, %v, %v)", got.TagName, available, err)
	}
}

func TestSelectServerReleaseDevelUsesPublicationTimeAndBuildEpoch(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	releases := []ServerRelease{
		testServerRelease("v1.10.0", BranchStable, now.Add(-20*24*time.Hour)),
		testServerRelease("20261125120000-beta", BranchBeta, now.Add(-5*24*time.Hour)),
		testServerRelease("devel", "devel", now.Add(-8*24*time.Hour)),
	}
	got, available, err := SelectServerRelease(releases, "devel", "devel", now.Add(-10*24*time.Hour), now, 365, true)
	if err != nil || !available || got.TagName != "20261125120000-beta" {
		t.Fatalf("devel channel candidate = (%q, %v, %v), want newest published beta", got.TagName, available, err)
	}
	devel := testServerRelease("devel", "devel", now.Add(-time.Hour))
	got, available, err = SelectServerRelease([]ServerRelease{devel}, "devel", "devel", now.Add(-2*time.Hour), now, 365, true)
	if err != nil || !available || got.TagName != "devel" {
		t.Fatalf("same rolling tag with newer build epoch = (%q, %v, %v)", got.TagName, available, err)
	}
}

func TestSelectServerReleaseRejectsInvalidInputsAndTags(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	for _, tag := range []string{"v01.2.3", "v1.2.3-rc.1", "20260230120000-beta"} {
		channel, _, ok := serverReleaseTag(tag, strings.HasSuffix(tag, "-beta"))
		if ok {
			t.Errorf("serverReleaseTag(%q) accepted as %q", tag, channel)
		}
	}
	if _, _, err := SelectServerRelease(nil, "unknown", "1.0.0", time.Time{}, now, 0, false); err == nil {
		t.Fatal("invalid channel was accepted")
	}
	if _, _, err := SelectServerRelease(nil, BranchStable, "1.0.0", time.Time{}, now, 366, true); err == nil {
		t.Fatal("out-of-range defer_days was accepted")
	}
}

type serverReleaseRoundTripper func(*http.Request) (*http.Response, error)

func (f serverReleaseRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestServerReleaseClientFetchValidatesOfficialCatalog(t *testing.T) {
	called := false
	client := NewServerReleaseClient(&http.Client{Transport: serverReleaseRoundTripper(func(req *http.Request) (*http.Response, error) {
		called = true
		if req.URL.Scheme != "https" || req.URL.Host != "api.github.com" {
			t.Fatalf("release request escaped official origin: %s", req.URL)
		}
		if req.URL.Query().Get("per_page") != "100" || req.URL.Query().Get("page") != "1" {
			t.Fatalf("release request pagination = %s", req.URL.RawQuery)
		}
		body, err := json.Marshal([]githubServerRelease{{
			TagName:   "v1.2.3",
			Published: "2026-11-20T12:00:00Z",
			Assets: []githubReleaseAsset{{
				Name:               serverBinaryAssetName(runtime.GOOS, runtime.GOARCH),
				Size:               4,
				BrowserDownloadURL: "https://github.com/apimgr/casman/releases/download/v1.2.3/binary",
				Digest:             "sha256:" + strings.Repeat("a", 64),
			}, {
				Name:               "sha256.txt",
				Size:               64,
				BrowserDownloadURL: "https://github.com/apimgr/casman/releases/download/v1.2.3/sha256.txt",
			}},
		}})
		if err != nil {
			return nil, err
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(string(body))), Header: make(http.Header)}, nil
	})})
	releases, err := client.Fetch(context.Background())
	if err != nil {
		t.Fatalf("Fetch(): %v", err)
	}
	if !called || len(releases) != 1 {
		t.Fatalf("Fetch() returned %d releases, called=%v", len(releases), called)
	}
	if releases[0].TagName != "v1.2.3" || releases[0].AssetURL == "" || releases[0].ChecksumURL == "" || releases[0].SHA256 != strings.Repeat("a", 64) {
		t.Fatalf("unexpected release metadata: %+v", releases[0])
	}
}

func TestServerReleaseClientFetchHandlesNotFoundAndMalformedCatalog(t *testing.T) {
	for _, test := range []struct {
		name       string
		statusCode int
		body       string
		wantErr    bool
	}{
		{name: "not found", statusCode: http.StatusNotFound, body: `{}`},
		{name: "malformed shape", statusCode: http.StatusOK, body: `null`, wantErr: true},
		{name: "invalid json", statusCode: http.StatusOK, body: `[`, wantErr: true},
		{name: "server error", statusCode: http.StatusBadGateway, body: `{}`, wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			client := NewServerReleaseClient(&http.Client{Transport: serverReleaseRoundTripper(func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: test.statusCode, Body: io.NopCloser(strings.NewReader(test.body)), Header: make(http.Header)}, nil
			})})
			releases, err := client.Fetch(context.Background())
			if test.wantErr != (err != nil) {
				t.Fatalf("Fetch() error = %v, wantErr %v", err, test.wantErr)
			}
			if test.name == "not found" && releases != nil {
				t.Fatalf("404 result = %#v, want no catalog", releases)
			}
		})
	}
}

func TestServerReleaseClientFetchEnforcesBodyLimit(t *testing.T) {
	client := NewServerReleaseClient(&http.Client{Transport: serverReleaseRoundTripper(func(*http.Request) (*http.Response, error) {
		body := "[" + strings.Repeat(" ", maxReleaseBody) + "]"
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
	})})
	if _, err := client.Fetch(context.Background()); err == nil || !strings.Contains(err.Error(), "size limit") {
		t.Fatalf("Fetch() error = %v, want response size limit", err)
	}
}

func ExampleSelectServerRelease() {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	releases := []ServerRelease{testServerRelease("v1.2.0", BranchStable, now.Add(-24*time.Hour))}
	release, available, _ := SelectServerRelease(releases, BranchStable, "v1.1.0", time.Time{}, now, 0, false)
	fmt.Println(release.TagName, available)
	// Output: v1.2.0 true
}
