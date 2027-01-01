package store

import (
	"context"
	"database/sql"
	"testing"

	"github.com/apimgr/casman/src/common/specversion"
)

func TestSpecVersionAtOrAfterResetCutoff(t *testing.T) {
	for _, test := range []struct {
		version string
		want    bool
	}{
		{version: "202612310711", want: false},
		{version: specversion.ResetCutoff, want: true},
		{version: specversion.CASMAN_SPEC_VERSION, want: true},
		{version: "0.0.202612310758", want: false},
		{version: "202612310758-extra", want: false},
		{version: "", want: false},
	} {
		if got := SpecVersionAtOrAfterResetCutoff(test.version); got != test.want {
			t.Errorf("SpecVersionAtOrAfterResetCutoff(%q) = %t, want %t", test.version, got, test.want)
		}
	}
}

func TestResetFloorAppliesWhenAppResetIsOff(t *testing.T) {
	floor := "209901010000"
	cfg := DatabaseConfig{AppResetFloor: floor, SpecVersion: specversion.CASMAN_SPEC_VERSION}
	if !resetPolicyEnabled(cfg) {
		t.Fatal("reset floor did not enable reset checks")
	}
	if got := requiredResetVersion(cfg); got != floor {
		t.Fatalf("required reset version = %q, want floor %q", got, floor)
	}
	if !versionIsStale("202612311450", floor) {
		t.Fatal("version below reset floor was considered current")
	}
	if versionIsStale(floor, floor) {
		t.Fatal("version equal to reset floor was considered stale")
	}
	if got := firstRunSpecVersion(cfg); got != floor {
		t.Fatalf("first-run specification version = %q, want floor %q", got, floor)
	}
}

func TestRequiredResetVersionIgnoresFutureCutoffUntilReached(t *testing.T) {
	got := RequiredResetVersion(true, "209901010000", "")
	if got != specversion.ResetCutoff {
		t.Fatalf("required reset version = %q, want active specification cutoff %q", got, specversion.ResetCutoff)
	}
}

func TestResetDatabaseUsesFloorWithAppResetOff(t *testing.T) {
	database, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = database.Close() }()
	for _, statement := range []string{
		`CREATE TABLE server_state (key TEXT PRIMARY KEY, value TEXT NOT NULL)`,
		`INSERT INTO server_state (key, value) VALUES ('server.spec_version', '202612311450')`,
		`CREATE TABLE manpages (id TEXT PRIMARY KEY)`,
	} {
		if _, err := database.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	reset, err := resetDatabaseIfOutdated(database, false, DatabaseConfig{
		AppResetFloor: "209901010000",
		AppOwnedPath:  true,
	})
	if err != nil || !reset {
		t.Fatalf("resetDatabaseIfOutdated() = (%t, %v), want a floor reset", reset, err)
	}
	if _, err := database.Query(`SELECT * FROM manpages`); err == nil {
		t.Fatal("database table survived reset floor enforcement")
	}
}

func TestResetDatabaseClearsApplicationCacheBeforeDroppingTables(t *testing.T) {
	database, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = database.Close() }()
	if _, err := database.Exec("CREATE TABLE server_state (key TEXT PRIMARY KEY, value TEXT NOT NULL)"); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Exec("INSERT INTO server_state (key, value) VALUES ('server.spec_version', '202612310711')"); err != nil {
		t.Fatal(err)
	}
	called := false
	cfg := DatabaseConfig{AppReset: true, CacheClearer: func(context.Context) error {
		called = true
		var count int
		if err := database.QueryRow("SELECT COUNT(*) FROM server_state").Scan(&count); err != nil {
			return err
		}
		if count != 1 {
			t.Fatalf("server_state was changed before cache clearing: %d rows", count)
		}
		return nil
	}}
	reset, err := resetDatabaseIfOutdated(database, false, cfg)
	if err != nil || !reset {
		t.Fatalf("resetDatabaseIfOutdated() = (%t, %v)", reset, err)
	}
	if !called {
		t.Fatal("application cache was not cleared before dropping stale tables")
	}
	if _, err := database.Query("SELECT * FROM server_state"); err == nil {
		t.Fatal("stale server_state table remains after reset")
	}
}
