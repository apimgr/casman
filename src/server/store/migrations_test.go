package store

import (
	"context"
	"database/sql"
	"errors"
	"testing"
)

func TestMigrationListIsEmpty(t *testing.T) {
	if len(migrationSteps) != 0 {
		t.Fatalf("migration list contains %d steps; reset window requires none", len(migrationSteps))
	}
	if err := runMigrationSteps(context.Background(), nil, migrationSteps); err != nil {
		t.Fatalf("empty migration runner returned an error: %v", err)
	}
}

func TestMigrationRunnerAppliesFixtureStepAfterRecordedVersion(t *testing.T) {
	database, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = database.Close() }()
	for _, statement := range []string{
		`CREATE TABLE server_state (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
		`CREATE TABLE migration_fixture (value TEXT NOT NULL)`,
	} {
		if _, err := database.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	storeDB := &DB{conn: database, readConn: database, writeConn: database, dialect: dialectSQLite}
	if err := storeDB.SetSpecVersion(context.Background(), "202612311250"); err != nil {
		t.Fatal(err)
	}
	steps := []migrationStep{
		{
			version: "202612311200",
			apply: func(ctx context.Context, db *DB) error {
				_, err := db.ExecContext(ctx, `INSERT INTO migration_fixture (value) VALUES ('older')`)
				return err
			},
		},
		{
			version: "202612311300",
			apply: func(ctx context.Context, db *DB) error {
				_, err := db.ExecContext(ctx, `INSERT INTO migration_fixture (value) VALUES ('fixture')`)
				return err
			},
		},
	}
	if err := runMigrationSteps(context.Background(), storeDB, steps); err != nil {
		t.Fatalf("runMigrationSteps() error = %v", err)
	}
	var value string
	if err := database.QueryRow(`SELECT value FROM migration_fixture`).Scan(&value); err != nil {
		t.Fatal(err)
	}
	if value != "fixture" {
		t.Fatalf("fixture value = %q, want only the newer migration to run", value)
	}
	recorded, err := storeDB.GetSpecVersion(context.Background())
	if err != nil || recorded != "202612311300" {
		t.Fatalf("recorded specification version = %q, %v; want successful step version", recorded, err)
	}
}

func TestMigrationRunnerLeavesFailedStepUnrecorded(t *testing.T) {
	database, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = database.Close() }()
	if _, err := database.Exec(`CREATE TABLE server_state (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`); err != nil {
		t.Fatal(err)
	}
	storeDB := &DB{conn: database, readConn: database, writeConn: database, dialect: dialectSQLite}
	if err := storeDB.SetSpecVersion(context.Background(), "202612311250"); err != nil {
		t.Fatal(err)
	}
	stepErr := errors.New("fixture failure")
	err = runMigrationSteps(context.Background(), storeDB, []migrationStep{{
		version: "202612311300",
		apply: func(context.Context, *DB) error {
			return stepErr
		},
	}})
	if !errors.Is(err, stepErr) {
		t.Fatalf("runMigrationSteps() error = %v, want fixture failure", err)
	}
	recorded, err := storeDB.GetSpecVersion(context.Background())
	if err != nil || recorded != "202612311250" {
		t.Fatalf("failed migration changed recorded version to %q, %v", recorded, err)
	}
}
