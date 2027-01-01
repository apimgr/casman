package store

import (
	"context"
	"fmt"
	"strings"
)

type migrationStep struct {
	version string
	apply   func(context.Context, *DB) error
}

var migrationSteps = []migrationStep{}

func runMigrations(db *DB) error {
	return runMigrationSteps(context.Background(), db, migrationSteps)
}

func runMigrationSteps(ctx context.Context, db *DB, steps []migrationStep) error {
	if len(steps) == 0 {
		return nil
	}
	recorded, err := db.GetSpecVersion(ctx)
	if err != nil {
		return fmt.Errorf("reading database specification version for migrations: %w", err)
	}
	for _, step := range steps {
		if strings.TrimSpace(step.version) == "" || step.apply == nil {
			return fmt.Errorf("migration step has an empty version or implementation")
		}
		if step.version <= recorded {
			continue
		}
		if step.apply == nil {
			return fmt.Errorf("migration %q has no implementation", step.version)
		}
		if err := step.apply(ctx, db); err != nil {
			return fmt.Errorf("applying migration %q: %w", step.version, err)
		}
		if err := db.SetSpecVersion(ctx, step.version); err != nil {
			return fmt.Errorf("recording migration %q: %w", step.version, err)
		}
		recorded = step.version
	}
	return nil
}
