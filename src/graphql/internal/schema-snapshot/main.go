package main

import (
	"bytes"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/apimgr/casman/src/graphql"
)

func main() {
	outputPath := flag.String("output", "", "path to write the generated SDL candidate")
	flag.Parse()
	createdRunDir := ""
	if *outputPath == "" {
		projectTmp := os.Getenv("PROJECT_TMP_DIR")
		if projectTmp == "" {
			fmt.Fprintln(os.Stderr, "PROJECT_TMP_DIR is required when -output is not set")
			os.Exit(1)
		}
		runsDir := filepath.Join(projectTmp, "runs")
		if err := os.MkdirAll(runsDir, 0o700); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		runDir, err := os.MkdirTemp(runsDir, "casman-generated-")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		createdRunDir = runDir
		*outputPath = filepath.Join(runDir, "generated-api", "schema.graphql")
	}

	schema, err := graphql.GenerateSchemaSDL("development", "v1")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := os.MkdirAll(filepath.Dir(*outputPath), 0o700); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := os.WriteFile(*outputPath, []byte(schema), 0o600); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if !bytes.Equal([]byte(schema), []byte(graphql.EmbeddedSchemaSDL())) {
		fmt.Fprintf(os.Stderr, "GraphQL snapshot differs; review candidate at %s and promote it manually if accepted\n", *outputPath)
		os.Exit(1)
	}
	if createdRunDir != "" {
		if err := os.RemoveAll(createdRunDir); err != nil {
			fmt.Fprintf(os.Stderr, "remove matching snapshot candidate directory %s: %v\n", createdRunDir, err)
			os.Exit(1)
		}
	}
}
