package main

import (
	"bytes"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/apimgr/casman/src/swagger"
)

func main() {
	outputPath := flag.String("output", "", "path to write the generated OpenAPI candidate")
	flag.Parse()
	projectTmp := os.Getenv("PROJECT_TMP_DIR")
	if *outputPath == "" && projectTmp == "" {
		fail("PROJECT_TMP_DIR is required when -output is not set")
	}
	if *outputPath == "" {
		runsDir := filepath.Join(projectTmp, "runs")
		if err := os.MkdirAll(runsDir, 0o700); err != nil {
			fail("create run directory: %v", err)
		}
		runDir, err := os.MkdirTemp(runsDir, "casman-openapi-")
		if err != nil {
			fail("create candidate directory: %v", err)
		}
		*outputPath = filepath.Join(runDir, "generated-api", "openapi.json")
	}
	candidate, err := swagger.GenerateOpenAPISnapshot()
	if err != nil {
		fail("generate OpenAPI snapshot: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(*outputPath), 0o700); err != nil {
		fail("create candidate parent: %v", err)
	}
	if err := os.WriteFile(*outputPath, append(candidate, '\n'), 0o600); err != nil {
		fail("write candidate: %v", err)
	}
	committed, err := swagger.EmbeddedOpenAPISnapshot()
	if err != nil {
		fail("read embedded OpenAPI snapshot: %v", err)
	}
	if !bytes.Equal(append(candidate, '\n'), committed) {
		fail("OpenAPI snapshot differs; review candidate at %s and promote it manually if accepted", *outputPath)
	}
	if projectTmp != "" {
		if runDir := filepath.Dir(filepath.Dir(*outputPath)); filepath.Dir(runDir) == filepath.Join(projectTmp, "runs") {
			if err := os.RemoveAll(runDir); err != nil {
				fail("remove successful candidate directory %s: %v", runDir, err)
			}
		}
	}
}

func fail(format string, values ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", values...)
	os.Exit(1)
}
