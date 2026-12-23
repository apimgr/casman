package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/apimgr/casman/src/graphql"
)

func main() {
	outputPath := flag.String("output", "schema.graphql", "path to write the generated SDL")
	flag.Parse()

	schema, err := graphql.GenerateSchemaSDL("development", "v1")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := os.WriteFile(*outputPath, []byte(schema), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
