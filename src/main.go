// Package main is the casman executable entry point.
package main

import (
	"os"
	"path/filepath"

	"github.com/apimgr/casman/src/cli"
)

func main() {
	binaryName := filepath.Base(os.Args[0])
	metadata := cli.BuildMetadata{Version: Version, CommitID: CommitID, BuildDate: BuildDate, BuildEpoch: BuildEpoch, OfficialSite: OfficialSite}
	os.Exit(cli.Run(binaryName, os.Args[1:], metadata))
}
