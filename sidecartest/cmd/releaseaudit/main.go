//go:build !js

// Audits the text a release's models read (DESIGN-COMPUTE §42.19) and writes the report the release keeps:
//
//	go run ./sidecartest/cmd/releaseaudit -source . -release v2026.12.22 -output prompt-audit.json
//
// It reads source and text alone, and prints each finding for the release notes. A finding is a question for the bench,
// so it fails nothing.
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/urnetwork/sidecar/sidecartest/conformance/harnessbench"
)

func main() {
	source := flag.String("source", ".", "the sidecar checkout the release is built from")
	release := flag.String("release", "", "the release's version")
	output := flag.String("output", "", "where the report goes")
	flag.Parse()
	if *release == "" || *output == "" || flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	audit, err := harnessbench.KeepReleaseAudit(os.DirFS(*source), *release, *output)
	if err != nil {
		fmt.Fprintln(os.Stderr, "releaseaudit:", err)
		os.Exit(1)
	}
	fmt.Printf("%s: the weak prompt is %d words, %d files read, %d findings\n", *release, audit.WeakPromptWords, len(audit.Files), len(audit.Findings))
	for _, finding := range audit.Findings {
		fmt.Printf("%s: %s\n", finding.Source, finding.Note)
	}
}
