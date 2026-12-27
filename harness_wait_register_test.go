//go:build !ios_extension && !sidecar_http && !js

// Appendix K in code (DESIGN-COMPUTE §34.5, D-PAR-1, R-PAR-8; INTEGRATION.md's PAR-14): harness_wait_register.go is
// what Appendix K and its decided amendments generate, and TestHarnessWaitRegisterIsCurrent fails while the two differ, so a
// design change that adds or changes a wait fails here until the register is written again with
//
//	SIDECAR_REGENERATE_WAIT_REGISTER=1 go test -run '^TestHarnessWaitRegisterIsCurrent$' .
//
// which harness_wait.go's go:generate line runs. TestHarnessWaitRowsNamedByTheCode reads the root package's own files:
// every wait literal names a row of the register with that row's cause, every row the code names is a row, and every
// row of a run's work that no code names yet is listed in harnesswaits.RowsAwaitingCode with the part of the design
// whose code still waits its own way, which the vet analyzer in check/ holds to its exceptions. A row both named and
// listed fails as stale, so the list only shrinks. sidecartest/harnesswaits reads both sides, for the end-to-end test
// as for these.

package sidecar_test

import (
	"bytes"
	"fmt"
	"go/format"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/harnesswaits"
)

// Appendix K's rows from DESIGN-COMPUTE.md, in its order. DESIGN-SECOND-PASS.md's amendments are applied where they are not
// folded in; one of DESIGN-THIRD-PASS.md must stand in the appendix itself.
func testHarnessWaitDesignRows(t *testing.T) []*harnesswaits.Row {
	t.Helper()
	design, err := os.ReadFile("DESIGN-COMPUTE.md")
	if err != nil {
		t.Fatal(err)
	}
	amendments, err := os.ReadFile("DESIGN-SECOND-PASS.md")
	if err != nil {
		t.Fatal(err)
	}
	rows, err := harnesswaits.Rows(design, amendments)
	if err != nil {
		t.Fatal(err)
	}
	later, err := os.ReadFile("DESIGN-THIRD-PASS.md")
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.Lines(string(later)) {
		if strings.HasPrefix(line, "| K-") && !bytes.Contains(design, []byte("\n"+line)) {
			t.Fatalf("DESIGN-THIRD-PASS.md amends a row that Appendix K does not hold yet: %s", line)
		}
	}
	return rows
}

// The Go constant of a cause, or "" for outside and any cause §34.5 does not name.
func testHarnessWaitCauseName(cause string) string {
	switch sidecar.HarnessWaitCause(cause) {
	case sidecar.HarnessWaitPerson, sidecar.HarnessWaitApproval, sidecar.HarnessWaitJob, sidecar.HarnessWaitAgent,
		sidecar.HarnessWaitProvider, sidecar.HarnessWaitStore, sidecar.HarnessWaitSession, sidecar.HarnessWaitDevice,
		sidecar.HarnessWaitKey, sidecar.HarnessWaitHost:
		return "HarnessWait" + strings.ToUpper(cause[:1]) + cause[1:]
	}
	return ""
}

// harness_wait_register.go as rows generate it: every row but those of cause outside.
func testHarnessWaitRegisterSource(t *testing.T, rows []*harnesswaits.Row) []byte {
	t.Helper()
	var source strings.Builder
	source.WriteString("//go:build !ios_extension && !sidecar_http\n\n")
	source.WriteString("// Code generated from Appendix K and its decided amendments by TestHarnessWaitRegisterIsCurrent. DO NOT EDIT.\n\n")
	source.WriteString("package sidecar\n\n")
	source.WriteString("// Appendix K's rows of a run's work, by id (§34.5); its rows of cause outside, which hold the build, are left out.\n")
	source.WriteString("var harnessWaitRegister = map[string]*harnessWaitRow{\n")
	for _, row := range rows {
		if row.Cause == harnesswaits.CauseOutside {
			continue
		}
		cause := testHarnessWaitCauseName(row.Cause)
		if cause == "" {
			t.Fatalf("Appendix K's %s has the cause %q, which the code does not name", row.Id, row.Cause)
		}
		fmt.Fprintf(&source, "\t%s: {row: %s, cause: %s, wait: %s, holds: %s, deadline: %s, atDeadline: %s, none: %t},\n",
			strconv.Quote(row.Id), strconv.Quote(row.Id), cause, strconv.Quote(row.Wait), strconv.Quote(row.Holds),
			strconv.Quote(row.Deadline), strconv.Quote(row.Default), row.NoDeadline())
	}
	source.WriteString("}\n")
	formatted, err := format.Source([]byte(source.String()))
	if err != nil {
		t.Fatal(err)
	}
	return formatted
}

// harness_wait_register.go is what Appendix K generates; with SIDECAR_REGENERATE_WAIT_REGISTER=1 this writes it instead.
// Every row says what happens at its deadline or why it has none (R-PAR-6).
func TestHarnessWaitRegisterIsCurrent(t *testing.T) {
	rows := testHarnessWaitDesignRows(t)
	for _, finding := range harnesswaits.RowFindings(rows) {
		t.Error(finding)
	}
	generated := testHarnessWaitRegisterSource(t, rows)
	if os.Getenv("SIDECAR_REGENERATE_WAIT_REGISTER") == "1" {
		if err := os.WriteFile("harness_wait_register.go", generated, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	current, err := os.ReadFile("harness_wait_register.go")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(current, generated) {
		t.Fatal("harness_wait_register.go differs from DESIGN-COMPUTE.md's Appendix K; run go generate")
	}
}

// Every row the code names is a row of a run's work in Appendix K, each wait literal has its row's cause, holds,
// deadline and default, and every such row is named by the code or listed as waiting its own way still, never both.
// Wait itself checks the fields the code computes as it runs. The runtime's own reading of what a row may hold, and of
// which deadlines are another event's end, is the design's for every row the code names.
func TestHarnessWaitRowsNamedByTheCode(t *testing.T) {
	paths, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	sources := map[string][]byte{}
	for _, path := range paths {
		if sources[path], err = os.ReadFile(path); err != nil {
			t.Fatal(err)
		}
	}
	code, err := harnesswaits.ReadCode(sources)
	if err != nil {
		t.Fatal(err)
	}
	rows := testHarnessWaitDesignRows(t)
	for _, finding := range harnesswaits.CallFindings(rows, code) {
		t.Error(finding)
	}
	for _, finding := range harnesswaits.StaleFindings(rows, code, harnesswaits.RowsAwaitingCode) {
		t.Error(finding)
	}
	for _, row := range rows {
		if len(code.RowPlaces[row.Id]) == 0 {
			continue
		}
		holds, eventDeadline := sidecar.HarnessWaitRowReadingForTest(row.Id)
		if eventDeadline && !row.EventDeadline() {
			t.Errorf("%s waits for another event's end, which its deadline is not: %q", row.Id, row.Deadline)
		}
		for _, held := range holds {
			if !row.Allows(string(held)) {
				t.Errorf("the code lets %s hold the %s, which its row does not: %q", row.Id, held, row.Holds)
			}
		}
	}
}
