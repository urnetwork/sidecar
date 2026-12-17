//go:build sidecar_check

// §2.6's Algorithms rule's planted violations (signing_inventory_test.go): one per algorithm and per way an import
// hides, the list's own faults, and what the rule leaves alone.

package check

import (
	"fmt"
	"testing"
)

func TestCurveUsesFailOnAnUnlistedEd25519Import(t *testing.T) {
	fixture := newFixture(t)
	fixture.write("planted.go", "package sidecar\n\nimport \"crypto/ed25519\"\n\nfunc planted(key ed25519.PublicKey, message []byte, signature []byte) bool {\n\treturn ed25519.Verify(key, message, signature)\n}\n")
	wantFindings(t, fixture.open().curveUseFindings(t), "planted.go:3: uses ed25519, which §2.6's Algorithms (D-TRUST-14) lists nowhere for this file")
}

// An alias, or x/crypto's copy of the package, is Ed25519 all the same.
func TestCurveUsesFailOnAnAliasedOrXCryptoEd25519Import(t *testing.T) {
	fixture := newFixture(t)
	fixture.write("planted.go", "package sidecar\n\nimport edwards \"crypto/ed25519\"\n\nconst plantedSize = edwards.PublicKeySize\n")
	fixture.write("evsservice/planted.go", "package evsservice\n\nimport \"golang.org/x/crypto/ed25519\"\n\nconst plantedSize = ed25519.SignatureSize\n")
	wantFindings(t, fixture.open().curveUseFindings(t),
		"evsservice/planted.go:3: uses ed25519",
		"planted.go:3: uses ed25519",
	)
}

func TestCurveUsesFailOnAnUnlistedP256(t *testing.T) {
	fixture := newFixture(t)
	fixture.write("device/planted.go", "package device\n\nimport (\n\t\"crypto/ecdsa\"\n\t\"crypto/elliptic\"\n\t\"crypto/rand\"\n)\n\nfunc planted() (*ecdsa.PrivateKey, error) {\n\treturn ecdsa.GenerateKey(elliptic.P256(), rand.Reader)\n}\n")
	fixture.write("mcp/planted.go", "package mcp\n\nimport curves \"crypto/ecdh\"\n\nvar plantedCurve = curves.P256()\n")
	wantFindings(t, fixture.open().curveUseFindings(t),
		"device/planted.go:10: uses p-256",
		"mcp/planted.go:5: uses p-256",
	)
}

// P-384 and X25519 through the same packages are no P-256.
func TestCurveUsesLeaveOtherCurvesOfThoseImportsAlone(t *testing.T) {
	fixture := newFixture(t)
	fixture.write("planted.go", "package sidecar\n\nimport (\n\t\"crypto/ecdh\"\n\t\"crypto/elliptic\"\n)\n\nvar plantedCurves = []any{elliptic.P384(), ecdh.P384(), ecdh.X25519()}\n")
	wantFindings(t, fixture.open().curveUseFindings(t))
}

// A 2048 in a file that imports crypto/rsa is an RSA-2048 key it makes or takes; a 2048 elsewhere, or RSA without
// it, is not.
func TestCurveUsesFailOnAnUnlistedRsa2048(t *testing.T) {
	fixture := newFixture(t)
	fixture.write("planted.go", "package sidecar\n\nimport (\n\t\"crypto/rand\"\n\t\"crypto/rsa\"\n)\n\nfunc planted() (*rsa.PrivateKey, error) {\n\treturn rsa.GenerateKey(rand.Reader, 2048)\n}\n")
	fixture.write("planted_buffer.go", "package sidecar\n\nvar plantedBuffer = make([]byte, 2048)\n")
	fixture.write("planted_rsa.go", "package sidecar\n\nimport (\n\t\"crypto/rand\"\n\t\"crypto/rsa\"\n)\n\nfunc plantedRsa() (*rsa.PrivateKey, error) {\n\treturn rsa.GenerateKey(rand.Reader, 3072)\n}\n")
	wantFindings(t, fixture.open().curveUseFindings(t), "planted.go:9: uses rsa-2048")
}

// A file no leg compiles is read all the same.
func TestCurveUsesFailOnAnImportBehindABuildTag(t *testing.T) {
	fixture := newFixture(t)
	fixture.write("planted_other.go", "//go:build freebsd\n\npackage sidecar\n\nimport \"crypto/ed25519\"\n\nconst plantedSize = ed25519.SeedSize\n")
	wantFindings(t, fixture.open().curveUseFindings(t), "planted_other.go:5: uses ed25519")
}

// A listed use is for its file and algorithm alone: the same file naming another algorithm, or the same algorithm in
// another file, fails.
func TestCurveUsesFailBesideAListedUse(t *testing.T) {
	fixture := newFixture(t)
	fixture.settings.curveUses = map[string]curveUse{
		"socket_ticket.go ed25519": {row: "socket-tickets", why: "the sockets service's ticket signature, kept as evidence"},
	}
	fixture.write("socket_ticket.go", "package sidecar\n\nimport (\n\t\"crypto/ed25519\"\n\t\"crypto/elliptic\"\n)\n\nconst plantedSize = ed25519.SignatureSize\n\nvar plantedCurve = elliptic.P256()\n")
	fixture.write("socket_ticket_planted.go", "package sidecar\n\nimport \"crypto/ed25519\"\n\nconst plantedSeedSize = ed25519.SeedSize\n")
	wantFindings(t, fixture.open().curveUseFindings(t),
		"socket_ticket.go:10: uses p-256",
		"socket_ticket_planted.go:3: uses ed25519",
	)
}

// The listed use holds, tests hold any key, and sidecartest's fakes, a forger's among them, reach no release.
func TestCurveUsesAllowTheListedUseTestsAndSidecartest(t *testing.T) {
	fixture := newFixture(t)
	fixture.settings.curveUses = map[string]curveUse{
		"socket_ticket.go ed25519": {row: "socket-tickets", why: "the sockets service's ticket signature, kept as evidence"},
	}
	fixture.write("socket_ticket.go", "package sidecar\n\nimport \"crypto/ed25519\"\n\nconst plantedSize = ed25519.SignatureSize\n")
	fixture.write("planted_test.go", "package sidecar\n\nimport (\n\t\"crypto/ed25519\"\n\t\"testing\"\n)\n\nfunc TestPlanted(t *testing.T) {\n\t_ = ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))\n}\n")
	fixture.write("sidecartest/planted.go", "package sidecartest\n\nimport \"crypto/ed25519\"\n\nconst plantedSize = ed25519.SeedSize\n")
	fixture.write("sidecartest/fault/planted.go", "package fault\n\nimport \"crypto/elliptic\"\n\nvar plantedCurve = elliptic.P256()\n")
	wantFindings(t, fixture.open().curveUseFindings(t))
}

// The list only shrinks: a use that matches nothing fails, and so does one that says not why, names both a row and a
// question or neither, or names a row §2.6's table does not hold.
func TestCurveUsesFailOnAListThatDoesNotHold(t *testing.T) {
	fixture := newFixture(t)
	fixture.write("planted.go", "package sidecar\n\nimport \"crypto/ed25519\"\n\nconst plantedSize = ed25519.SeedSize\n")
	fixture.write("planted_both.go", "package sidecar\n\nimport \"crypto/ed25519\"\n\nconst plantedBothSize = ed25519.SeedSize\n")
	fixture.write("planted_neither.go", "package sidecar\n\nimport \"crypto/ed25519\"\n\nconst plantedNeitherSize = ed25519.SeedSize\n")
	fixture.write("planted_row.go", "package sidecar\n\nimport \"crypto/ed25519\"\n\nconst plantedRowSize = ed25519.SeedSize\n")
	fixture.settings.curveUses = map[string]curveUse{
		"gone.go ed25519":            {row: "session", why: "a ClientKey once"},
		"planted.go ed25519":         {row: "session"},
		"planted_both.go ed25519":    {row: "session", question: "planted-question", why: "both"},
		"planted_neither.go ed25519": {why: "neither"},
		"planted_row.go ed25519":     {row: "no-such-row", why: "a row §2.6 lacks"},
	}
	wantFindings(t, fixture.open().curveListFindings(t),
		`§2.6's use "gone.go ed25519" matches nothing: remove it`,
		`§2.6's use "planted.go ed25519" says not why`,
		`§2.6's use "planted_both.go ed25519" names both a row and a question, or neither`,
		`§2.6's use "planted_neither.go ed25519" names both a row and a question, or neither`,
		`§2.6's use "planted_row.go ed25519" names row "no-such-row", which curveRows does not hold`,
	)
}

// A use §2.6 has no row for yet passes, and every run says so, with its question.
func TestCurveUsesReportAUseWithNoRowYet(t *testing.T) {
	fixture := newFixture(t)
	fixture.write("planted.go", "package sidecar\n\nimport \"crypto/ed25519\"\n\nconst plantedSize = ed25519.SeedSize\n")
	fixture.settings.curveUses = map[string]curveUse{
		"planted.go ed25519": {question: "planted-question (1)", why: "a key §2.6 names no row for"},
	}
	repository := fixture.open()
	reported := []string{}
	repository.report = func(format string, arguments ...any) {
		reported = append(reported, fmt.Sprintf(format, arguments...))
	}
	wantFindings(t, repository.curveUseFindings(t))
	wantFindings(t, repository.curveListFindings(t))
	wantFindings(t, reported, "§2.6 has no row yet for planted.go ed25519 (planted-question (1)): a key §2.6 names no row for")
}

// The table is read from its own paragraph to its end: each Use cell, the header and its rule left out.
func TestCurveRowsInSectionReadsTheAlgorithmsTable(t *testing.T) {
	section := "Other text.\n\n| Use | Other |\n|---|---|\n| Not this table | x |\n\n" +
		"**Algorithms (owner decision 821; D-TRUST-14).** Words.\n\n" +
		"| Use | Algorithm | Where it rests on a 256-bit curve alone |\n|---|---|---|\n" +
		"| Sealing | X-Wing | never |\n| DKIM (§14.6) | RSA-2048 | never |\n\nAfter the table.\n\n| Later | table |\n"
	cells := curveRowsInSection([]byte(section))
	if len(cells) != 2 || cells[0] != "Sealing" || cells[1] != "DKIM (§14.6)" {
		t.Errorf("cells %q", cells)
	}
	if cells := curveRowsInSection([]byte("| Use | Algorithm |\n|---|---|\n| Sealing | X-Wing |\n")); cells != nil {
		t.Errorf("a section without the paragraph: cells %q", cells)
	}
}
