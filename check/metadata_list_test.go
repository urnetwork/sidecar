//go:build sidecar_check

// §22.7's list is generated: metadata_list.yml is §2.8's fenced block, byte for byte, comments
// included, so a row changes in the design and reaches the repository through make metadata. A hand
// edit here, or a design change that skipped make metadata, fails. sidecartest's strict reader reads
// the same bytes in go test ./..., and this package imports nothing of ours, so this reads only bytes.
//
// The one hand edit that passes is a line an owner's answer adds to the list ahead of design-records'
// fold of §2.8, named in metadataListAdditions with the question that holds the answer: the list is
// then §2.8's block with exactly those edits, byte for byte.

package check

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The list moves with the root module on a release branch, so it is relative to the module. design/
// stays at the repository's top, beside that module (§4.9), so the section is relative to the top.
const (
	metadataListFileName    = "metadata_list.yml"
	metadataListSectionPath = "design/source/sections/02-TRUST.md"
)

// What opens the block in §2.8, and what closes it.
const (
	metadataListHeading = "**The list**"
	metadataFenceOpen   = "```yaml"
	metadataFenceClose  = "```"
)

// The fenced block after §2.8's heading, without its fence lines, each line with its newline.
func metadataListBlock(section []byte) ([]byte, bool) {
	block := bytes.Buffer{}
	headingSeen := false
	fenceOpen := false
	for _, line := range bytes.SplitAfter(section, []byte("\n")) {
		text := strings.TrimSuffix(string(line), "\n")
		switch {
		case fenceOpen && text == metadataFenceClose:
			return block.Bytes(), true
		case fenceOpen:
			block.Write(line)
		case headingSeen && text == metadataFenceOpen:
			fenceOpen = true
		case strings.HasPrefix(text, metadataListHeading):
			headingSeen = true
		}
	}
	return nil, false
}

// Text an owner's answer adds to the list ahead of design-records' fold of §2.8: the block's text as the
// design writes it, which the block holds exactly once, the text the list holds in its place, and the
// question that holds the answer. Each applies to the block before the comparison, so the list stays
// exact in both directions: a list without the text fails, and so does an entry whose text the block no
// longer holds once, which is how one the design comes to write fails until its entry here leaves.
type metadataListAddition struct {
	question string
	block    string
	list     string
}

// Design-records wrote every entry before these into §2.8's block with the folds of 2026-11-16 (owner decision 252),
// QD-857's with §10's, QD-199's with §11's, QD-990's with §13's (owner decision 424), QD-996's with §20's, QD-1015's
// with the second fold of §7 (owner decision 557), QD-950's with the second fold of §11 (owner decision 408) and
// QD-1034's with the late sweep's (owner decision 592), QD-1137's, QD-1130's and QD-1154's with the fifth late
// sweep's (owner decisions 658, 656 and 655), QD-1165's with the fourth late fold's (owner decision 680),
// QD-1186's with the sixth late fold's (owner decision 709), and DESIGN-COMPUTE.md's rows with the eighth late
// fold's, which takes its Appendix D: compute-1 to compute-11 and api-7's and evs-1's compute words, which
// CARCH-M11-03 published as v68 (QD-1252, QD-1367), QD-1237's compute-7 words and QD-1434's api-7 words, which
// INFER-M12-01 and SKILL-M11-01 published, with the sixteenth fold's (v74), and QD-1438's compute-3 and compute-5
// words, which CARCH-M12-01 published, with the seventeenth fold's (v75). Each entry here waits for the next fold.
var metadataListAdditions = []metadataListAddition{
	{
		// compute-plan-search-suspension-clear (QD-1374): a sanctions record's review, which clears a network's search
		// suspension, its time and reference on compute_search_flag (SRCH-M13-08)
		question: "compute-plan-search-suspension-clear",
		block:    "a sanctions record for a payee the screen refused or an authorization settled by a sender other than the facilitator: network, sidecar, payee, transaction and time (§21.5);",
		list:     "a sanctions record for a payee the screen refused or an authorization settled by a sender other than the facilitator: network, sidecar, payee, transaction and time (§21.5), and, once an operator reviews it, the review's time and reference (QD-1374);",
	},
	{
		// srch-m13-03-signer-redis-families (QD-1461): the search signer's own Redis families by name, so the schema
		// guard and the privacy harness hold every signer key to compute-10 (SRCH-M13-03); the line quoted, since the
		// families' colons would end a plain scalar
		question: "srch-m13-03-signer-redis-families",
		block:    "store: compute_op, compute_charge and compute_search_flag (MG-C1, MG-C2); Redis {cmpr_<network_id>} (a network's search rate and its searches today), {cmps} (the global search limiter, no network) and {cmpa} (open search admissions, on an instance of its own); the signer's search_signer_nonce, search_signer_day, search_signer_cursor, search_signer_facilitator and search_signer_screen (MG-S1, in its own database) and its own Redis",
		list:     "store: \"compute_op, compute_charge and compute_search_flag (MG-C1, MG-C2); Redis {cmpr_<network_id>} (a network's search rate and its searches today), {cmps} (the global search limiter, no network) and {cmpa} (open search admissions, on an instance of its own); the signer's search_signer_nonce, search_signer_day, search_signer_cursor, search_signer_facilitator and search_signer_screen (MG-S1, in its own database) and its own Redis {ssg}n:, {ssg}t: and {ssg}x: (ticket to nonce, payee, value and minute; ticket to nonce; an out-of-band settlement's transaction; each until the broker answers its report)\"",
	},
	{
		// dns-edge-reports-edges-redis-row (QD-1474): the Redis family the dns API keeps each connect block's report in,
		// {dns}edges:<root>, one field a <host>/<block> (owner decisions 808 to 810; QD-1458's sixth and seventh answers;
		// DNS-808 T2): what dns-1's store, sees and ttl gain, the ttl quoted, since the family's colon and the space after
		// it would end a plain scalar
		question: "dns-edge-reports-edges-redis-row",
		block:    "Redis {dns}serial:<root>; edge snapshots",
		list:     "Redis {dns}serial:<root>; Redis {dns}edges:<root>; edge snapshots",
	},
	{
		question: "dns-edge-reports-edges-redis-row",
		block:    "each lb interface's public addresses, router flag and the health an edge derives from its probes;",
		list:     "each lb interface's public addresses, router flag and the health an edge derives from its probes; each connect block's host and block names, the NS it answers behind, its served serial, whether its host's signer answers, and its probe verdict on each lb interface (owner decisions 808 to 810);",
	},
	{
		question: "dns-edge-reports-edges-redis-row",
		block:    "ttl: records while published, withdrawn at once when their network is deleted (§12.5); a delegated _domainkey.<domain> apex with the verified domain's row (api-3); PTRs while smtpedge.yml lists their address; challenges and canaries at most 1 h; journal 7 d; custom-host map versions 7 d, and interface reports while the interface is in the lb inventory; suspensions until Restore or their until time; {dns}serial projects dns_root (§19.7); a replaced snapshot until the restore step has its diff, at most 24 h after the reload, and deleted at once after a reload that is not a restore's; a restore's lists 400 d, in its incident record as in admin events (api-8); canary verdicts overwritten in place; NS rows while dns.yml lists the NS; report tokens with their network_dns_zone row",
		list:     "ttl: \"records while published, withdrawn at once when their network is deleted (§12.5); a delegated _domainkey.<domain> apex with the verified domain's row (api-3); PTRs while smtpedge.yml lists their address; challenges and canaries at most 1 h; journal 7 d; custom-host map versions 7 d, and interface reports while the interface is in the lb inventory; suspensions until Restore or their until time; {dns}serial projects dns_root (§19.7); a replaced snapshot until the restore step has its diff, at most 24 h after the reload, and deleted at once after a reload that is not a restore's; a restore's lists 400 d, in its incident record as in admin events (api-8); canary verdicts overwritten in place; NS rows while dns.yml lists the NS; report tokens with their network_dns_zone row; {dns}edges: each block's last report, an hour after its post (api.edge_report_keep_s), soft state\"",
	},
	{
		// bal-m12-21-direct-mismatch-row (QD-1476): the direct-call mismatch record, compute_direct_mismatch, one row a
		// direct call whose provider served another model than the declared entry, with an operator's review (§9.11;
		// BAL-M12-21, registered by bal-direct-mismatch-register): what compute-1's store, sees and ttl gain
		question: "bal-m12-21-direct-mismatch-row",
		block:    "store: compute_op, compute_charge (daily partitions) and compute_charge_day (MG-C1);",
		list:     "store: compute_op, compute_charge (daily partitions), compute_charge_day and compute_direct_mismatch (MG-C1);",
	},
	{
		question: "bal-m12-21-direct-mismatch-row",
		block:    "the hold, the budget reservation, the catalog version and price read it was admitted under, and a TEE call's instance and provider nonce, never a direct call's nonce or hash\"",
		list:     "the hold, the budget reservation, the catalog version and price read it was admitted under, and a TEE call's instance and provider nonce, never a direct call's nonce or hash; per direct call whose provider served another model than the declared entry, beyond its aliases (§9.11): the call's key, network, provider, the declared catalog id and the provider's id of the model served, its minute, and, once an operator reviews it, the review (the network's, or dismissed), its time and reference (QD-1476)\"",
	},
	{
		question: "bal-m12-21-direct-mismatch-row",
		block:    "charge rows 90 days; daily rollups (no request ids, no instance ids) 400 days\"",
		list:     "charge rows 90 days; daily rollups (no request ids, no instance ids) 400 days; a mismatch 400 days, as disputes, deleted with the network\"",
	},
}

// §2.8's block with each addition in place, in order, and a finding for each that does not apply.
func applyMetadataListAdditions(block []byte, additions []metadataListAddition) ([]byte, []string) {
	findings := []string{}
	for _, addition := range additions {
		if addition.question == "" || addition.block == "" || addition.block == addition.list {
			findings = append(findings, findingf("the addition for question %q names no question or changes nothing", addition.question))
			continue
		}
		if count := bytes.Count(block, []byte(addition.block)); count != 1 {
			findings = append(findings, findingf("the addition for question %s no longer applies: §2.8's block holds its text %d times, not once; if the design now writes the line, its entry in metadataListAdditions leaves and make metadata brings the block here", addition.question, count))
			continue
		}
		block = bytes.Replace(block, []byte(addition.block), []byte(addition.list), 1)
	}
	return block, findings
}

// The first line two texts differ on, numbered from 1, for a finding a reader can act on.
func firstDifferentLine(a []byte, b []byte) int {
	aLines := bytes.Split(a, []byte("\n"))
	bLines := bytes.Split(b, []byte("\n"))
	for index := 0; index < len(aLines) && index < len(bLines); index += 1 {
		if !bytes.Equal(aLines[index], bLines[index]) {
			return index + 1
		}
	}
	return 1 + min(len(aLines), len(bLines))
}

// Whether the list in moduleDirectory is the block of §2.8 in topDirectory. The two are one directory
// in development and differ on a release branch.
func metadataListFindings(topDirectory string, moduleDirectory string) []string {
	return metadataListFindingsWithAdditions(topDirectory, moduleDirectory, nil)
}

// As metadataListFindings, the block first taking the additions.
func metadataListFindingsWithAdditions(topDirectory string, moduleDirectory string, additions []metadataListAddition) []string {
	section, err := os.ReadFile(filepath.Join(topDirectory, metadataListSectionPath))
	if err != nil {
		return []string{findingf("reading §2.8: %v", err)}
	}
	block, found := metadataListBlock(section)
	if !found {
		return []string{findingf("%s holds no fenced block under %s", metadataListSectionPath, metadataListHeading)}
	}
	list, err := os.ReadFile(filepath.Join(moduleDirectory, metadataListFileName))
	if err != nil {
		return []string{findingf("reading the list: %v; make metadata writes it", err)}
	}
	block, findings := applyMetadataListAdditions(block, additions)
	if 0 < len(findings) {
		return findings
	}
	if !bytes.Equal(list, block) {
		return []string{findingf("%s differs from §2.8's block at line %d: a row changes in the design, and make metadata brings it here", metadataListFileName, firstDifferentLine(list, block))}
	}
	return nil
}

func TestMetadataListIsSection2sBlock(t *testing.T) {
	repository := openThisCheckout(t)
	failFindings(t, "metadata list", metadataListFindingsWithAdditions(repository.topDirectory, repository.moduleDirectory, metadataListAdditions))
}

// An owner's answer ahead of the fold: the list holds the added text and the block does not yet.
func TestMetadataListPassesAnAdditionAheadOfTheFold(t *testing.T) {
	directory := plantMetadataList(t)
	additions := []metadataListAddition{{question: "a-question", block: "withdrawn: gone\n", list: "withdrawn: gone, and more\n"}}
	if err := os.WriteFile(filepath.Join(directory, metadataListFileName), []byte("# metadata_list.yml v1\nevs-1:\n  withdrawn: gone, and more\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	failFindings(t, "metadata list", metadataListFindingsWithAdditions(directory, directory, additions))
	// without its entry the same list is a hand edit
	wantFindings(t, metadataListFindings(directory, directory), "differs from §2.8's block at line 3")
}

// An entry is owed its text: a list still as the block writes it fails.
func TestMetadataListRefusesAListBehindItsAddition(t *testing.T) {
	directory := plantMetadataList(t)
	additions := []metadataListAddition{{question: "a-question", block: "withdrawn: gone\n", list: "withdrawn: gone, and more\n"}}
	wantFindings(t, metadataListFindingsWithAdditions(directory, directory, additions), "differs from §2.8's block at line 3")
}

// Once the design writes the line, or changes the text around it, the entry no longer applies and fails
// until it leaves.
func TestMetadataListRefusesAnAdditionTheBlockNoLongerHolds(t *testing.T) {
	directory := plantMetadataList(t)
	additions := []metadataListAddition{{question: "a-question", block: "withdrawn: went\n", list: "withdrawn: gone\n"}}
	wantFindings(t, metadataListFindingsWithAdditions(directory, directory, additions), "the addition for question a-question no longer applies")
}

// Text the block holds twice names no one place.
func TestMetadataListRefusesAnAdditionThatAppliesTwice(t *testing.T) {
	directory := plantMetadataList(t)
	additions := []metadataListAddition{{question: "a-question", block: "evs-1", list: "evs-2"}}
	section := "**The list**\n\n```yaml\n# metadata_list.yml v1\nevs-1:\n  withdrawn: see evs-1\n```\n"
	if err := os.WriteFile(filepath.Join(directory, metadataListSectionPath), []byte(section), 0o600); err != nil {
		t.Fatal(err)
	}
	wantFindings(t, metadataListFindingsWithAdditions(directory, directory, additions), "holds its text 2 times")
}

// An entry names its question and changes something.
func TestMetadataListRefusesAnEmptyAddition(t *testing.T) {
	directory := plantMetadataList(t)
	for _, addition := range []metadataListAddition{
		{block: "withdrawn: gone\n", list: "withdrawn: gone, and more\n"},
		{question: "a-question", list: "withdrawn: gone, and more\n"},
		{question: "a-question", block: "withdrawn: gone\n", list: "withdrawn: gone\n"},
	} {
		wantFindings(t, metadataListFindingsWithAdditions(directory, directory, []metadataListAddition{addition}), "names no question or changes nothing")
	}
}

// A module directory holding what make metadata reads, and a list it would write.
func plantMetadataList(t *testing.T) string {
	t.Helper()
	directory := t.TempDir()
	if err := os.MkdirAll(filepath.Join(directory, filepath.Dir(metadataListSectionPath)), 0o700); err != nil {
		t.Fatal(err)
	}
	section := "### 2.8\n\n```yaml\nnot: this block\n```\n\n**The list** (the only TTL table):\n\n```yaml\n# metadata_list.yml v1\nevs-1:\n  withdrawn: gone\n```\n\nAfter it.\n"
	if err := os.WriteFile(filepath.Join(directory, metadataListSectionPath), []byte(section), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, metadataListFileName), []byte("# metadata_list.yml v1\nevs-1:\n  withdrawn: gone\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return directory
}

func TestMetadataListPassesTheBlockItself(t *testing.T) {
	directory := plantMetadataList(t)
	failFindings(t, "metadata list", metadataListFindings(directory, directory))
}

// A release branch's shape: the section at the top, and the list one directory down in v2026/.
func TestMetadataListReadsTheSectionBesideAReleaseModule(t *testing.T) {
	topDirectory := plantMetadataList(t)
	moduleDirectory := filepath.Join(topDirectory, "v2026")
	if err := os.Mkdir(moduleDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(topDirectory, metadataListFileName), filepath.Join(moduleDirectory, metadataListFileName)); err != nil {
		t.Fatal(err)
	}
	failFindings(t, "metadata list", metadataListFindings(topDirectory, moduleDirectory))
	wantFindings(t, metadataListFindings(moduleDirectory, moduleDirectory), "reading §2.8")
}

func TestMetadataListRefusesAHandEdit(t *testing.T) {
	directory := plantMetadataList(t)
	if err := os.WriteFile(filepath.Join(directory, metadataListFileName), []byte("# metadata_list.yml v1\nevs-1:\n  withdrawn: edited\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	wantFindings(t, metadataListFindings(directory, directory), "differs from §2.8's block at line 3")
}

func TestMetadataListRefusesAnEditedComment(t *testing.T) {
	directory := plantMetadataList(t)
	if err := os.WriteFile(filepath.Join(directory, metadataListFileName), []byte("# metadata_list.yml v2\nevs-1:\n  withdrawn: gone\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	wantFindings(t, metadataListFindings(directory, directory), "differs from §2.8's block at line 1")
}

func TestMetadataListRefusesAMissingList(t *testing.T) {
	directory := plantMetadataList(t)
	if err := os.Remove(filepath.Join(directory, metadataListFileName)); err != nil {
		t.Fatal(err)
	}
	wantFindings(t, metadataListFindings(directory, directory), "make metadata writes it")
}

func TestMetadataListRefusesASectionWithNoBlock(t *testing.T) {
	directory := plantMetadataList(t)
	if err := os.WriteFile(filepath.Join(directory, metadataListSectionPath), []byte("### 2.8\n\nNo list here.\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	wantFindings(t, metadataListFindings(directory, directory), "holds no fenced block")
}

// A block §2.8 opened and never closed is no block.
func TestMetadataListRefusesAnUnclosedBlock(t *testing.T) {
	directory := plantMetadataList(t)
	if err := os.WriteFile(filepath.Join(directory, metadataListSectionPath), []byte("**The list**\n\n```yaml\nevs-1:\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	wantFindings(t, metadataListFindings(directory, directory), "holds no fenced block")
}

// The real Makefile on a planted section, so make metadata and this rule are shown to read one block.
func runMakeMetadata(t *testing.T, directory string) error {
	t.Helper()
	makefile, err := os.ReadFile(filepath.Join(openThisCheckout(t).moduleDirectory, "Makefile"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "Makefile"), makefile, 0o600); err != nil {
		t.Fatal(err)
	}
	command := exec.Command("make", "metadata")
	command.Dir = directory
	if output, err := command.CombinedOutput(); err != nil {
		return fmt.Errorf("%w\n%s", err, output)
	}
	return nil
}

func TestMakeMetadataRestoresAHandEdit(t *testing.T) {
	directory := plantMetadataList(t)
	if err := os.WriteFile(filepath.Join(directory, metadataListFileName), []byte("edited\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runMakeMetadata(t, directory); err != nil {
		t.Fatal(err)
	}
	failFindings(t, "metadata list", metadataListFindings(directory, directory))
}

// With no block to copy it fails, and an empty list never replaces a real one.
func TestMakeMetadataKeepsTheListWithoutABlock(t *testing.T) {
	directory := plantMetadataList(t)
	if err := os.WriteFile(filepath.Join(directory, metadataListSectionPath), []byte("### 2.8\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runMakeMetadata(t, directory); err == nil {
		t.Errorf("make metadata succeeded with nothing to copy")
	}
	list, err := os.ReadFile(filepath.Join(directory, metadataListFileName))
	if err != nil {
		t.Fatal(err)
	}
	if len(list) == 0 {
		t.Errorf("make metadata emptied the list")
	}
}
