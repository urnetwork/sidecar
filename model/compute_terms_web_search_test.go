package model

// The web search clause's release file (compute_terms_web_search.release): this build's own, which is the approved text
// and reads whole, since a file that doesn't read publishes nothing without a word; and the reader over made-up texts.

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/urnetwork/sidecar/protocol"
)

// The revision that the release publishes, and the SHA-256 of its whole file, by the owner's yes to the text (decisions
// 1556 and 1564). A network accepts a revision, so another text needs the next one here, and the owner's yes.
const (
	testComputeTermsWebSearchVersion = 1
	testComputeTermsWebSearchSha256  = "8457b8f82186316d5ede985398229bed70f95ddb9ebbb0701d7341e8fa1ad616"
)

func TestComputeTermsWebSearchReleaseFileIsTheApprovedText(t *testing.T) {
	clause := ComputeTermsWebSearchClause()
	if clause == nil {
		t.Fatalf("the release file has %d bytes and doesn't read, so no terms would be published: it needs a version from 1 up, "+
			"alone on its first line, then the text, valid UTF-8 without control characters, at most %d bytes",
			len(computeTermsWebSearchPublication), protocol.DefaultComputeTermsClauseTextMaxByteCount())
	}
	_, text, _ := strings.Cut(computeTermsWebSearchPublication, "\n")
	if clause.Clause != ComputeTermsClauseWebSearch || clause.Version != testComputeTermsWebSearchVersion || clause.Text != text || !utf8.ValidString(text) {
		t.Fatalf("the release file reads as another clause: %q version %d", clause.Clause, clause.Version)
	}
	if sum := fmt.Sprintf("%x", sha256.Sum256([]byte(computeTermsWebSearchPublication))); sum != testComputeTermsWebSearchSha256 {
		t.Fatalf("the release file is another text than the one approved, %s: a changed text takes the next version", sum)
	}
	// what the engines' code does (decisions 1498 and 1557), as a network reads it before it accepts
	for _, sentence := range []string{
		"Brave Software, Inc. (\"Brave\") answers first.",
		"You can also choose one of them alone; the other then gets nothing.",
		"Parallel gets a search only while Not private is on, also when you choose Parallel alone.",
	} {
		if !strings.Contains(text, sentence) {
			t.Errorf("the text doesn't say: %s", sentence)
		}
	}
}

func TestComputeTermsWebSearchReader(t *testing.T) {
	const text = "Made-up terms, test only.\nThe second line\tstays.\n"
	if clause := readComputeTermsWebSearchClause("12\n" + text); clause == nil || clause.Version != 12 || clause.Text != text ||
		clause.Clause != ComputeTermsClauseWebSearch {
		t.Fatalf("a published text reads as %+v", clause)
	}
	for name, publication := range map[string]string{
		"an empty file":        "",
		"a version alone":      "1",
		"no text":              "1\n",
		"a text of blanks":     "1\n \n\t\n",
		"no version":           text,
		"version 0":            "0\n" + text,
		"a negative version":   "-1\n" + text,
		"a version with a 0":   "01\n" + text,
		"a version in words":   "one\n" + text,
		"a line end of \\r\\n": "1\r\n" + text,
		"a control character":  "1\nMade up\x07\n",
		"broken UTF-8":         "1\nMade up\xff\n",
		"too long a text":      "1\n" + strings.Repeat("a", protocol.DefaultComputeTermsClauseTextMaxByteCount()+1),
	} {
		if clause := readComputeTermsWebSearchClause(publication); clause != nil {
			t.Errorf("%s publishes version %d", name, clause.Version)
		}
	}
}
