package model

// The web search clause's release file (compute_terms_web_search.release): this build's own, which is empty or reads
// whole, since a file that doesn't read publishes nothing without a word; and the reader over made-up texts.

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/urnetwork/sidecar/protocol"
)

func TestComputeTermsWebSearchReleaseFileIsEmptyOrReads(t *testing.T) {
	clause := ComputeTermsWebSearchClause()
	if computeTermsWebSearchPublication == "" {
		if clause != nil {
			t.Fatalf("an empty release file publishes %+v", clause)
		}
		return
	}
	if clause == nil {
		t.Fatalf("the release file has %d bytes and doesn't read, so no terms would be published: it needs a version from 1 up, "+
			"alone on its first line, then the text, valid UTF-8 without control characters, at most %d bytes",
			len(computeTermsWebSearchPublication), protocol.DefaultComputeTermsClauseTextMaxByteCount())
	}
	_, text, _ := strings.Cut(computeTermsWebSearchPublication, "\n")
	if clause.Clause != ComputeTermsClauseWebSearch || clause.Version <= 0 || clause.Text != text || !utf8.ValidString(text) {
		t.Fatalf("the release file reads as another clause: %q version %d", clause.Clause, clause.Version)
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
