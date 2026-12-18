//go:build !ios_extension

// The index predicate may admit extra candidates. Only dropped true
// matches or confirmations without an actual regex hit are failures.
package sidecar

import (
	"errors"
	"strings"
	"testing"
)

// The index narrows using folded words. A host without the original text
// cannot decide a case-sensitive match even when the title is complete.
func TestSearchRegexOnlyOriginalTextConfirms(t *testing.T) {
	normalizer, err := indexNewNormalizer(indexLinkedTables())
	if err != nil {
		t.Fatal(err)
	}
	query, err := searchRequestQuery(t.Context(), &SearchRequest{Text: `Budget[- ]\d+`, Regex: true}, normalizer)
	if err != nil {
		t.Fatal(err)
	}
	doc := &IndexDocument{Kind: IndexDocFile, Name: []byte("a.md"), Version: 1}
	doc.Fields[indexFieldTitle] = []byte("budget 5")
	doc.Fields[indexFieldBody] = []byte("Unrelated Budget-17 description")
	confirmer := &searchConfirmer{query: query, normalizer: normalizer, settings: DefaultSearchResultSettings(), filters: &searchRowFilters{}}
	result, err := confirmer.verifyRegex(t.Context(), doc)
	if err != nil || result.state != searchMatchVerified || !strings.Contains(result.snippet, "Budget-17") {
		t.Fatalf("confirmed %+v, %v", result, err)
	}
	doc.Fields[indexFieldBody] = []byte("budget-17")
	result, err = confirmer.verifyRegex(t.Context(), doc)
	if err != nil || result.state != searchMatchRejected {
		t.Fatalf("case %+v, %v", result, err)
	}
	result, err = confirmer.confirm(t.Context(), &searchConfirmCandidate{row: doc.row(0, false, Id{}), version: 1})
	if err != nil || result.state != searchMatchPossible {
		t.Fatalf("row-only %+v, %v", result, err)
	}
	for _, pattern := range []string{"a", "(long|a)", `\w+`, "^..$", "optional*|"} {
		if _, err := searchRequestQuery(t.Context(), &SearchRequest{Text: pattern, Regex: true}, normalizer); !errors.Is(err, ErrSearchRegexLiteral) {
			t.Fatalf("pattern %q accepted or wrong diagnostic: %v", pattern, err)
		}
	}
}
