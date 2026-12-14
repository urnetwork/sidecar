package model

import (
	_ "embed"
	"strconv"
	"strings"
	"sync"

	"github.com/urnetwork/sidecar/protocol"
)

// The stock asset is empty. A release carrying counsel's approved clause puts
// a positive decimal revision and LF before the exact approved UTF-8 text.
// There is no runtime source or setter for this publication.
//
//go:embed compute_terms_web_search.release
var computeTermsWebSearchPublication string

var selectedComputeTermsWebSearchClause = sync.OnceValue(func() *ComputeTermsClauseText {
	return readComputeTermsWebSearchClause(computeTermsWebSearchPublication)
})

// The build's published clause, absent when no valid release asset is supplied.
// Each caller gets its own value. Reading this never accepts the clause.
func ComputeTermsWebSearchClause() *ComputeTermsClauseText {
	clause := selectedComputeTermsWebSearchClause()
	if clause == nil {
		return nil
	}
	out := *clause
	return &out
}

func readComputeTermsWebSearchClause(publication string) *ComputeTermsClauseText {
	header, text, found := strings.Cut(publication, "\n")
	if !found || protocol.DefaultComputeTermsClauseTextMaxByteCount() < len(text) ||
		strings.TrimSpace(text) == "" || !protocol.ComputeTermsClauseTextValid(text) {
		return nil
	}
	version, err := strconv.ParseInt(header, 10, 64)
	if err != nil || version <= 0 || computeLuaMaxExactInteger < version || strconv.FormatInt(version, 10) != header {
		return nil
	}
	return &ComputeTermsClauseText{Clause: ComputeTermsClauseWebSearch, Version: version, Text: text}
}
