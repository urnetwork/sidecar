package model

import (
	_ "embed"
	"strconv"
	"strings"
	"sync"

	"github.com/urnetwork/sidecar/protocol"
)

// The text that the owner approved (decisions 1556 and 1564), after a positive
// decimal revision and LF. Another word in it takes the next revision, since a
// network accepts one revision of one text. There is no runtime source or
// setter for this publication, and an empty file publishes none.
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
