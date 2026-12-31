package bash

import (
	"math"
	"slices"
	"strconv"

	"mvdan.cc/sh/v3/syntax"
)

// How many words the ranges and lists in braces of a word make, at most limit+1.
func braceCount(word *syntax.Word, limit int) int {
	split := &syntax.Word{Parts: slices.Clone(word.Parts)}
	syntax.SplitBraces(split)
	return splitBraceCount(split, limit)
}

func splitBraceCount(word *syntax.Word, limit int) int {
	count := 1
	for _, part := range word.Parts {
		braces, ok := part.(*syntax.BraceExp)
		if !ok {
			continue
		}
		choices := 0
		if braces.Sequence {
			choices = rangeCount(braces, limit)
		} else {
			for _, choice := range braces.Elems {
				choices = min(choices+splitBraceCount(choice, limit), limit+1)
			}
		}
		// both are at most limit+1
		count = int(min(int64(count)*int64(choices), int64(limit)+1))
	}
	return count
}

// How many a range {from..to..step} has, at most limit+1. One of letters has few.
func rangeCount(braces *syntax.BraceExp, limit int) int {
	from, err1 := strconv.ParseInt(braces.Elems[0].Lit(), 10, 64)
	to, err2 := strconv.ParseInt(braces.Elems[1].Lit(), 10, 64)
	if err1 != nil || err2 != nil {
		return 1
	}
	step := 1.0
	if 2 < len(braces.Elems) {
		if given, err := strconv.ParseInt(braces.Elems[2].Lit(), 10, 64); err == nil && given != 0 {
			step = math.Abs(float64(given))
		}
	}
	return int(min(math.Abs(float64(to)-float64(from))/step, float64(limit))) + 1
}

// The name of the command that addCheckSaved adds, which holds a space so that no script means it.
const checkSavedName = "check saved"

// Makes a statement S that writes to files into { S; "check saved" $? places; }, whose status says whether they were
// saved. What stands around it, a !, an & or a pipe, stays around the whole.
func addCheckSaved(statement *syntax.Stmt, places []uint) {
	inner := *statement
	inner.Negated, inner.Background, inner.Comments = false, false, nil
	position := statement.Pos()
	word := func(text string) *syntax.Word {
		return &syntax.Word{Parts: []syntax.WordPart{&syntax.SglQuoted{Left: position, Right: position, Value: text}}}
	}
	check := &syntax.CallExpr{Args: []*syntax.Word{word(checkSavedName), {Parts: []syntax.WordPart{&syntax.ParamExp{Dollar: position, Short: true, Param: &syntax.Lit{ValuePos: position, ValueEnd: position, Value: "?"}}}}}}
	for _, place := range places {
		check.Args = append(check.Args, word(strconv.FormatUint(uint64(place), 10)))
	}
	statement.Cmd = &syntax.Block{Lbrace: position, Rbrace: position, Stmts: []*syntax.Stmt{&inner, {Cmd: check, Position: position}}}
	statement.Redirs = nil
}

func isCheckSaved(statement *syntax.Stmt) bool {
	call, ok := statement.Cmd.(*syntax.CallExpr)
	if !ok || len(call.Args) == 0 || len(call.Args[0].Parts) != 1 {
		return false
	}
	name, ok := call.Args[0].Parts[0].(*syntax.SglQuoted)
	return ok && name.Value == checkSavedName
}
