package bash

import (
	"fmt"
	"strconv"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// What bash has and the interpreter doesn't, by what stands for it in a script. Each would answer something else in
// silence, or fail halfway, so prepare refuses it before the first command runs.
var nameMissing = map[string]string{
	"PIPESTATUS": "PIPESTATUS isn't supported here; use set -o pipefail and $?",
	"BASHPID":    "BASHPID isn't supported here",
	"COPROC":     "coproc isn't supported here",
}

// Makes a script ready for the interpreter, and answers what it has that can't run here, "" for nothing.
func prepare(file *syntax.File) string {
	missing := ""
	refuse := func(position syntax.Pos, text string) {
		if missing == "" {
			missing = fmt.Sprintf("line %d: %s", position.Line(), text)
		}
	}
	syntax.Walk(file, func(node syntax.Node) bool {
		switch node := node.(type) {
		case *syntax.Redirect:
			if node.Op == syntax.RdrClob {
				// nothing here is kept from being overwritten, so that it means >
				node.Op = syntax.RdrOut
			}
			if node.N != nil && node.N.Value != "0" && node.N.Value != "1" && node.N.Value != "2" {
				refuse(node.Pos(), "a script has only the streams 0, 1 and 2 here, not "+node.N.Value+"; use a file in /tmp")
			}
		case *syntax.ParamExp:
			if node.Param != nil && nameMissing[node.Param.Value] != "" {
				refuse(node.Pos(), nameMissing[node.Param.Value])
			}
		case *syntax.CoprocClause:
			refuse(node.Pos(), nameMissing["COPROC"])
		case *syntax.UnaryTest:
			if word, ok := node.X.(*syntax.Word); ok && node.Op == syntax.TsVarSet && strings.Contains(word.Lit(), "[") {
				refuse(node.Pos(), "-v with an array's element isn't supported here; use ${name[key]+set}")
			}
		case *syntax.DeclClause:
			for _, word := range node.Args {
				if word.Name == nil && word.Value != nil && word.Value.Lit() == "-i" {
					refuse(word.Pos(), node.Variant.Value+" -i isn't supported here; use $((...))")
				}
			}
		}
		return missing == ""
	})
	if missing == "" {
		for _, statement := range redirecting(file) {
			markRedirections(statement)
			addCheckSaved(statement)
		}
	}
	return missing
}

// Stands in a redirection's word between the file's name and its place, as "name\x01offset:line". The interpreter opens
// a file without saying where in the script that is.
const placeMark = "\x01"

func markRedirections(statement *syntax.Stmt) {
	for _, redirect := range statement.Redirs {
		if !opensFile(redirect) {
			continue
		}
		position := redirect.Pos()
		redirect.Word.Parts = append(redirect.Word.Parts, &syntax.SglQuoted{Left: position, Right: position, Value: fmt.Sprintf("%s%d:%d", placeMark, position.Offset(), position.Line())})
	}
}

// A redirection's file name and its place, as markRedirections joined them. A line of 0 is for one without a mark.
func placeOfRedirection(word string) (name string, offset uint, line uint) {
	at := strings.LastIndex(word, placeMark)
	if at < 0 {
		return word, 0, 0
	}
	if _, err := fmt.Sscanf(word[at+len(placeMark):], "%d:%d", &offset, &line); err != nil {
		return word, 0, 0
	}
	return word[:at], offset, line
}

// Whether a redirection opens a file by its name: not another stream, a here-document or a command's pipe.
func opensFile(redirect *syntax.Redirect) bool {
	switch redirect.Op {
	case syntax.RdrIn, syntax.RdrInOut, syntax.RdrOut, syntax.AppOut, syntax.RdrAll, syntax.AppAll:
		for _, part := range redirect.Word.Parts {
			if _, ok := part.(*syntax.ProcSubst); ok {
				return false
			}
		}
		return true
	}
	return false
}

// The name of the command that addCheckSaved adds, which holds a space so that no script means it.
const checkSavedName = "check saved"

// The statements of a script that have a redirection of their own.
func redirecting(file *syntax.File) []*syntax.Stmt {
	found := []*syntax.Stmt{}
	syntax.Walk(file, func(node syntax.Node) bool {
		if statement, ok := node.(*syntax.Stmt); ok && 0 < len(statement.Redirs) {
			found = append(found, statement)
		}
		return true
	})
	return found
}

// The places of a statement's redirections into files.
func writes(statement *syntax.Stmt) []uint {
	places := []uint{}
	if call, ok := statement.Cmd.(*syntax.CallExpr); ok && 0 < len(call.Args) && call.Args[0].Lit() == "exec" {
		// its files stay open until the script ends, which Run checks
		return nil
	}
	for _, redirect := range statement.Redirs {
		if first, ok := redirect.Word.Parts[0].(*syntax.Lit); ok && strings.HasPrefix(first.Value, deviceFolder+"/") {
			continue
		}
		if opensFile(redirect) && redirect.Op != syntax.RdrIn {
			places = append(places, redirect.Pos().Offset())
		}
	}
	return places
}

// Makes a statement S that writes to files into { S; "check saved" $? places; }, whose status says whether they were
// saved. What stands around it, a !, an & or a pipe, stays around the whole.
func addCheckSaved(statement *syntax.Stmt) {
	places := writes(statement)
	if len(places) == 0 {
		return
	}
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
