package bash

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// [[ ]] as commands of the shell, so that && and || judge their second side only where they have to.
func (self *preparer) test(statement *syntax.Stmt, command *syntax.TestClause) {
	expression := command.X
	for {
		inner, ok := expression.(*syntax.ParenTest)
		if !ok {
			break
		}
		expression = inner.X
	}
	made := self.testPart(statement, expression)
	statement.Cmd = made.Cmd
	if made.Negated {
		statement.Cmd = block(made)
	}
	if _, ok := made.Cmd.(*syntax.BinaryCmd); ok && !made.Negated {
		statement.Cmd = block(made)
	}
}

func (self *preparer) testPart(statement *syntax.Stmt, expression syntax.TestExpr) *syntax.Stmt {
	leaf := func(command syntax.Command) *syntax.Stmt {
		return &syntax.Stmt{Position: statement.Position, Cmd: command}
	}
	own := func(words ...*syntax.Word) *syntax.Stmt {
		for i, word := range words {
			words[i] = oneWord(word)
		}
		return leaf(self.hiddenCommand(statement, "[[", words...))
	}
	value := func(expression syntax.TestExpr) *syntax.Word {
		word, ok := expression.(*syntax.Word)
		if !ok {
			return quotedWord("")
		}
		self.word(word)
		if len(word.Parts) == 0 {
			return quotedWord("")
		}
		return &syntax.Word{Parts: asQuoted(word.Parts)}
	}
	switch expression := expression.(type) {
	case *syntax.ParenTest:
		return self.testPart(statement, expression.X)
	case *syntax.UnaryTest:
		switch expression.Op {
		case syntax.TsNot:
			inner := self.testPart(statement, expression.X)
			return &syntax.Stmt{Position: statement.Position, Negated: true, Cmd: block(inner)}
		case syntax.TsEmpStr, syntax.TsNempStr:
			return own(quotedWord(expression.Op.String()), value(expression.X))
		}
		return own(quotedWord(expression.Op.String()), value(expression.X))
	case *syntax.BinaryTest:
		switch expression.Op {
		case syntax.AndTest, syntax.OrTest:
			operator := syntax.AndStmt
			if expression.Op == syntax.OrTest {
				operator = syntax.OrStmt
			}
			return leaf(&syntax.BinaryCmd{Op: operator, X: self.testPart(statement, expression.X), Y: self.testPart(statement, expression.Y)})
		case syntax.TsReMatch:
			pattern, _ := expression.Y.(*syntax.Word)
			return own(value(expression.X), quotedWord("=~"), &syntax.Word{Parts: self.tagged(pattern)})
		case syntax.TsMatchShort, syntax.TsMatch, syntax.TsNoMatch:
			left, _ := expression.X.(*syntax.Word)
			right, _ := expression.Y.(*syntax.Word)
			if left == nil || right == nil {
				break
			}
			made := self.note(statement)
			shown := []*syntax.Word{}
			if self.uses.traces {
				shown = []*syntax.Word{{Parts: []syntax.WordPart{&syntax.DblQuoted{Parts: self.textParts(self.textOf(left), left.Pos().Line())}}}, quotedWord(expression.Op.String()), quotedWord(self.textOf(right))}
			}
			wide := expands(left, right)
			folds := self.uses.patterns || self.bytes || self.uses.locale
			self.word(left)
			self.word(right)
			if folds {
				left = &syntax.Word{Parts: self.valued('c', made, asQuoted(left.Parts)...)}
				right = self.foldedPattern(right)
			}
			if wide {
				left.Parts = append([]syntax.WordPart{self.mark(made)}, left.Parts...)
			}
			expression.X, expression.Y = left, right
			compared := leaf(&syntax.TestClause{Left: statement.Position, Right: statement.Position, X: expression})
			if self.uses.traces {
				return leaf(block(hiddenStep(traceName, shown...), compared))
			}
			return compared
		}
		return own(value(expression.X), quotedWord(expression.Op.String()), value(expression.Y))
	case *syntax.Word:
		return own(value(expression))
	}
	return leaf(&syntax.TestClause{X: expression})
}

// How a redirection's word says what our own code has to open: "name\x01kind note:stream:mode".
//
//	kind    f opens a file, d is another stream's double
//	stream  1 and 2 are the interpreter's own. Those above are kept in script.streams
//	mode    r, w, a and x read, write, append and both. h is the text itself, as of <<<. c overwrites though set -C
//	        forbids it. t says that the word's parts are tagged, since it may be several words. k is exec's, which keeps it
type streamSpec struct {
	name   string
	kind   byte
	note   int
	stream string
	mode   string
}

func (self *streamSpec) part() *syntax.SglQuoted {
	return quotedPart(fmt.Sprintf("%s%c%d:%s:%s", hiddenMark, self.kind, self.note, self.stream, self.mode))
}

func parseStreamSpec(word string) (spec *streamSpec, ok bool) {
	at := strings.LastIndex(word, hiddenMark)
	if at < 0 || at+2 > len(word)-1 {
		return nil, false
	}
	parts := strings.SplitN(word[at+2:], ":", 3)
	if len(parts) != 3 {
		return nil, false
	}
	number, err := strconv.Atoi(parts[0])
	if kind := word[at+1]; kind != 'f' && kind != 'd' {
		return nil, false
	}
	return &streamSpec{name: word[:at], kind: word[at+1], note: number, stream: parts[1], mode: parts[2]}, err == nil
}

func isExec(statement *syntax.Stmt) bool {
	call, ok := statement.Cmd.(*syntax.CallExpr)
	return ok && 0 < len(call.Args) && call.Args[len(call.Args)-1].Lit() == "exec"
}

func (self *preparer) redirections(statement *syntax.Stmt) {
	if len(statement.Redirs) == 0 {
		return
	}
	if first, ok := statement.Redirs[0].Word.Parts[0].(*syntax.SglQuoted); ok && strings.HasPrefix(first.Value, hiddenMark) {
		return
	}
	keeps := isExec(statement)
	redirects := []*syntax.Redirect{}
	for _, redirect := range statement.Redirs {
		literal := redirect.Word.Lit()
		numbered := isDigits(literal) || literal == "-" || strings.HasSuffix(literal, "-") && isDigits(literal[:len(literal)-1]) || literal == ""
		all := redirect.Op == syntax.RdrAll || redirect.Op == syntax.AppAll || redirect.Op == syntax.DplOut && redirect.N == nil && !numbered
		if !all {
			redirects = append(redirects, redirect)
			continue
		}
		// &> file is > file 2>&1
		if redirect.Op == syntax.AppAll {
			redirect.Op = syntax.AppOut
		} else {
			redirect.Op = syntax.RdrOut
		}
		redirects = append(redirects, redirect, &syntax.Redirect{OpPos: redirect.OpPos, Op: syntax.DplOut, N: &syntax.Lit{ValuePos: redirect.OpPos, Value: "2"}, Word: &syntax.Word{Parts: []syntax.WordPart{&syntax.Lit{ValuePos: redirect.OpPos, ValueEnd: redirect.OpPos, Value: "1"}}}})
	}
	places, judges := []uint{}, false
	for _, redirect := range redirects {
		if place, ok := self.redirection(statement, redirect, keeps); ok && !keeps {
			places = append(places, place)
		}
		if redirect.Hdoc != nil && (self.uses.strict || strings.Contains(self.textOf(redirect.Hdoc), "?")) && expands(redirect.Hdoc) {
			judges = true
		}
	}
	statement.Redirs = redirects
	if call, ok := statement.Cmd.(*syntax.CallExpr); ok && judges && 0 < len(call.Args) && self.isProgram(call.Args[len(call.Args)-1].Lit()) {
		// a program's here-document is expanded in the program's own process, which alone ends where that fails
		inner := *statement
		inner.Negated, inner.Background, inner.Semicolon = false, false, syntax.Pos{}
		statement.Cmd, statement.Redirs = block(&syntax.Stmt{Position: statement.Position, Cmd: &syntax.Subshell{Lparen: statement.Position, Rparen: statement.Position, Stmts: []*syntax.Stmt{&inner}}}, hiddenCall(documentName)), nil
	}
	if 0 < len(places) {
		addCheckSaved(statement, places)
	}
}

func (self *preparer) isProgram(name string) bool {
	return name != "" && self.commands[name] != nil && !isShellBuiltin(name)
}

// Changes one redirection, and answers its place where it writes to a file.
func (self *preparer) redirection(statement *syntax.Stmt, redirect *syntax.Redirect, keeps bool) (place uint, writes bool) {
	made := self.note(redirect.Word)
	made.line, made.reading = redirect.OpPos.Line()+self.line, self.readings[statement]
	spec := &streamSpec{kind: 'f', note: self.addNote(made), stream: "1"}
	if redirect.N != nil {
		spec.stream = redirect.N.Value
	} else if redirect.Op == syntax.RdrIn || redirect.Op == syntax.DplIn || redirect.Op == syntax.RdrInOut || redirect.Op == syntax.WordHdoc || redirect.Op == syntax.Hdoc || redirect.Op == syntax.DashHdoc {
		spec.stream = "0"
	}
	if name, ok := strings.CutPrefix(spec.stream, "{"); ok {
		name = strings.TrimSuffix(name, "}")
		if redirect.Op == syntax.DplOut || redirect.Op == syntax.DplIn {
			spec.stream = "$" + name
		} else {
			spec.stream = strconv.Itoa(self.nextStream())
			self.steps = append(self.steps, &syntax.Stmt{Position: statement.Position, Cmd: &syntax.CallExpr{Assigns: []*syntax.Assign{{Name: &syntax.Lit{Value: name}, Value: quotedWord(spec.stream)}}}})
		}
	}
	own := spec.stream != "0" && spec.stream != "1" && spec.stream != "2"
	wide := expands(redirect.Word)
	switch redirect.Op {
	case syntax.Hdoc, syntax.DashHdoc:
		if !redirect.ClosePos.IsValid() {
			word := strings.NewReplacer(`\`, "", `"`, "", "'", "").Replace(made.text)
			self.warnings = append(self.warnings, fmt.Sprintf("line %d: warning: here-document at line %d delimited by end-of-file (wanted `%s')", int(self.line)+1+strings.Count(strings.TrimSuffix(self.text, "\n"), "\n"), made.line, word))
		}
		if redirect.Hdoc != nil && expands(redirect.Hdoc) {
			body := self.note(redirect.Hdoc)
			body.line = made.line
			mark := self.mark(body)
			parts, at := self.documentParts(redirect.Hdoc.Parts), 0
			if _, ok := parts[0].(*syntax.Lit); ok {
				// <<- takes the tabs off the text that a line begins with
				at = 1
			}
			redirect.Hdoc.Parts = slices.Insert(parts, at, syntax.WordPart(mark))
		}
		if !own {
			return 0, false
		}
		text := &syntax.Word{}
		if redirect.Hdoc != nil {
			text.Parts = []syntax.WordPart{&syntax.DblQuoted{Parts: redirect.Hdoc.Parts}}
		}
		redirect.Op, redirect.Word, redirect.Hdoc, spec.mode = syntax.RdrOut, text, nil, "h"
	case syntax.WordHdoc:
		self.word(redirect.Word)
		if wide {
			redirect.Word.Parts = append([]syntax.WordPart{self.mark(made)}, asQuoted(redirect.Word.Parts)...)
		}
		if !own {
			return 0, false
		}
		redirect.Op, spec.mode = syntax.RdrOut, "h"
		redirect.Word.Parts = append(redirect.Word.Parts, quotedPart("\n"))
	case syntax.DplIn, syntax.DplOut:
		if redirect.Op == syntax.DplIn && !own && redirect.Word.Lit() == "-" {
			// the interpreter closes its own input
			return 0, false
		}
		self.word(redirect.Word)
		spec.kind = 'd'
		if own || redirect.Op == syntax.DplOut {
			redirect.Op = syntax.RdrOut
		} else {
			redirect.Op = syntax.RdrIn
		}
	default:
		spec.mode = map[syntax.RedirOperator]string{syntax.RdrIn: "r", syntax.RdrInOut: "x", syntax.RdrOut: "w", syntax.RdrClob: "wc", syntax.AppOut: "a"}[redirect.Op]
		for _, part := range redirect.Word.Parts {
			if substitution, ok := part.(*syntax.ProcSubst); ok {
				if keeps {
					substitution.OpPos = syntax.NewPos(keptPipePosition, 1, 1)
				}
				if own {
					// the interpreter has no streams above 2
					break
				}
				self.word(redirect.Word)
				if redirect.Op == syntax.RdrClob {
					redirect.Op = syntax.RdrOut
				}
				return 0, false
			}
		}
		device := strings.HasPrefix(made.text, deviceFolder+"/")
		if self.isSeveral(redirect.Word) {
			self.leadingTilde(redirect.Word)
			redirect.Word = &syntax.Word{Parts: self.tagged(redirect.Word)}
			spec.mode += "t"
		} else {
			self.word(redirect.Word)
		}
		if wide {
			at := 0
			if _, ok := redirect.Word.Parts[0].(*syntax.Lit); ok {
				at = 1
			}
			parts := append([]syntax.WordPart{}, redirect.Word.Parts[:at]...)
			redirect.Word.Parts = append(append(parts, self.mark(made)), redirect.Word.Parts[at:]...)
		}
		place, writes = uint(spec.note), !strings.Contains(spec.mode, "r") && !device && !own
		if spec.stream == "0" {
			redirect.Op = syntax.RdrIn
		} else {
			redirect.Op = syntax.RdrOut
		}
	}
	if keeps {
		spec.mode += "k"
	}
	redirect.Word.Parts = append(redirect.Word.Parts, spec.part())
	if own {
		redirect.N = nil
	}
	return place, writes
}

// A here-document's parts, where $* is words with one space between them.
func (self *preparer) documentParts(parts []syntax.WordPart) []syntax.WordPart {
	made := []syntax.WordPart{}
	for _, part := range parts {
		if parameter, ok := part.(*syntax.ParamExp); ok && parameter.Param != nil && parameter.Param.Value == "*" && parameter.Exp == nil && parameter.Repl == nil && parameter.Slice == nil && !parameter.Length {
			made = append(made, self.device('j', self.note(part), &syntax.DblQuoted{Parts: []syntax.WordPart{part}}))
			continue
		}
		made = append(made, self.parts([]syntax.WordPart{part}, true)...)
	}
	return made
}

// Whether a redirection's word may become several names or none.
func (self *preparer) isSeveral(word *syntax.Word) bool {
	for _, part := range word.Parts {
		switch part := part.(type) {
		case *syntax.Lit:
			if strings.ContainsAny(part.Value, "*?[") {
				return true
			}
		case *syntax.ParamExp, *syntax.CmdSubst, *syntax.ExtGlob:
			return true
		}
	}
	return false
}

// coproc name command: a job of its own, whose output is ${name[0]} and whose input is ${name[1]}, by the numbers of
// streams that are open here.
func (self *preparer) coprocess(statement *syntax.Stmt, command *syntax.CoprocClause) {
	name := "COPROC"
	if command.Name != nil && command.Name.Lit() != "" {
		name = command.Name.Lit()
	}
	if command.Stmt == nil {
		return
	}
	numbers := []*syntax.Word{}
	texts := []string{}
	for range 4 {
		texts = append(texts, strconv.Itoa(self.nextStream()))
		numbers = append(numbers, quotedWord(texts[len(texts)-1]))
	}
	inner := self.one(command.Stmt)
	redirect := func(operator syntax.RedirOperator, number string) *syntax.Redirect {
		return &syntax.Redirect{OpPos: statement.Position, Op: operator, Word: &syntax.Word{Parts: []syntax.WordPart{&syntax.Lit{ValuePos: statement.Position, ValueEnd: statement.Position, Value: number}}}}
	}
	// the job has its streams once its redirections are done, and then nobody else may hold them open
	job := &syntax.Stmt{Position: statement.Position, Cmd: block(hiddenStep(coprocessName, append([]*syntax.Word{quotedWord("begun")}, numbers...)...), inner),
		Redirs: []*syntax.Redirect{redirect(syntax.DplIn, texts[0]), redirect(syntax.DplOut, texts[3])}}
	self.redirections(job)
	job.Background = true
	statement.Cmd = block(hiddenCall(coprocessName, append([]*syntax.Word{quotedWord("open")}, numbers...)...), job,
		&syntax.Stmt{Cmd: &syntax.CallExpr{Assigns: []*syntax.Assign{
			{Name: &syntax.Lit{Value: name}, Array: &syntax.ArrayExpr{Elems: []*syntax.ArrayElem{{Value: numbers[2]}, {Value: numbers[1]}}}},
			{Name: &syntax.Lit{Value: name + "_PID"}, Value: &syntax.Word{Parts: []syntax.WordPart{plainParameter("!")}}},
		}}})
}
