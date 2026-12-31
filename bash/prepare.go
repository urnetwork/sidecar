package bash

import (
	"slices"
	"strconv"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// The interpreter runs a script's tree and tells little of what it does. So a tree is changed before it runs: commands of
// our own stand in it where bash does something that the interpreter doesn't, and marks where a message has to say its
// line. Nothing of a script means one of them, since each name begins with a byte that no script's word has.
//
//	marks     $(<"\x01n12") expands to nothing and says that note 12 is where the script is. See script.device
//	devices   $(<"\x01a12:1 + x") expands to what our own code makes of its text, as for an expression
//	commands  "\x01enter" && "\x01same" runs our code and leaves $? as it was
const hiddenMark = "\x01"

// Where something of a script is, for a message about it.
type note struct {
	// What a message begins with: the script's name, or "environment" within a function of a command string.
	source string
	line   uint
	// The text of it, as it stands in the script.
	text string
	// What is expanded there.
	node syntax.Node
	// Its command is the last of a command string, which bash then runs in its own place.
	last bool
	// A person typed it, and sees which line it is.
	typed bool
	// Its command may read the file that it writes, nil for none.
	reading *readingPlace
}

// Set in the offset of a position to say that the rest of it is a note's number.
const notePosition = 1 << 28

// Whether a text uses something for which the tree has to say more, by what stands for it in the text.
type scriptUsage struct {
	pipes, traps, names, level, seconds, strict, stops, patterns, fields, aliases, functions, extended, locale bool
	debug, returns, traces                                                                                     bool
}

// What a typed script's later lines may ask of its earlier ones, as ${PIPESTATUS[0]} does, or change for a function that
// is there already, as set -e does. The rest is left to the line that says it: it slows each command or each call of a
// function, or changes what the interpreter does itself.
func usageOfTyped() scriptUsage {
	return scriptUsage{pipes: true, stops: true, patterns: true, aliases: true, extended: true, locale: true, traces: true}
}

func (self *scriptUsage) read(text string) {
	has := func(words ...string) bool {
		return slices.ContainsFunc(words, func(word string) bool { return strings.Contains(text, word) })
	}
	self.pipes = self.pipes || has("PIPESTATUS")
	self.traps = self.traps || has("trap")
	self.debug = self.debug || has("DEBUG")
	self.returns = self.returns || has("RETURN")
	self.traces = self.traces || setsOption(text, 'x') || has("xtrace")
	self.names = self.names || has("FUNCNAME", "BASH_LINENO", "BASH_SOURCE", "caller")
	self.level = self.level || has("BASH_SUBSHELL")
	self.seconds = self.seconds || has("SECONDS", "EPOCH")
	self.strict = self.strict || setsOption(text, 'u') || has("nounset")
	self.stops = self.stops || setsOption(text, 'e') || has("errexit")
	self.patterns = self.patterns || has("nocasematch")
	self.extended = self.extended || has("extglob")
	self.locale = self.locale || has("LC_ALL=", "LC_CTYPE=", "LANG=")
	self.fields = self.fields || has("failglob", "GLOBIGNORE", "extglob") || splitsOtherwise(text)
	self.aliases = self.aliases || has("alias")
}

// Whether a text has set or bash with one of the letters of set.
func setsOption(text string, letter byte) bool {
	for {
		at := strings.Index(text, " -")
		if at < 0 {
			return false
		}
		before := text[:at]
		text = text[at+2:]
		if !strings.HasSuffix(before, "set") && !strings.HasSuffix(before, "sh") {
			continue
		}
		for i := 0; i < len(text) && isNameByte(text[i]); i++ {
			if text[i] == letter {
				return true
			}
		}
	}
}

// Whether a text sets IFS to more than spaces for longer than one read.
func splitsOtherwise(text string) bool {
	for {
		_, after, found := strings.Cut(text, "IFS=")
		if !found {
			return false
		}
		reader := &syntaxReader{text: after}
		_ = reader.guarded(reader.word)
		value, rest := after[:reader.at], strings.TrimLeft(after[reader.at:], " \t")
		text = after[reader.at:]
		if strings.HasPrefix(rest, "read") || strings.HasPrefix(rest, "mapfile") {
			continue
		}
		if strings.Trim(strings.NewReplacer(`\n`, "", `\t`, "", `\r`, "").Replace(value), "$'\" \t\n") != "" {
			return true
		}
	}
}

// Changes one text's tree.
type preparer struct {
	*script
	text string
	// Added to every line: where the text itself is, for one that eval runs.
	line uint
	// What messages begin with outside functions and in them.
	source, functionSource string
	inFunction             bool
	// The text is printed and read again, so that no position is kept.
	printed bool
	// The first thing of the script that can't run here, "" for none.
	missing string
	// The script's last command, nil for none that bash runs in its own place.
	final *syntax.Stmt
	// What has to run before the statement that is changed.
	steps []*syntax.Stmt
	// What fails is looked over where the statement stands: before && and ||, after !, and as a condition.
	isIgnoring bool
	// Statements of commands that may read the file they write.
	readings map[*syntax.Stmt]*readingPlace
}

func (self *preparer) refuse(position syntax.Pos, text string) {
	if self.missing == "" {
		self.missing = "line " + strconv.Itoa(int(position.Line()+self.line)) + ": " + text
	}
}

func (self *preparer) note(node syntax.Node) *note {
	made := &note{source: self.source, line: node.Pos().Line() + self.line, text: self.textOf(node), node: node, typed: self.typed && self.source == self.name}
	if self.inFunction {
		made.source = self.functionSource
	}
	return made
}

// A node as it stands in the script.
func (self *preparer) textOf(node syntax.Node) string {
	begin, end := node.Pos(), node.End()
	if !begin.IsValid() || !end.IsValid() || end.Offset() < begin.Offset() || uint(len(self.text)) < end.Offset() {
		return ""
	}
	return self.text[begin.Offset():end.Offset()]
}

func quotedPart(text string) *syntax.SglQuoted { return &syntax.SglQuoted{Value: text} }

func quotedWord(text string) *syntax.Word {
	return &syntax.Word{Parts: []syntax.WordPart{quotedPart(text)}}
}

// $(<"\x01...") with a letter for what makes its value, a note, and the text it is made of.
func (self *preparer) device(letter byte, made *note, parts ...syntax.WordPart) *syntax.CmdSubst {
	word := &syntax.Word{Parts: append([]syntax.WordPart{quotedPart(hiddenMark + string(letter) + strconv.Itoa(self.addNote(made)) + ":")}, parts...)}
	return &syntax.CmdSubst{Left: made.node.Pos(), Right: made.node.Pos(), Stmts: []*syntax.Stmt{{Position: made.node.Pos(), Redirs: []*syntax.Redirect{{OpPos: made.node.Pos(), Op: syntax.RdrIn, Word: word}}}}}
}

// A device whose value may end in lines, which $(...) takes off its end. A second part puts them back.
func (self *preparer) valued(letter byte, made *note, parts ...syntax.WordPart) []syntax.WordPart {
	first, count := byte('K'), self.device('k', made)
	if letter != 's' && !slices.ContainsFunc(parts, changesShell) {
		first, count = letter, self.device('k', made, append([]syntax.WordPart{quotedPart(string(letter))}, parts...)...)
	} else {
		parts = append([]syntax.WordPart{quotedPart(string(letter))}, parts...)
	}
	lines := &syntax.ParamExp{Dollar: made.node.Pos(), Param: &syntax.Lit{Value: shellLinesName}, Index: &syntax.Word{Parts: []syntax.WordPart{count}}}
	return []syntax.WordPart{self.device(first, made, parts...), lines}
}

// Whether a part does more than answer a value, so that it can't be expanded twice.
func changesShell(part syntax.WordPart) bool {
	changes := false
	syntax.Walk(part, func(node syntax.Node) bool {
		switch node := node.(type) {
		case *syntax.CmdSubst:
			text := ""
			if len(node.Stmts) == 1 && len(node.Stmts[0].Redirs) == 1 && node.Stmts[0].Cmd == nil {
				word := node.Stmts[0].Redirs[0].Word
				if quoted, ok := word.Parts[0].(*syntax.SglQuoted); ok {
					text = quoted.Value
				}
			}
			// the devices that only change a text
			changes = changes || !strings.HasPrefix(text, hiddenMark) || strings.IndexByte("ncULuo#/%lq", text[len(hiddenMark)]) < 0
		case *syntax.ArithmExp, *syntax.ProcSubst:
			changes = true
		case *syntax.ParamExp:
			changes = changes || node.Exp != nil && (node.Exp.Op == syntax.AssignUnset || node.Exp.Op == syntax.AssignUnsetOrNull) || node.Param != nil && strings.HasSuffix(node.Param.Value, "RANDOM")
		}
		return !changes
	})
	return changes
}

func (self *preparer) mark(made *note) *syntax.CmdSubst { return self.device('n', made) }

// A command of our own.
func hiddenCall(name string, words ...*syntax.Word) *syntax.Stmt {
	return &syntax.Stmt{Cmd: &syntax.CallExpr{Args: append([]*syntax.Word{quotedWord(hiddenMark + name)}, words...)}}
}

// A command of our own that answers $? as it was, for which the shell neither stops nor calls a trap.
func hiddenStep(name string, words ...*syntax.Word) *syntax.Stmt {
	return &syntax.Stmt{Cmd: &syntax.BinaryCmd{Op: syntax.AndStmt, X: hiddenCall(name, words...), Y: hiddenCall(sameName)}}
}

func plainParameter(name string) *syntax.ParamExp {
	return &syntax.ParamExp{Param: &syntax.Lit{Value: name}}
}

func block(statements ...*syntax.Stmt) *syntax.Block { return &syntax.Block{Stmts: statements} }

func (self *preparer) statements(list []*syntax.Stmt) []*syntax.Stmt {
	made := []*syntax.Stmt{}
	for _, statement := range list {
		made = append(made, self.around(statement, true)...)
	}
	return made
}

// A statement with what has to run before and after it. before is false where it has no list around it, so that the
// whole becomes one.
func (self *preparer) around(statement *syntax.Stmt, inList bool) []*syntax.Stmt {
	before, after := []*syntax.Stmt{}, []*syntax.Stmt{}
	text := ""
	if self.uses.seconds || self.uses.pipes {
		text = self.textOf(statement)
	}
	if self.uses.seconds && (strings.Contains(text, "SECONDS") || strings.Contains(text, "EPOCHREALTIME")) {
		if call, ok := statement.Cmd.(*syntax.CallExpr); ok && len(call.Args) == 0 && slices.ContainsFunc(call.Assigns, func(one *syntax.Assign) bool { return one.Name.Value == "SECONDS" }) {
			after = append(after, hiddenStep(secondsName, quotedWord("set")))
		} else {
			before = append(before, hiddenStep(secondsName))
		}
	}
	if self.uses.pipes && strings.Contains(text, "PIPESTATUS") {
		before = append(before, hiddenStep(pipesName))
	}
	if self.uses.debug && self.uses.traps {
		before = append(before, hiddenStep(debugName, quotedWord(strconv.Itoa(self.addNote(self.note(statement))))))
	}
	if call, ok := statement.Cmd.(*syntax.CallExpr); ok && self.uses.names && 0 < len(call.Args) && (call.Args[0].Lit() == "source" || call.Args[0].Lit() == ".") {
		after = append(after, hiddenStep(sourcedName))
	}
	passed, isIgnored, outer := self.isPassed(statement), self.isIgnored(statement), self.isIgnoring
	self.isIgnoring = outer || isIgnored
	changed, fields := self.statement(statement)
	self.isIgnoring = outer
	before = append(before, fields...)
	if isIgnored && changed.Negated {
		inner := &syntax.Stmt{Position: changed.Position, Cmd: changed.Cmd}
		changed.Cmd = ignored(inner)
	}
	if passed && (inList || 0 < len(before)+len(after)) {
		keepStatus(changed)
		after = append([]*syntax.Stmt{hiddenStep(giveStatusName)}, after...)
	}
	if len(before)+len(after) == 0 {
		return []*syntax.Stmt{changed}
	}
	all := append(append(before, changed), after...)
	if inList {
		return all
	}
	return []*syntax.Stmt{{Position: statement.Position, Cmd: block(all...)}}
}

func (self *preparer) one(statement *syntax.Stmt) *syntax.Stmt {
	if statement == nil {
		return nil
	}
	return self.around(statement, false)[0]
}

// Changes a statement, and answers what has to run before it.
func (self *preparer) statement(statement *syntax.Stmt) (changed *syntax.Stmt, before []*syntax.Stmt) {
	if self.missing != "" {
		return statement, nil
	}
	alone := self.isAlone(statement) && !(self.uses.pipes && statement.Background && self.mayEndShell(statement))
	outer := self.steps
	self.steps = nil
	defer func() { self.steps = outer }()
	self.reading(statement)
	switch command := statement.Cmd.(type) {
	case *syntax.CallExpr:
		self.call(statement, command)
	case *syntax.Subshell:
		command.Stmts = self.inside(self.ignoring(self.statements(command.Stmts)), false)
	case *syntax.Block:
		command.Stmts = self.statements(command.Stmts)
	case *syntax.IfClause:
		for part := command; part != nil; part = part.Else {
			part.Cond, part.Then = self.condition(part.Cond), self.statements(part.Then)
		}
	case *syntax.WhileClause:
		number := quotedWord(strconv.Itoa(self.addNote(self.note(command))))
		kind := map[bool]string{true: "until", false: "while"}[command.Until]
		command.Cond = append(self.condition(command.Cond), hiddenStep(loopTestName, number, quotedWord(kind)))
		command.Do = append(self.statements(command.Do), hiddenStep(loopBodyName, number))
		inner := &syntax.Stmt{Position: statement.Position, Cmd: command}
		statement.Cmd = block(inner, hiddenStep(loopEndName, number))
	case *syntax.ForClause:
		self.loop(statement, command)
	case *syntax.CaseClause:
		self.choice(command)
	case *syntax.BinaryCmd:
		self.binary(statement, command)
	case *syntax.FuncDecl:
		self.function(statement, command)
	case *syntax.ArithmCmd:
		self.arithmeticCommand(statement, command)
	case *syntax.LetClause:
		words := []*syntax.Word{}
		for _, expression := range command.Exprs {
			words = append(words, self.letWord(expression))
		}
		statement.Cmd = self.hiddenCommand(statement, "let", words...)
	case *syntax.TestClause:
		self.test(statement, command)
	case *syntax.DeclClause:
		self.declaration(statement, command)
	case *syntax.TimeClause:
		// the interpreter writes the times to standard output
		place := quotedWord(strconv.Itoa(self.addNote(self.note(statement))))
		if command.Stmt != nil {
			if call, ok := command.Stmt.Cmd.(*syntax.CallExpr); ok && 1 < len(call.Args) && len(call.Assigns) == 0 && call.Args[0].Lit() == "--" {
				// which bash takes for -p too
				call.Args, command.PosixFormat = call.Args[1:], true
			}
		}
		form := ""
		if command.PosixFormat {
			form = "p"
		}
		timed := []*syntax.Stmt{hiddenStep(clockName, place)}
		if command.Stmt != nil {
			timed = append(timed, self.around(command.Stmt, true)...)
		}
		statement.Cmd = block(append(timed, hiddenStep(timesName, place, quotedWord(form)))...)
	case *syntax.CoprocClause:
		self.coprocess(statement, command)
	}
	self.redirections(statement)
	if statement.Background && !alone {
		inner := *statement
		inner.Background, inner.Semicolon = false, syntax.Pos{}
		list := self.inside([]*syntax.Stmt{&inner}, false)
		if self.uses.pipes {
			// it may end after the pipeline's element that it is in
			list = append([]*syntax.Stmt{hiddenStep(elementBeginName)}, list...)
		}
		statement.Cmd, statement.Redirs, statement.Negated = block(list...), nil, false
	}
	return statement, self.steps
}

// A command of our own in the place of one of the script's, with the line that it has there.
func (self *preparer) hiddenCommand(statement *syntax.Stmt, name string, words ...*syntax.Word) *syntax.CallExpr {
	made := self.note(statement)
	call := &syntax.CallExpr{Args: append([]*syntax.Word{quotedWord(hiddenMark + name)}, words...)}
	self.place(call, made, true)
	return call
}

// What stands around a word of a hidden command that has to stay one, as in [[ "$@" ]]: the shell makes none or several of a
// list. Its command joins them again, see joinedWords.
const oneWordMark = "\x01\x02"

func oneWord(word *syntax.Word) *syntax.Word {
	if !expands(word) {
		return word
	}
	return &syntax.Word{Parts: slices.Concat([]syntax.WordPart{quotedPart(oneWordMark)}, word.Parts, []syntax.WordPart{quotedPart(oneWordMark)})}
}

// The words of a hidden command with each that oneWord marked as one again, its parts with a space between them as bash
// has them.
func joinedWords(words []string) []string {
	joined := []string{}
	for i := 0; i < len(words); i += 1 {
		begun, ok := strings.CutPrefix(words[i], oneWordMark)
		if !ok {
			joined = append(joined, words[i])
			continue
		}
		parts := []string{begun}
		for !strings.HasSuffix(parts[len(parts)-1], oneWordMark) && i+1 < len(words) {
			i += 1
			parts = append(parts, words[i])
		}
		joined = append(joined, strings.TrimSuffix(strings.Join(parts, " "), oneWordMark))
	}
	return joined
}

// Puts a note's number into a command's position, and its mark before the words where they are expanded.
func (self *preparer) place(call *syntax.CallExpr, made *note, expands bool) {
	if expands || self.printed {
		mark := &syntax.Word{Parts: []syntax.WordPart{self.mark(made)}}
		at := 0
		if self.uses.aliases && 0 < len(call.Args) {
			// an alias is looked for in the first word
			at = 1
		}
		call.Args = slices.Insert(call.Args, at, mark)
	}
	if len(call.Args) == 0 {
		return
	}
	position := syntax.NewPos(notePosition|uint(self.addNote(made)), min(made.line, 1<<17), 1)
	switch first := call.Args[0].Parts[0].(type) {
	case *syntax.Lit:
		first.ValuePos = position
	case *syntax.SglQuoted:
		first.Left = position
	case *syntax.DblQuoted:
		first.Left = position
	case *syntax.ParamExp:
		first.Dollar = position
	case *syntax.CmdSubst:
		first.Left = position
	case *syntax.ArithmExp:
		first.Left = position
	case *syntax.ExtGlob:
		first.OpPos = position
	case *syntax.ProcSubst:
		first.OpPos = position
	}
}

func expands(words ...*syntax.Word) bool {
	found := false
	for _, word := range words {
		if word == nil {
			continue
		}
		syntax.Walk(word, func(node syntax.Node) bool {
			switch node.(type) {
			case *syntax.ParamExp, *syntax.CmdSubst, *syntax.ArithmExp, *syntax.ProcSubst, *syntax.ExtGlob:
				found = true
			}
			return !found
		})
	}
	return found
}

func (self *preparer) call(statement *syntax.Stmt, call *syntax.CallExpr) {
	made := self.note(call)
	made.last, made.reading = statement == self.final && len(statement.Redirs) == 0, self.readings[statement]
	wide := len(call.Args) == 0 || expands(call.Args...)
	for _, assign := range call.Assigns {
		self.assign(assign)
		wide = wide || self.printed || assign.Value != nil && expands(assign.Value) || assign.Array != nil || assign.Index != nil
	}
	self.lastSubstitution(call)
	for i, word := range call.Args {
		self.countBraces(word)
		if replaced := self.fieldsWord(word); replaced != nil {
			call.Args[i] = replaced
			continue
		}
		self.word(word)
		self.argumentTilde(word)
	}
	if len(call.Args) == 0 && 0 < len(statement.Redirs) && 0 < len(call.Assigns) {
		// bash sets the variables though a file can't be opened
		inner := &syntax.Stmt{Position: statement.Position, Cmd: call}
		self.place(call, made, true)
		statement.Cmd = &syntax.CallExpr{Args: []*syntax.Word{quotedWord(hiddenMark + sameName)}}
		self.steps = append(self.steps, inner)
		return
	}
	if len(call.Args) == 0 && len(call.Assigns) == 0 {
		return
	}
	self.place(call, made, wide)
}

// echo $(false) $? has the status of the substitution before it, which the interpreter gives only after the command.
func (self *preparer) lastSubstitution(call *syntax.CallExpr) {
	substituted := false
	change := func(parts []syntax.WordPart) {
		for i, part := range parts {
			switch part := part.(type) {
			case *syntax.CmdSubst:
				if !substituted && 0 < len(part.Stmts) && part.Stmts[0].Cmd != nil {
					part.Stmts = append(part.Stmts, hiddenStep(substitutedName))
				}
				substituted = true
			case *syntax.ParamExp:
				if substituted && part.Param != nil && part.Param.Value == "?" && part.Exp == nil && !part.Length {
					parts[i] = self.device('?', self.note(part))
				}
			}
		}
	}
	uses := false
	for _, word := range call.Args {
		syntax.Walk(word, func(node syntax.Node) bool {
			if parameter, ok := node.(*syntax.ParamExp); ok && parameter.Param != nil && parameter.Param.Value == "?" {
				uses = true
			}
			return !uses
		})
	}
	if !uses {
		return
	}
	for _, word := range call.Args {
		change(word.Parts)
		for _, part := range word.Parts {
			if quoted, ok := part.(*syntax.DblQuoted); ok {
				change(quoted.Parts)
			}
		}
	}
}

func (self *preparer) countBraces(word *syntax.Word) {
	if count := self.settings.FieldCount; count < braceCount(word, count) {
		self.refuse(word.Pos(), "a range of more than "+strconv.Itoa(count)+" words; count in a loop, as for ((i = 0; i < n; i++)), or use seq")
	}
}

// What a subshell begins and ends with. substitution is $(...), where set -e doesn't hold.
func (self *preparer) inside(list []*syntax.Stmt, substitution bool) []*syntax.Stmt {
	if len(list) == 0 {
		return list
	}
	if self.uses.traps || self.uses.level {
		return append(append([]*syntax.Stmt{hiddenStep(enterName)}, self.quietly(list, substitution)...), hiddenStep(leaveName))
	}
	return self.quietly(list, substitution)
}

func (self *preparer) quietly(list []*syntax.Stmt, substitution bool) []*syntax.Stmt {
	if !substitution || !self.uses.stops {
		return list
	}
	return append([]*syntax.Stmt{hiddenStep(goOnName)}, list...)
}

func (self *preparer) loop(statement *syntax.Stmt, command *syntax.ForClause) {
	switch loop := command.Loop.(type) {
	case *syntax.WordIter:
		if loop.Name != nil && !isVariableName(loop.Name.Value) {
			statement.Cmd = self.hiddenCommand(statement, sayName, quotedWord("1"), quotedWord("`"+loop.Name.Value+"': not a valid identifier"))
			return
		}
		wide := expands(loop.Items...)
		for i, word := range loop.Items {
			self.countBraces(word)
			if replaced := self.fieldsWord(word); replaced != nil {
				loop.Items[i] = replaced
				continue
			}
			self.word(word)
			self.argumentTilde(word)
		}
		if wide {
			loop.Items = append([]*syntax.Word{{Parts: []syntax.WordPart{self.mark(self.note(command))}}}, loop.Items...)
		}
	case *syntax.CStyleLoop:
		for _, part := range []*syntax.ArithmExpr{&loop.Init, &loop.Cond, &loop.Post} {
			if *part == nil {
				continue
			}
			made := self.arithmeticNote(*part, "((: ")
			self.expression(*part)
			*part = &syntax.BinaryArithm{Op: syntax.Comma, X: &syntax.Word{Parts: []syntax.WordPart{self.mark(made)}}, Y: *part}
		}
		// the interpreter ends such a loop at a turn whose last command fails, so each ends well, and the next begins with
		// what that command answered
		number := quotedWord(strconv.Itoa(self.addNote(self.note(command))))
		command.Do = append(append([]*syntax.Stmt{hiddenStep(turnBeginName, number)}, self.statements(command.Do)...), hiddenStep(turnEndName, number))
		inner := &syntax.Stmt{Position: statement.Position, Cmd: command}
		statement.Cmd = block(inner, hiddenStep(turnsOverName, number))
		return
	}
	command.Do = self.statements(command.Do)
}

func (self *preparer) choice(command *syntax.CaseClause) {
	made := self.note(command.Word)
	wide := expands(command.Word)
	self.word(command.Word)
	folds := self.uses.patterns || self.bytes || self.uses.locale
	if folds {
		command.Word = &syntax.Word{Parts: self.valued('c', made, asQuoted(command.Word.Parts)...)}
	} else if wide {
		command.Word.Parts = append([]syntax.WordPart{self.mark(made)}, command.Word.Parts...)
	}
	for _, item := range command.Items {
		for i, pattern := range item.Patterns {
			self.word(pattern)
			if folds {
				item.Patterns[i] = self.foldedPattern(pattern)
			}
		}
		item.Stmts = self.statements(item.Stmts)
	}
}

// Parts that keep their value as it is: within double quotes, but for a leading ~, which is a folder.
func asQuoted(parts []syntax.WordPart) []syntax.WordPart {
	made := []syntax.WordPart{}
	for i, part := range parts {
		switch part := part.(type) {
		case *syntax.SglQuoted, *syntax.DblQuoted:
			made = append(made, part)
		case *syntax.Lit:
			if i == 0 && strings.HasPrefix(part.Value, "~") {
				value := ""
				rest := part.Value[1:]
				if at := strings.IndexByte(rest, '/'); 0 <= at {
					value, rest = rest[:at], rest[at:]
				} else {
					value, rest = rest, ""
				}
				if value == "" {
					made = append(made, &syntax.DblQuoted{Parts: []syntax.WordPart{plainParameter("HOME")}}, quotedPart(unescaped(rest)))
					continue
				}
			}
			made = append(made, quotedPart(unescaped(part.Value)))
		default:
			made = append(made, &syntax.DblQuoted{Parts: []syntax.WordPart{part}})
		}
	}
	return made
}

// An unquoted text without the backslashes that quote.
func unescaped(text string) string {
	out := strings.Builder{}
	for i := 0; i < len(text); i++ {
		if text[i] == '\\' && i+1 < len(text) {
			i += 1
			if text[i] == '\n' {
				continue
			}
		}
		out.WriteByte(text[i])
	}
	return out.String()
}

// A pattern in capitals or not, and by bytes, as the shell has it when it runs. What is quoted keeps to be no pattern.
func (self *preparer) foldedPattern(pattern *syntax.Word) *syntax.Word {
	made := &syntax.Word{}
	for i, part := range pattern.Parts {
		place := self.note(pattern)
		switch part := part.(type) {
		case *syntax.Lit:
			if i == 0 && strings.HasPrefix(part.Value, "~") {
				made.Parts = append(made.Parts, part)
				continue
			}
			made.Parts = append(made.Parts, self.valued('c', place, quotedPart(part.Value))...)
		case *syntax.SglQuoted, *syntax.DblQuoted:
			made.Parts = append(made.Parts, &syntax.DblQuoted{Parts: self.valued('c', place, part)})
		case *syntax.ExtGlob:
			made.Parts = append(made.Parts, part)
		default:
			made.Parts = append(made.Parts, self.valued('c', place, &syntax.DblQuoted{Parts: []syntax.WordPart{part}})...)
		}
	}
	return made
}

func (self *preparer) binary(statement *syntax.Stmt, command *syntax.BinaryCmd) {
	if command.Op == syntax.AndStmt || command.Op == syntax.OrStmt {
		outer := self.isIgnoring
		self.isIgnoring = true
		command.X = self.one(command.X)
		self.isIgnoring = outer
		command.Y = self.one(command.Y)
		return
	}
	if command.Op == syntax.PipeAll {
		// a |& b is a 2>&1 | b
		left := command.X
		for {
			if inner, ok := left.Cmd.(*syntax.BinaryCmd); ok && (inner.Op == syntax.Pipe || inner.Op == syntax.PipeAll) {
				left = inner.Y
				continue
			}
			break
		}
		left.Redirs = append(left.Redirs, &syntax.Redirect{OpPos: command.OpPos, Op: syntax.DplOut, N: &syntax.Lit{Value: "2"}, Word: &syntax.Word{Parts: []syntax.WordPart{&syntax.Lit{Value: "1"}}}})
		command.Op = syntax.Pipe
	}
	if !self.uses.pipes {
		command.X, command.Y = self.element(command.X), self.element(command.Y)
		return
	}
	// each element keeps its status, and the whole puts them together
	number := self.addNote(self.note(command))
	count := 0
	var change func(command *syntax.BinaryCmd)
	keep := func(element *syntax.Stmt) *syntax.Stmt {
		place := []*syntax.Word{quotedWord(strconv.Itoa(number)), quotedWord(strconv.Itoa(count))}
		count += 1
		element = self.element(element)
		begin := hiddenStep(elementBeginName, place...)
		if _, ok := element.Cmd.(*syntax.CallExpr); ok && !element.Negated {
			// whether it fails or not, and without ending the shell of set -e before that
			passed := &syntax.Stmt{Position: element.Position, Cmd: &syntax.BinaryCmd{Op: syntax.AndStmt, X: element, Y: hiddenCall(elementName, place...)}}
			either := &syntax.Stmt{Position: element.Position, Cmd: &syntax.BinaryCmd{Op: syntax.OrStmt, X: passed, Y: hiddenCall(elementName, place...)}}
			return &syntax.Stmt{Position: element.Position, Cmd: block(begin, either)}
		}
		return &syntax.Stmt{Position: element.Position, Cmd: block(begin, element, hiddenStep(elementName, place...))}
	}
	change = func(command *syntax.BinaryCmd) {
		if inner, ok := command.X.Cmd.(*syntax.BinaryCmd); ok && (inner.Op == syntax.Pipe || inner.Op == syntax.PipeAll) && len(command.X.Redirs) == 0 {
			change(inner)
			inner.Op = syntax.Pipe
		} else {
			command.X = keep(command.X)
		}
		command.Y = keep(command.Y)
	}
	change(command)
	inner := &syntax.Stmt{Position: statement.Position, Cmd: command}
	statement.Cmd = block(inner, hiddenStep(pipelineName, quotedWord(strconv.Itoa(number)), quotedWord(strconv.Itoa(count))))
}

// One command of a pipeline, which is a shell of its own.
func (self *preparer) element(statement *syntax.Stmt) *syntax.Stmt {
	if inner, ok := statement.Cmd.(*syntax.BinaryCmd); ok && (inner.Op == syntax.Pipe || inner.Op == syntax.PipeAll) {
		return self.one(statement)
	}
	alone, ends := self.isAlone(statement), self.mayEndShell(statement)
	changed := self.one(statement)
	if ends {
		changed = self.ignoring([]*syntax.Stmt{changed})[0]
	}
	if alone {
		return changed
	}
	return &syntax.Stmt{Position: statement.Position, Cmd: block(self.inside([]*syntax.Stmt{changed}, false)...)}
}

// Whether a command that becomes a shell of its own can do without its beginning and its end: it is a program or a
// builtin that knows nothing of them.
func (self *preparer) isAlone(statement *syntax.Stmt) bool {
	if !self.uses.traps && !self.uses.level {
		return true
	}
	call, ok := statement.Cmd.(*syntax.CallExpr)
	if !ok || strings.Contains(self.textOf(statement), "BASH_SUBSHELL") {
		return false
	}
	if len(call.Args) == 0 {
		return true
	}
	name := call.Args[0].Lit()
	return self.isProgram(name) || builtinPrograms[name] != nil || name == "read" || name == "kill" || name == "wait"
}

// Whether a command that becomes a shell of its own may end it, which a program never does.
func (self *preparer) mayEndShell(statement *syntax.Stmt) bool {
	call, ok := statement.Cmd.(*syntax.CallExpr)
	return !ok || 0 < len(call.Args) && !self.isProgram(call.Args[0].Lit())
}

func (self *preparer) function(statement *syntax.Stmt, command *syntax.FuncDecl) {
	if command.Name == nil || command.Body == nil {
		return
	}
	name := command.Name.Value
	made := self.note(command)
	number := self.addNote(made)
	outer, ignoring := self.inFunction, self.isIgnoring
	self.inFunction, self.isIgnoring = true, false
	printed := printFunction(name, command.Body)
	made.text = printed
	body := self.one(command.Body)
	self.inFunction, self.isIgnoring = outer, ignoring
	if self.uses.names || self.uses.traps {
		body = &syntax.Stmt{Position: body.Position, Cmd: block(hiddenStep(callName, quotedWord(name), quotedWord(strconv.Itoa(number))), body, hiddenStep(returnName))}
	}
	command.Body = body
	inner := &syntax.Stmt{Position: statement.Position, Cmd: command}
	statement.Cmd = block(inner, hiddenCall(functionName, quotedWord(name), quotedWord(strconv.Itoa(number))))
}

func (self *preparer) assign(assign *syntax.Assign) {
	if assign.Value == nil && assign.Array == nil && !assign.Naked {
		assign.Value = quotedWord("")
	}
	if assign.Value != nil {
		for i, part := range assign.Value.Parts {
			if literal, ok := part.(*syntax.Lit); ok {
				literal.Value = tildesKept(literal.Value, i == 0)
			}
		}
		self.leadingTilde(assign.Value)
		self.word(assign.Value)
	}
	if assign.Index != nil {
		self.expression(assign.Index)
	}
	if assign.Array != nil {
		for i, element := range assign.Array.Elems {
			if element.Value != nil {
				self.countBraces(element.Value)
				if element.Index == nil {
					if replaced := self.fieldsWord(element.Value); replaced != nil {
						assign.Array.Elems[i].Value = replaced
						continue
					}
				}
				self.word(element.Value)
			}
			if element.Index != nil {
				self.expression(element.Index)
			}
		}
	}
	if assign.Name == nil || assign.Array != nil {
		return
	}
	name := assign.Name.Value
	switch {
	case self.integers[name] && assign.Value != nil:
		made := self.note(assign.Value)
		parts := asQuoted(assign.Value.Parts)
		if assign.Append {
			assign.Append = false
			parts = append([]syntax.WordPart{&syntax.DblQuoted{Parts: []syntax.WordPart{&syntax.ParamExp{Param: &syntax.Lit{Value: name}, Exp: &syntax.Expansion{Op: syntax.DefaultUnsetOrNull, Word: quotedWord("0")}}}}, quotedPart("+")}, parts...)
		}
		assign.Value = &syntax.Word{Parts: []syntax.WordPart{self.device('a', made, parts...)}}
	case self.uppers[name] && assign.Value != nil:
		assign.Value = &syntax.Word{Parts: self.valued('U', self.note(assign.Value), asQuoted(assign.Value.Parts)...)}
	case self.lowers[name] && assign.Value != nil:
		assign.Value = &syntax.Word{Parts: self.valued('L', self.note(assign.Value), asQuoted(assign.Value.Parts)...)}
	}
}

func (self *preparer) declaration(statement *syntax.Stmt, command *syntax.DeclClause) {
	variant := command.Variant.Value
	flags := ""
	words := []*syntax.Word{}
	plain := true
	names := false
	for _, one := range command.Args {
		literal := ""
		if one.Name == nil && one.Value != nil {
			literal = one.Value.Lit()
		}
		if !names && 1 < len(literal) && (literal[0] == '-' || literal[0] == '+') {
			if literal[0] == '-' {
				flags += literal[1:]
			}
		} else {
			names = true
		}
		word := one.Value
		if one.Name != nil {
			word = &syntax.Word{Parts: []syntax.WordPart{&syntax.Lit{ValuePos: one.Pos(), ValueEnd: one.Pos(), Value: one.Name.Value}}}
			if one.Array != nil || one.Index != nil || !one.Naked {
				plain = false
			}
		}
		words = append(words, word)
	}
	known := "aAgxrnp"
	unknown := strings.Trim(flags, known+"iulfF") != ""
	asks := strings.ContainsAny(flags, "pfF") || !names || unknown || variant == "export" && strings.Contains(flags, "n")
	if plain && asks || unknown {
		for _, word := range words {
			if word != nil {
				self.word(word)
			}
		}
		statement.Cmd = self.hiddenCommand(statement, "declare", append([]*syntax.Word{quotedWord(variant)}, words...)...)
		return
	}
	if variant == "local" && !self.inFunction && !self.printed {
		statement.Cmd = self.hiddenCommand(statement, sayName, quotedWord("1"), quotedWord("local: can only be used in a function"))
		return
	}
	made := self.note(command)
	// what the interpreter doesn't know of declare is done where the names are set
	kept := []*syntax.Assign{}
	for _, one := range command.Args {
		if one.Name != nil {
			name := one.Name.Value
			for _, known := range []struct {
				letter string
				names  *map[string]bool
			}{{letter: "i", names: &self.integers}, {letter: "u", names: &self.uppers}, {letter: "l", names: &self.lowers}} {
				if strings.Contains(flags, known.letter) {
					if *known.names == nil {
						*known.names = map[string]bool{}
					}
					(*known.names)[name] = true
				}
			}
			self.assign(one)
			if isVariableName(name) || one.Index != nil {
				kept = append(kept, one)
				continue
			}
			kept = append(kept, one)
			continue
		}
		literal := one.Value.Lit()
		if 1 < len(literal) && (literal[0] == '-' || literal[0] == '+') && strings.ContainsAny(literal, "iul") {
			literal = strings.NewReplacer("i", "", "u", "", "l", "").Replace(literal)
			if len(literal) == 1 {
				continue
			}
			one.Value = &syntax.Word{Parts: []syntax.WordPart{&syntax.Lit{ValuePos: one.Value.Pos(), ValueEnd: one.Value.Pos(), Value: literal}}}
		}
		self.word(one.Value)
		kept = append(kept, one)
	}
	command.Args = append([]*syntax.Assign{{Naked: true, Value: &syntax.Word{Parts: []syntax.WordPart{self.mark(made)}}}}, kept...)
}

// The parts of a word that the interpreter expands otherwise than bash.
func (self *preparer) word(word *syntax.Word) {
	if word == nil {
		return
	}
	self.leadingTilde(word)
	word.Parts = self.parts(word.Parts, false)
}

func (self *preparer) parts(parts []syntax.WordPart, quoted bool) []syntax.WordPart {
	made := []syntax.WordPart{}
	for _, part := range parts {
		switch part := part.(type) {
		case *syntax.DblQuoted:
			part.Parts = self.parts(part.Parts, true)
		case *syntax.SglQuoted:
			if part.Dollar && self.bytes {
				part.Value = unicodeEscapes(part.Value)
			}
		case *syntax.CmdSubst:
			self.substitution(part)
		case *syntax.ProcSubst:
			part.Stmts = self.inside(self.statements(part.Stmts), false)
		case *syntax.ArithmExp:
			made = append(made, self.arithmeticExpansion(part))
			continue
		case *syntax.ParamExp:
			made = append(made, self.parameter(part, quoted)...)
			continue
		}
		made = append(made, part)
	}
	return made
}

func (self *preparer) substitution(part *syntax.CmdSubst) {
	if len(part.Stmts) == 1 && part.Stmts[0].Cmd == nil && len(part.Stmts[0].Redirs) == 1 && part.Stmts[0].Redirs[0].Op == syntax.RdrIn {
		redirect := part.Stmts[0].Redirs[0]
		if first, ok := redirect.Word.Parts[0].(*syntax.SglQuoted); ok && strings.HasPrefix(first.Value, hiddenMark) {
			// one of our own, as repair writes them
			return
		}
		// $(<file), whose failure is the status of the substitution
		text := self.textOf(redirect.Word)
		self.word(redirect.Word)
		part.Stmts[0].Cmd = self.hiddenCommand(part.Stmts[0], readFileName, quotedWord(text), redirect.Word)
		part.Stmts[0].Redirs = nil
		return
	}
	part.Stmts = self.inside(self.statements(part.Stmts), true)
	if self.uses.traces && 0 < len(part.Stmts) {
		// set -x shows with a + more how deep a command is
		part.Stmts = append(append([]*syntax.Stmt{hiddenStep(deeperName, quotedWord("1"))}, part.Stmts...), hiddenStep(deeperName, quotedWord("-1")))
	}
}

// $'...' in a locale of bytes writes a character it has none for as the escape.
func unicodeEscapes(text string) string {
	out := strings.Builder{}
	for i := 0; i < len(text); i++ {
		if text[i] != '\\' || i+1 == len(text) {
			out.WriteByte(text[i])
			continue
		}
		i += 1
		if text[i] != 'u' && text[i] != 'U' {
			out.WriteByte('\\')
			out.WriteByte(text[i])
			continue
		}
		most, end := 4, i+1
		if text[i] == 'U' {
			most = 8
		}
		for end < len(text) && end-i-1 < most && isHexadecimal(text[end]) {
			end += 1
		}
		value, _ := strconv.ParseUint(text[i+1:end], 16, 64)
		if end == i+1 || value < 0x80 {
			out.WriteByte('\\')
			out.WriteString(text[i:end])
		} else {
			out.WriteString(`\\` + unicodeText(value)[1:])
		}
		i = end - 1
	}
	return out.String()
}

func isHexadecimal(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}

// A character as bash writes it where the locale has none for it.
func unicodeText(value uint64) string {
	if value < 0x10000 {
		return `\u` + strings.ToUpper(leftZeros(strconv.FormatUint(value, 16), 4))
	}
	return `\U` + strings.ToUpper(leftZeros(strconv.FormatUint(value, 16), 8))
}

func leftZeros(text string, count int) string {
	return strings.Repeat("0", max(0, count-len(text))) + text
}

// The variables that the interpreter would answer from this process, by the names that hold ours.
var parameterNames = map[string]string{"0": "BASH_ARGV0", "$": shellPidName, "-": shellFlagsName, "PPID": shellParentName}

func (self *preparer) parameter(part *syntax.ParamExp, quoted bool) []syntax.WordPart {
	if part.Param == nil {
		return []syntax.WordPart{part}
	}
	made := self.note(part)
	if name := parameterNames[part.Param.Value]; name != "" && !part.Excl {
		part.Param = &syntax.Lit{ValuePos: part.Param.ValuePos, ValueEnd: part.Param.ValueEnd, Value: name}
	}
	name := part.Param.Value
	if name == "BASHPID" {
		part.Param = &syntax.Lit{Value: shellPidName}
	}
	if part.Index != nil {
		self.expression(part.Index)
	}
	plain := part.Exp == nil && part.Repl == nil && part.Slice == nil && !part.Excl
	if index, ok := part.Index.(*syntax.UnaryArithm); ok && plain && !part.Length && index.Op == syntax.Minus && !self.uses.strict {
		return []syntax.WordPart{self.device('i', made, quotedPart(name+"\x02"), &syntax.DblQuoted{Parts: self.expressionParts(index)})}
	}
	if name == "LINENO" && plain && !part.Length {
		return []syntax.WordPart{&syntax.Lit{ValuePos: part.Pos(), ValueEnd: part.End(), Value: strconv.Itoa(int(made.line))}}
	}
	single := name != "@" && name != "*" && (part.Index == nil || !isList(part.Index)) && !part.Excl
	value := func() syntax.WordPart {
		return &syntax.DblQuoted{Parts: []syntax.WordPart{&syntax.ParamExp{Dollar: part.Dollar, Param: part.Param, Index: part.Index}}}
	}
	switch {
	case part.Length && (self.bytes || self.uses.locale) && single && name != "#" && name != "?":
		return []syntax.WordPart{self.device('l', made, value())}
	case part.Slice != nil:
		_, simple := part.Slice.Length.(*syntax.Word)
		simple = simple && isDigits(part.Slice.Length.(*syntax.Word).Lit()) || part.Slice.Length == nil
		if single && (self.bytes || self.uses.locale || !simple) {
			parts := []syntax.WordPart{&syntax.DblQuoted{Parts: self.expressionParts(part.Slice.Offset)}, quotedPart("\x02")}
			if part.Slice.Length != nil {
				parts = append(parts, &syntax.DblQuoted{Parts: self.expressionParts(part.Slice.Length)})
			} else {
				parts = append(parts, quotedPart("-"))
			}
			return self.valued('s', made, append(parts, quotedPart("\x02"), value())...)
		}
		self.expression(part.Slice.Offset)
		self.expression(part.Slice.Length)
	case part.Repl != nil:
		own := part.Repl.With != nil && slices.ContainsFunc(part.Repl.With.Parts, func(part syntax.WordPart) bool {
			literal, ok := part.(*syntax.Lit)
			return ok && strings.Contains(literal.Value, "&")
		}) || self.isExtended(part.Repl.Orig) || self.uses.patterns || self.uses.extended && hasExpansion(part.Repl.Orig)
		if single && own {
			letter := byte('/')
			if part.Repl.All {
				letter = '%'
			}
			parts := append(self.tagged(part.Repl.Orig), quotedPart("\x02"))
			parts = append(append(parts, self.tagged(part.Repl.With)...), quotedPart("\x02"), value())
			return self.valued(letter, made, parts...)
		}
		self.word(part.Repl.Orig)
		self.word(part.Repl.With)
	case part.Exp != nil:
		return self.expansion(part, made, quoted, single, value)
	}
	return []syntax.WordPart{part}
}

func isList(index syntax.ArithmExpr) bool {
	word, ok := index.(*syntax.Word)
	return ok && (word.Lit() == "@" || word.Lit() == "*")
}

// Whether all that a pattern matches is equally long: it has no * that isn't quoted.
func isOneLength(pattern *syntax.Word) bool {
	return pattern != nil && !slices.ContainsFunc(pattern.Parts, func(part syntax.WordPart) bool {
		switch part := part.(type) {
		case *syntax.Lit:
			return strings.ContainsAny(part.Value, "*(")
		case *syntax.SglQuoted, *syntax.DblQuoted:
			return false
		}
		return true
	})
}

func hasExpansion(word *syntax.Word) bool {
	return word != nil && slices.ContainsFunc(word.Parts, func(part syntax.WordPart) bool {
		switch part.(type) {
		case *syntax.ParamExp, *syntax.CmdSubst, *syntax.ArithmExp:
			return true
		}
		return false
	})
}

// Whether a pattern has one of bash's extended operators, as +(a).
func (self *preparer) isExtended(pattern *syntax.Word) bool {
	if pattern == nil {
		return false
	}
	return slices.ContainsFunc(pattern.Parts, func(part syntax.WordPart) bool {
		switch part := part.(type) {
		case *syntax.ExtGlob:
			return true
		case *syntax.Lit:
			at := strings.IndexByte(part.Value, '(')
			return 0 < at && strings.IndexByte("?*+@!", part.Value[at-1]) >= 0
		}
		return false
	})
}

// A word's parts, each after a byte that says whether it is quoted, for a device that needs to know.
func (self *preparer) tagged(word *syntax.Word) []syntax.WordPart {
	made := []syntax.WordPart{}
	if word == nil {
		return made
	}
	for _, part := range self.parts(word.Parts, false) {
		switch part := part.(type) {
		case *syntax.Lit:
			made = append(made, quotedPart(plainTag+part.Value))
		case *syntax.ExtGlob:
			made = append(made, quotedPart(plainTag+part.Op.String()+part.Pattern.Value+")"))
		case *syntax.SglQuoted, *syntax.DblQuoted:
			made = append(made, quotedPart(quotedTag), part)
		default:
			made = append(made, quotedPart(valueTag), &syntax.DblQuoted{Parts: []syntax.WordPart{part}})
		}
	}
	return made
}

// What stands before the parts of a tagged word: as it was typed, quoted, or the value of something unquoted.
const (
	plainTag  = "\x03p"
	quotedTag = "\x03q"
	valueTag  = "\x03v"
)

func (self *preparer) expansion(part *syntax.ParamExp, made *note, quoted bool, single bool, value func() syntax.WordPart) []syntax.WordPart {
	word := part.Exp.Word
	switch part.Exp.Op {
	case syntax.OtherParamOps:
		if single && word != nil && word.Lit() == "Q" {
			set := &syntax.ParamExp{Dollar: part.Dollar, Param: part.Param, Index: part.Index, Exp: &syntax.Expansion{Op: syntax.AlternateUnset, Word: quotedWord("x")}}
			return []syntax.WordPart{self.device('q', made, &syntax.DblQuoted{Parts: []syntax.WordPart{set}}, value())}
		}
		if word != nil && word.Lit() == "A" && part.Param.Value != "@" && part.Param.Value != "*" && !part.Excl && (part.Index == nil || !single) {
			return []syntax.WordPart{self.device('A', made, quotedPart(part.Param.Value))}
		}
		if word != nil && word.Lit() == "Q" && !single && !part.Excl {
			name := shellFieldsName + strconv.Itoa(self.addNote(made))
			index := part.Index
			if index == nil {
				index = &syntax.Word{Parts: []syntax.WordPart{&syntax.Lit{Value: part.Param.Value}}}
			}
			each := &syntax.ParamExp{Param: part.Param, Index: &syntax.Word{Parts: []syntax.WordPart{&syntax.Lit{Value: "@"}}}}
			if part.Index == nil {
				each = plainParameter("@")
			}
			self.steps = append(self.steps, hiddenStep(quoteListName, quotedWord(name), &syntax.Word{Parts: []syntax.WordPart{&syntax.DblQuoted{Parts: []syntax.WordPart{each}}}}))
			return []syntax.WordPart{&syntax.ParamExp{Dollar: part.Dollar, Param: &syntax.Lit{Value: name}, Index: index}}
		}
		return []syntax.WordPart{part}
	case syntax.RemSmallPrefix, syntax.RemLargePrefix, syntax.RemSmallSuffix, syntax.RemLargeSuffix:
		// the interpreter's shortest end is wrong where the value has several lines, and its longest is the same for a
		// pattern of one length
		if part.Exp.Op == syntax.RemSmallSuffix && isOneLength(word) {
			part.Exp.Op = syntax.RemLargeSuffix
		}
		if single && (self.isExtended(word) || part.Exp.Op == syntax.RemSmallSuffix || self.uses.extended && hasExpansion(word)) {
			letter := map[syntax.ParExpOperator]string{syntax.RemSmallPrefix: "#", syntax.RemLargePrefix: "##", syntax.RemSmallSuffix: "%", syntax.RemLargeSuffix: "%%"}[part.Exp.Op]
			parts := append([]syntax.WordPart{quotedPart(letter + "\x02")}, self.tagged(word)...)
			return self.valued('#', made, append(parts, quotedPart("\x02"), value())...)
		}
	case syntax.UpperFirst, syntax.UpperAll, syntax.LowerFirst, syntax.LowerAll:
		if single && (self.bytes || self.uses.locale) && word == nil {
			letter := map[syntax.ParExpOperator]byte{syntax.UpperFirst: 'u', syntax.UpperAll: 'U', syntax.LowerFirst: 'o', syntax.LowerAll: 'L'}[part.Exp.Op]
			return self.valued(letter, made, value())
		}
	case syntax.AlternateUnset, syntax.AlternateUnsetOrNull, syntax.DefaultUnset, syntax.DefaultUnsetOrNull, syntax.ErrorUnset, syntax.ErrorUnsetOrNull, syntax.AssignUnset, syntax.AssignUnsetOrNull:
		switch {
		case word != nil && quoted:
			word.Parts = self.quotesKept(word.Parts)
		case word != nil:
			self.leadingTilde(word)
			word.Parts = self.parts(word.Parts, false)
		}
		return []syntax.WordPart{part}
	}
	self.word(word)
	return []syntax.WordPart{part}
}

// Within double quotes a single quote is one of the characters, in "${x:-'a'}" too.
func (self *preparer) quotesKept(parts []syntax.WordPart) []syntax.WordPart {
	made := []syntax.WordPart{}
	for _, part := range parts {
		single, ok := part.(*syntax.SglQuoted)
		if !ok || single.Dollar {
			made = append(made, self.parts([]syntax.WordPart{part}, true)...)
			continue
		}
		made = append(made, self.textParts("'"+single.Value+"'", part.Pos().Line())...)
	}
	return made
}

// ~name would be looked for among this computer's people, and ~+ and ~- mean folders of the shell.
func (self *preparer) leadingTilde(word *syntax.Word) {
	if len(word.Parts) == 0 {
		return
	}
	literal, ok := word.Parts[0].(*syntax.Lit)
	if !ok || !strings.HasPrefix(literal.Value, "~") {
		return
	}
	name, rest := literal.Value[1:], ""
	if at := strings.IndexByte(name, '/'); 0 <= at {
		name, rest = name[:at], name[at:]
	} else if 1 < len(word.Parts) {
		return
	}
	var folder syntax.WordPart
	switch {
	case name == "":
		return
	case name == "+":
		folder = &syntax.DblQuoted{Parts: []syntax.WordPart{plainParameter("PWD")}}
	case name == "-":
		folder = &syntax.DblQuoted{Parts: []syntax.WordPart{&syntax.ParamExp{Param: &syntax.Lit{Value: "OLDPWD"}, Exp: &syntax.Expansion{Op: syntax.DefaultUnset, Word: quotedWord("~-")}}}}
	case name == "root":
		folder = quotedPart("/root")
	case isDigits(strings.TrimLeft(name, "+-")) && len(name) < 6:
		folder = self.device('~', self.note(word), quotedPart(name))
	default:
		folder = quotedPart("~" + name)
	}
	word.Parts = append([]syntax.WordPart{folder}, word.Parts[1:]...)
	if rest != "" {
		word.Parts = slices.Insert(word.Parts, 1, syntax.WordPart(&syntax.Lit{ValuePos: literal.ValuePos, ValueEnd: literal.ValueEnd, Value: rest}))
	}
}

// A value whose :~name mean no folder, as x=a:~nobody.
func tildesKept(text string, first bool) string {
	out := strings.Builder{}
	for i := 0; i < len(text); i++ {
		if text[i] == '\\' && i+1 < len(text) {
			out.WriteString(text[i : i+2])
			i += 1
			continue
		}
		if text[i] == '~' && 0 < i && text[i-1] == ':' && i+1 < len(text) && text[i+1] != '/' && text[i+1] != ':' {
			out.WriteByte('\\')
		}
		out.WriteByte(text[i])
	}
	return out.String()
}

// A word such as a=~ has the folder after its =, as a value has.
func (self *preparer) argumentTilde(word *syntax.Word) {
	if len(word.Parts) == 0 {
		return
	}
	literal, ok := word.Parts[0].(*syntax.Lit)
	if !ok {
		return
	}
	name, value, found := strings.Cut(literal.Value, "=")
	if !found || !isVariableName(name) || !strings.HasPrefix(value, "~") || value != "~" && !strings.HasPrefix(value, "~/") {
		return
	}
	parts := []syntax.WordPart{&syntax.Lit{ValuePos: literal.ValuePos, ValueEnd: literal.ValueEnd, Value: name + "="}, &syntax.DblQuoted{Parts: []syntax.WordPart{plainParameter("HOME")}}}
	if rest := value[1:]; rest != "" {
		parts = append(parts, &syntax.Lit{ValuePos: literal.ValuePos, ValueEnd: literal.ValueEnd, Value: rest})
	}
	word.Parts = append(parts, word.Parts[1:]...)
}

// Whether a word may become several or none, where the interpreter splits it otherwise than bash.
func (self *preparer) fieldsWord(word *syntax.Word) *syntax.Word {
	if !self.uses.fields {
		return nil
	}
	needs := false
	for _, part := range word.Parts {
		switch part := part.(type) {
		case *syntax.Lit:
			needs = needs || strings.ContainsAny(part.Value, "*?[")
		case *syntax.ExtGlob:
			needs = true
		case *syntax.CmdSubst:
			needs = true
		case *syntax.ParamExp:
			if part.Param != nil && (part.Param.Value == "@" || part.Param.Value == "*" || part.Index != nil && isList(part.Index)) || part.Excl {
				return nil
			}
			needs = needs || !part.Length
		case *syntax.ProcSubst:
			return nil
		case *syntax.DblQuoted:
			for _, inner := range part.Parts {
				if parameter, ok := inner.(*syntax.ParamExp); ok && parameter.Param != nil && (parameter.Param.Value == "@" || parameter.Index != nil && isList(parameter.Index)) {
					return nil
				}
			}
		}
	}
	if !needs || 1 < braceCount(word, 2) {
		return nil
	}
	made := self.note(word)
	name := shellFieldsName + strconv.Itoa(self.addNote(made))
	self.leadingTilde(word)
	step := hiddenStep(fieldsName, quotedWord(name), &syntax.Word{Parts: self.tagged(word)})
	step.Cmd.(*syntax.BinaryCmd).X.Cmd.(*syntax.CallExpr).Args = slices.Insert(step.Cmd.(*syntax.BinaryCmd).X.Cmd.(*syntax.CallExpr).Args, 1, &syntax.Word{Parts: []syntax.WordPart{self.mark(made)}})
	self.steps = append(self.steps, step)
	return &syntax.Word{Parts: []syntax.WordPart{&syntax.DblQuoted{Left: word.Pos(), Right: word.End(), Parts: []syntax.WordPart{&syntax.ParamExp{Dollar: word.Pos(), Param: &syntax.Lit{Value: name}, Index: &syntax.Word{Parts: []syntax.WordPart{&syntax.Lit{Value: "@"}}}}}}}}
}

func (self *preparer) arithmeticNote(expression syntax.ArithmExpr, before string) *note {
	made := self.note(expression)
	made.text = before + made.text
	return made
}

// Changes what an expression has of substitutions, where the interpreter runs it.
func (self *preparer) expression(expression syntax.ArithmExpr) {
	if expression == nil {
		return
	}
	syntax.Walk(expression, func(node syntax.Node) bool {
		if word, ok := node.(*syntax.Word); ok {
			if len(word.Parts) == 1 {
				if parameter, ok := word.Parts[0].(*syntax.ParamExp); ok && parameter.Short && parameter.Index != nil {
					// a[i] as it stands in an expression
					self.expression(parameter.Index)
					return false
				}
			}
			word.Parts = self.parts(word.Parts, true)
			return false
		}
		return true
	})
}

// Whether the interpreter evaluates an expression as bash does and can't fail at it but for a strange value.
func (self *preparer) isSimple(expression syntax.ArithmExpr) (simple bool, sets bool) {
	simple = !self.uses.strict
	syntax.Walk(expression, func(node syntax.Node) bool {
		switch node := node.(type) {
		case *syntax.BinaryArithm:
			switch node.Op {
			case syntax.Quo, syntax.Rem, syntax.Pow, syntax.Shl, syntax.Shr:
				simple = false
			case syntax.QuoAssgn, syntax.RemAssgn, syntax.ShlAssgn, syntax.ShrAssgn:
				simple, sets = false, true
			case syntax.Assgn, syntax.AddAssgn, syntax.SubAssgn, syntax.MulAssgn, syntax.AndAssgn, syntax.OrAssgn, syntax.XorAssgn:
				sets = true
			}
		case *syntax.UnaryArithm:
			if node.Op == syntax.Inc || node.Op == syntax.Dec {
				sets = true
			}
		case *syntax.Word:
			for _, part := range node.Parts {
				switch part := part.(type) {
				case *syntax.Lit:
					if part.Value == "LINENO" {
						simple = false
					}
				case *syntax.ParamExp:
					if !part.Short || part.Index == nil || part.Dollar.IsValid() {
						simple = false
					}
				default:
					simple = false
				}
			}
			return false
		}
		return true
	})
	return simple, sets
}

// The text of an expression as parts that go between double quotes.
func (self *preparer) expressionParts(expression syntax.ArithmExpr) []syntax.WordPart {
	if expression == nil {
		return nil
	}
	parts := self.textParts(self.textOf(expression), expression.Pos().Line())
	for _, part := range parts {
		if literal, ok := part.(*syntax.Lit); ok {
			// quotes are taken off an expression
			literal.Value = withoutQuotes(literal.Value)
		}
	}
	return parts
}

func withoutQuotes(text string) string {
	out := strings.Builder{}
	for i := 0; i < len(text); i++ {
		if text[i] == '\\' && i+1 < len(text) {
			out.WriteString(text[i : i+2])
			i += 1
			continue
		}
		if text[i] != '"' {
			out.WriteByte(text[i])
		}
	}
	return out.String()
}

// The parts of a text of its own, which begins on a line of the script.
func (self *preparer) textParts(text string, line uint) []syntax.WordPart {
	parser := syntax.NewParser(syntax.Variant(syntax.LangBash))
	word, err := parser.Document(strings.NewReader(text))
	if err != nil {
		return []syntax.WordPart{quotedPart(text)}
	}
	if word == nil {
		return nil
	}
	if badOperator(text, word) != nil {
		return []syntax.WordPart{quotedPart(text)}
	}
	outerText, outerLine := self.text, self.line
	self.text, self.line = text, self.line+max(1, line)-1
	defer func() { self.text, self.line = outerText, outerLine }()
	return self.parts(word.Parts, true)
}

func (self *preparer) arithmeticExpansion(part *syntax.ArithmExp) syntax.WordPart {
	made := self.note(part)
	text := made.text
	if part.Bracket {
		text = strings.TrimSuffix(strings.TrimPrefix(text, "$["), "]")
	} else {
		text = strings.TrimSuffix(strings.TrimPrefix(text, "$(("), "))")
	}
	made.text = text
	if simple, sets := self.isSimple(part.X); simple || sets || made.text == "" {
		self.expression(part.X)
		part.X = &syntax.BinaryArithm{Op: syntax.Comma, X: &syntax.Word{Parts: []syntax.WordPart{self.mark(made)}}, Y: part.X}
		return part
	}
	return self.device('a', made, self.expressionPart(text, part.Pos().Line()))
}

// The text of an expression between double quotes. Its own are taken off.
func (self *preparer) expressionPart(text string, line uint) *syntax.DblQuoted {
	parts := self.textParts(text, line)
	for _, part := range parts {
		if literal, ok := part.(*syntax.Lit); ok {
			literal.Value = withoutQuotes(literal.Value)
		}
	}
	return &syntax.DblQuoted{Parts: parts}
}

func (self *preparer) arithmeticCommand(statement *syntax.Stmt, command *syntax.ArithmCmd) {
	text := strings.TrimSuffix(strings.TrimPrefix(self.textOf(command), "(("), "))")
	if simple, _ := self.isSimple(command.X); simple && !self.uses.traces {
		made := self.note(command)
		made.text = "((: " + text
		self.expression(command.X)
		command.X = &syntax.BinaryArithm{Op: syntax.Comma, X: &syntax.Word{Parts: []syntax.WordPart{self.mark(made)}}, Y: command.X}
		return
	}
	statement.Cmd = self.hiddenCommand(statement, "((", oneWord(&syntax.Word{Parts: []syntax.WordPart{self.expressionPart(text, command.Pos().Line())}}))
}

// One word of let.
func (self *preparer) letWord(expression syntax.ArithmExpr) *syntax.Word {
	if word, ok := expression.(*syntax.Word); ok {
		if len(word.Parts) != 1 {
			self.word(word)
			return word
		}
		if parameter, ok := word.Parts[0].(*syntax.ParamExp); !ok || !parameter.Short || parameter.Index == nil {
			self.word(word)
			return word
		}
	}
	return &syntax.Word{Parts: []syntax.WordPart{&syntax.DblQuoted{Parts: self.expressionParts(expression)}}}
}
