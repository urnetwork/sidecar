package bash

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/interp"
	"mvdan.cc/sh/v3/syntax"
)

// declare and its like, where they only ask, or where bash has an option that the interpreter doesn't know.
func (self *script) declare(ctx context.Context, handler interp.HandlerContext, made *note, variant string, words []string) (err error) {
	call := &builtinCall{script: self, ctx: ctx, handler: handler, made: made, name: variant, words: words}
	defer func() { err = call.finish(err) }()
	flags := ""
	for 0 < len(words) {
		word := words[0]
		if word == "--" {
			words = words[1:]
			break
		}
		if len(word) < 2 || word[0] != '-' && word[0] != '+' {
			break
		}
		for i := 1; i < len(word); i++ {
			known := "aAfFgiIlnrtuxp"
			switch variant {
			case "export":
				known = "fnp"
			case "readonly":
				known = "aAfp"
			}
			if strings.IndexByte(known, word[i]) < 0 {
				return call.invalid(word[:1] + word[i:i+1])
			}
			flags += word[i : i+1]
		}
		words = words[1:]
	}
	has := func(letters string) bool { return strings.ContainsAny(flags, letters) }
	if variant == "local" && self.depthOf(handler.Env) == 0 && self.uses.names {
		return call.fail(1, "can only be used in a function")
	}
	if has("fF") {
		return call.declareFunctions(words, has("F"), has("x") || variant == "export", variant)
	}
	if variant == "export" && has("n") {
		status := 0
		for _, word := range words {
			name, value, given := strings.Cut(word, "=")
			variable := handler.Env.Get(name)
			if !given {
				value = variable.String()
			}
			if !variable.IsSet() && !given {
				continue
			}
			// the interpreter can't take an export back, but it can begin the variable again
			if self.quietly(ctx, "unset "+name+"\n"+name+"="+quoteSource(value)) != nil {
				status = 1
			}
		}
		return statusError(status)
	}
	filter := ""
	switch variant {
	case "export":
		filter = "x"
	case "readonly":
		filter = "r"
	}
	for _, letter := range "aAnrx" {
		if strings.ContainsRune(flags, letter) && !strings.ContainsRune(filter, letter) {
			filter += string(letter)
		}
	}
	if len(words) == 0 {
		if variant == "declare" && flags == "" || variant == "typeset" && flags == "" {
			return call.showVariables()
		}
		names := []string{}
		known := map[string]bool{}
		handler.Env.Each(func(name string, value expand.Variable) bool {
			if !known[name] && syntax.ValidName(name) && !strings.HasPrefix(name, shellPrivateName) {
				known[name] = true
				names = append(names, name)
			}
			return true
		})
		slices.Sort(names)
		for _, name := range names {
			value := handler.Env.Get(name)
			own := self.attributesOf(name, value)
			if !value.Declared() || filter != "" && strings.Trim(filter, own) != "" || variant == "local" && !value.Local {
				continue
			}
			call.showDeclared(name, value)
		}
		return nil
	}
	status := 0
	for _, word := range words {
		value := handler.Env.Get(word)
		if !value.Declared() {
			status = 1
			call.fail(1, "%s: not found", word)
			continue
		}
		call.showDeclared(word, value)
	}
	return statusError(status)
}

func (self *script) attributesOf(name string, value expand.Variable) string {
	flags := attributes(value)
	self.noteLock.Lock()
	defer self.noteLock.Unlock()
	if self.integers[name] {
		flags += "i"
	}
	if self.lowers[name] {
		flags += "l"
	}
	if self.uppers[name] {
		flags += "u"
	}
	letters := []byte(flags)
	slices.SortFunc(letters, func(x byte, y byte) int {
		return strings.IndexByte("aAinrxlu", x) - strings.IndexByte("aAinrxlu", y)
	})
	return string(letters)
}

func (self *builtinCall) showDeclared(name string, value expand.Variable) {
	flags := self.attributesOf(name, value)
	if flags == "" {
		flags = "-"
	}
	text := ""
	if value.IsSet() {
		switch value.Kind {
		case expand.Indexed, expand.Associative:
			text = "=" + listText(value)
		default:
			text = "=" + quoteDouble(value.String())
		}
	}
	self.print("declare -%s %s%s\n", flags, name, text)
}

func (self *builtinCall) declareFunctions(names []string, onlyNames bool, exports bool, variant string) error {
	if exports && 0 < len(names) {
		status := 0
		for _, name := range names {
			made := self.functionOf(name)
			if made == nil {
				status = 1
				self.fail(1, "%s: not a function", name)
				continue
			}
			self.shell.functionLock.Lock()
			if self.shell.nameFunctions == nil {
				self.shell.nameFunctions = map[string]string{}
			}
			self.shell.nameFunctions[name] = made.text
			self.shell.functionLock.Unlock()
		}
		return statusError(status)
	}
	all := len(names) == 0
	if all {
		self.noteLock.Lock()
		for name := range self.nameFunctions {
			names = append(names, name)
		}
		self.noteLock.Unlock()
		slices.Sort(names)
	}
	status := 0
	for _, name := range names {
		made := self.functionOf(name)
		switch {
		case made == nil:
			status = 1
		case onlyNames && all:
			self.print("declare -f %s\n", name)
		case onlyNames:
			self.print("%s\n", name)
		default:
			self.print("%s", made.text)
		}
	}
	return statusError(status)
}

// A function as bash prints it: one command a line, each level four spaces further in.
func printFunction(name string, body *syntax.Stmt) string {
	printer := &functionPrinter{}
	printer.out.WriteString(name + " () \n")
	if inner, ok := body.Cmd.(*syntax.Block); ok && len(body.Redirs) == 0 {
		printer.out.WriteString("{ \n")
		printer.indent = 4
		printer.lines(inner.Stmts, false)
		printer.out.WriteString("\n}\n")
	} else {
		printer.out.WriteString("{ \n")
		printer.indent = 4
		printer.start()
		printer.statement(body)
		printer.out.WriteString("\n}\n")
	}
	return printer.out.String()
}

type functionPrinter struct {
	out    strings.Builder
	indent int
}

func (self *functionPrinter) start() { self.out.WriteString(strings.Repeat(" ", self.indent)) }

// Commands under each other. ends says that the last one has a ";" too.
func (self *functionPrinter) lines(statements []*syntax.Stmt, ends bool) {
	for i, statement := range statements {
		self.start()
		self.statement(statement)
		last := i == len(statements)-1
		if statement.Background {
			self.out.WriteString(" &")
		} else if !last || ends {
			self.out.WriteString(";")
		}
		if !last {
			self.out.WriteString("\n")
		}
	}
}

func (self *functionPrinter) within(statements []*syntax.Stmt) {
	self.indent += 4
	self.lines(statements, true)
	self.indent -= 4
	self.out.WriteString("\n")
	self.start()
}

func (self *functionPrinter) node(node syntax.Node) string {
	out := &strings.Builder{}
	_ = syntax.NewPrinter(syntax.SingleLine(true)).Print(out, node)
	return strings.TrimSuffix(out.String(), "\n")
}

func (self *functionPrinter) inline(statements []*syntax.Stmt) {
	for i, statement := range statements {
		if 0 < i {
			self.out.WriteString("; ")
		}
		self.statement(statement)
	}
}

func (self *functionPrinter) statement(statement *syntax.Stmt) {
	if statement.Negated {
		self.out.WriteString("! ")
	}
	switch command := statement.Cmd.(type) {
	case *syntax.IfClause:
		self.out.WriteString("if ")
		self.inline(command.Cond)
		self.out.WriteString("; then\n")
		self.within(command.Then)
		for part := command.Else; part != nil; part = part.Else {
			if len(part.Cond) != 0 {
				self.out.WriteString("else\n")
				self.indent += 4
				self.start()
				inner := *part
				self.statement(&syntax.Stmt{Cmd: &inner})
				self.out.WriteString(";\n")
				self.indent -= 4
				self.start()
				break
			}
			self.out.WriteString("else\n")
			self.within(part.Then)
		}
		self.out.WriteString("fi")
	case *syntax.WhileClause:
		self.out.WriteString(map[bool]string{true: "until ", false: "while "}[command.Until])
		self.inline(command.Cond)
		self.out.WriteString("; do\n")
		self.within(command.Do)
		self.out.WriteString("done")
	case *syntax.ForClause:
		if loop, ok := command.Loop.(*syntax.WordIter); ok {
			self.out.WriteString(map[bool]string{true: "select ", false: "for "}[command.Select] + loop.Name.Value + " in ")
			words := []string{}
			for _, word := range loop.Items {
				words = append(words, self.node(word))
			}
			if !loop.InPos.IsValid() {
				words = []string{`"$@"`}
			}
			self.out.WriteString(strings.Join(words, " ") + ";\n")
		} else {
			text := self.node(&syntax.ForClause{Loop: command.Loop, Do: []*syntax.Stmt{{Cmd: &syntax.CallExpr{Args: []*syntax.Word{{Parts: []syntax.WordPart{&syntax.Lit{Value: ":"}}}}}}}})
			head, _, _ := strings.Cut(text, "; do")
			self.out.WriteString(head + "\n")
		}
		self.start()
		self.out.WriteString("do\n")
		self.within(command.Do)
		self.out.WriteString("done")
	case *syntax.Block:
		self.out.WriteString("{ \n")
		self.group(command.Stmts)
		self.out.WriteString("}")
	case *syntax.Subshell:
		self.out.WriteString("( ")
		self.inline(command.Stmts)
		self.out.WriteString(" )")
	case *syntax.CaseClause:
		self.out.WriteString("case " + self.node(command.Word) + " in \n")
		self.indent += 4
		for _, item := range command.Items {
			self.start()
			words := []string{}
			for _, word := range item.Patterns {
				words = append(words, self.node(word))
			}
			self.out.WriteString(strings.Join(words, " | ") + ")\n")
			self.indent += 4
			self.lines(item.Stmts, false)
			self.indent -= 4
			self.out.WriteString("\n")
			self.start()
			self.out.WriteString(item.Op.String() + "\n")
		}
		self.indent -= 4
		self.start()
		self.out.WriteString("esac")
	case *syntax.BinaryCmd:
		self.statement(command.X)
		fmt.Fprintf(&self.out, " %s ", command.Op)
		self.statement(command.Y)
	case *syntax.FuncDecl:
		self.out.WriteString("function " + command.Name.Value + " () \n")
		self.start()
		self.statement(command.Body)
	case nil:
	default:
		self.out.WriteString(self.node(&syntax.Stmt{Cmd: command}))
	}
	for _, redirect := range statement.Redirs {
		text := self.node(&syntax.Stmt{Redirs: []*syntax.Redirect{redirect}})
		text = strings.TrimSpace(text)
		if redirect.Op != syntax.DplOut && redirect.Op != syntax.DplIn && redirect.Hdoc == nil && redirect.N == nil {
			operator := redirect.Op.String()
			text = operator + " " + strings.TrimSpace(strings.TrimPrefix(text, operator))
		}
		self.out.WriteString(" " + text)
	}
}

func (self *functionPrinter) group(statements []*syntax.Stmt) {
	self.indent += 4
	self.lines(statements, false)
	self.indent -= 4
	self.out.WriteString("\n")
	self.start()
}
