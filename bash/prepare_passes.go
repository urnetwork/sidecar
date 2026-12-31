package bash

import (
	"slices"

	"mvdan.cc/sh/v3/syntax"
)

// set -e and the trap of ERR look at a command, and never at the for, while, until, select, if, case, { } or time around it.
// So a list whose last a && b failed ends with that status and the shell goes on. The interpreter looks at what is around
// too, and ended the script there. A list that may end so tells its status to a step at its end, after which it answers 0,
// and a step behind what is around gives the status back. The status is a variable, which each subshell has of its own.
//
// A function isn't among them: its call is a command, and the shell ends at it.
const (
	keepStatusName = "keep status"
	giveStatusName = "give status"
	// The status between the two steps, "" for none.
	shellKeptName = "BASH_UR_KEPT"
)

// Whether a statement may end with a failure that the shell looks over.
func passesFailure(statement *syntax.Stmt) bool {
	last := func(list []*syntax.Stmt) bool { return 0 < len(list) && passesFailure(list[len(list)-1]) }
	if statement.Background || statement.Negated {
		return !statement.Background
	}
	switch command := statement.Cmd.(type) {
	case *syntax.BinaryCmd:
		return command.Op == syntax.AndStmt || command.Op == syntax.OrStmt
	case *syntax.Block:
		return last(command.Stmts)
	case *syntax.IfClause:
		return last(command.Then) || command.Else != nil && passesFailure(&syntax.Stmt{Cmd: command.Else})
	case *syntax.WhileClause:
		return last(command.Do)
	case *syntax.ForClause:
		return last(command.Do)
	case *syntax.CaseClause:
		return slices.ContainsFunc(command.Items, func(item *syntax.CaseItem) bool { return last(item.Stmts) })
	case *syntax.TimeClause:
		return command.Stmt != nil && passesFailure(command.Stmt)
	}
	return false
}

// Whether the shell looks over what a statement ends with, where the interpreter doesn't.
func (self *preparer) isPassed(statement *syntax.Stmt) bool {
	if !self.uses.stops && !self.uses.traps || statement.Background || statement.Negated {
		return false
	}
	switch command := statement.Cmd.(type) {
	case *syntax.BinaryCmd:
		return (command.Op == syntax.AndStmt || command.Op == syntax.OrStmt) && self.isPassed(command.Y)
	case *syntax.Block, *syntax.IfClause, *syntax.WhileClause, *syntax.ForClause, *syntax.CaseClause, *syntax.TimeClause:
		return passesFailure(statement)
	}
	return false
}

// Has a changed statement keep its status and answer 0.
func keepStatus(statement *syntax.Stmt) {
	keep, give := hiddenCall(keepStatusName), hiddenStep(giveStatusName)
	switch command := statement.Cmd.(type) {
	case *syntax.BinaryCmd:
		keepStatus(command.Y)
	case *syntax.Block:
		if last := command.Stmts[len(command.Stmts)-1]; isCheckSaved(last) {
			// what couldn't be saved is a failure of its own
			keepStatus(command.Stmts[0])
			return
		}
		command.Stmts = append(command.Stmts, keep)
	case *syntax.IfClause:
		for part := command; part != nil; part = part.Else {
			part.Then = append(part.Then, keep)
		}
	case *syntax.ForClause:
		// the next turn begins with the status of the one before
		command.Do = append(append([]*syntax.Stmt{give}, command.Do...), keep)
	case *syntax.CaseClause:
		for i, item := range command.Items {
			if 0 < i && command.Items[i-1].Op != syntax.Break {
				item.Stmts = append([]*syntax.Stmt{give}, item.Stmts...)
			}
			item.Stmts = append(item.Stmts, keep)
		}
	}
}

// Whether what a statement ends with, and all that fails within it, is looked over since ! stands before it.
func (self *preparer) isIgnored(statement *syntax.Stmt) bool {
	if !self.uses.stops || !statement.Negated {
		return false
	}
	call, ok := statement.Cmd.(*syntax.CallExpr)
	return !ok || 0 < len(call.Args) && !self.isProgram(call.Args[0].Lit()) && builtinPrograms[call.Args[0].Lit()] == nil
}

// A changed statement of which the interpreter looks over all that fails, as it does before &&.
func ignored(statement *syntax.Stmt) *syntax.BinaryCmd {
	return &syntax.BinaryCmd{Op: syntax.AndStmt, X: statement, Y: hiddenCall(sameName)}
}

// The changed statements of a subshell, which the interpreter begins as if nothing around it looked failures over.
func (self *preparer) ignoring(list []*syntax.Stmt) []*syntax.Stmt {
	if !self.isIgnoring || !self.uses.stops && !self.uses.traps || len(list) == 0 {
		return list
	}
	inner := list[0]
	if 1 < len(list) {
		inner = &syntax.Stmt{Position: inner.Position, Cmd: block(list...)}
	}
	return []*syntax.Stmt{{Position: inner.Position, Cmd: ignored(inner)}}
}

func (self *preparer) condition(list []*syntax.Stmt) []*syntax.Stmt {
	outer := self.isIgnoring
	self.isIgnoring = true
	defer func() { self.isIgnoring = outer }()
	return self.statements(list)
}
