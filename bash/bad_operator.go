package bash

import (
	"mvdan.cc/sh/v3/syntax"
)

// The error of a text that has `${x@a$y}`, an operator of more than its one letter. The parser looks at the first part of it
// alone, and the interpreter then panics on the rest: in a pipe or in the background that ends the whole process, since no
// guard of ours is around what it starts there. bash calls it a bad substitution. nil for any other text.
func badOperator(text string, node syntax.Node) error {
	var found error
	syntax.Walk(node, func(node syntax.Node) bool {
		expansion, ok := node.(*syntax.ParamExp)
		if ok && found == nil && expansion.Exp != nil && expansion.Exp.Op == syntax.OtherParamOps && len(expansion.Exp.Word.Lit()) != 1 {
			found = syntax.ParseError{Pos: expansion.Pos(), Text: text[expansion.Pos().Offset():expansion.End().Offset()] + ": bad substitution"}
		}
		return found == nil
	})
	return found
}
