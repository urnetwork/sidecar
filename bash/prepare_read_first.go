package bash

import (
	"path"
	"slices"
	"strconv"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// Which commands may read the file that they write with > or tee (read_first.go), by the words that stand in the script: the
// file that is written, and each word of the command, or of one before it in its pipeline, that may name the same one. Where
// one may, a hidden command before the whole expands those words, as they are then.

// The name of that hidden command.
const readingName = "reading"

// How a statement takes part: its reading's note, whether it writes the file, and whether a word of it is the file's name
// as it is written in the script, for one that only the shell itself can tell.
type readingPlace struct {
	number int
	writes bool
	isSame bool
	// The statement's command, "" for one that is none by itself.
	command string
}

// A word that may name a file.
type fileWord struct {
	// As it is written, without quotes.
	text string
	// Its end where that is plain text, and whether all of it is.
	end     string
	isPlain bool
	// An expansion of the command reads it, as $(cat f) does, which is over before the command's file is opened.
	isExpanded bool
	// The shell can tell it twice without doing anything twice: text and variables.
	parts []syntax.WordPart
}

// Commands that print their words and read no file.
var wordPrinters = []string{"echo", "printf"}

// Looks at a statement that writes a file, or at a whole pipeline, before anything of it is changed.
func (self *preparer) reading(statement *syntax.Stmt) {
	if self.readings[statement] != nil {
		return
	}
	elements, inner := pipelineElements(statement)
	words, places := []*fileWord{}, []*readingPlace{}
	for _, element := range elements {
		words = append(words, self.fileWords(element)...)
		place := &readingPlace{command: commandWord(element)}
		for _, target := range self.writtenWords(element) {
			for _, word := range words {
				place.isSame = place.isSame || word.text == target.text
				place.writes = place.writes || word.mayBe(target)
			}
		}
		places = append(places, place)
	}
	if !slices.ContainsFunc(places, func(place *readingPlace) bool { return place.writes }) {
		return
	}
	number := self.addNote(self.note(statement))
	if self.readings == nil {
		self.readings = map[*syntax.Stmt]*readingPlace{}
	}
	for _, one := range inner {
		self.readings[one] = &readingPlace{}
	}
	args := []*syntax.Word{quotedWord(strconv.Itoa(number))}
	for i, element := range elements {
		places[i].number = number
		self.readings[element] = places[i]
	}
	for _, word := range words {
		if word.parts == nil {
			continue
		}
		kind := "n"
		if word.isExpanded {
			kind = "e"
		}
		args = append(args, &syntax.Word{Parts: append([]syntax.WordPart{quotedPart(kind)}, word.parts...)})
	}
	self.steps = append(self.steps, hiddenStep(readingName, args...))
}

// The commands of a pipeline, and the pipelines within it that the parser makes of them. A statement by itself is its only one.
func pipelineElements(statement *syntax.Stmt) (elements []*syntax.Stmt, inner []*syntax.Stmt) {
	command, ok := statement.Cmd.(*syntax.BinaryCmd)
	if !ok || command.Op != syntax.Pipe && command.Op != syntax.PipeAll {
		return []*syntax.Stmt{statement}, nil
	}
	elements, inner = pipelineElements(command.X)
	if 1 < len(elements) {
		inner = append(inner, command.X)
	}
	return append(elements, command.Y), inner
}

// The name of a statement's command, "" for one that is none by itself.
func commandWord(statement *syntax.Stmt) string {
	if call, ok := statement.Cmd.(*syntax.CallExpr); ok && 0 < len(call.Args) {
		return call.Args[0].Lit()
	}
	return ""
}

// The words of a statement that may name a file it reads.
func (self *preparer) fileWords(statement *syntax.Stmt) []*fileWord {
	words := []*fileWord{}
	// isBefore says that a substitution of node is over before the statement's files are opened
	var read func(node syntax.Node, isBefore bool, isExpanded bool)
	read = func(node syntax.Node, isBefore bool, isExpanded bool) {
		syntax.Walk(node, func(one syntax.Node) bool {
			switch one := one.(type) {
			case *syntax.CmdSubst:
				if !isBefore {
					break
				}
				for _, inner := range one.Stmts {
					read(inner, false, true)
				}
				return false
			case *syntax.CallExpr:
				if 1 < len(one.Args) && !slices.Contains(wordPrinters, one.Args[0].Lit()) {
					for _, word := range one.Args[1:] {
						words = self.withFileWord(words, word, isExpanded)
					}
				}
			case *syntax.Redirect:
				if one.Op == syntax.RdrIn {
					words = self.withFileWord(words, one.Word, isExpanded)
				}
			}
			return true
		})
	}
	_, isSimple := statement.Cmd.(*syntax.CallExpr)
	if statement.Cmd != nil {
		read(statement.Cmd, isSimple, false)
	}
	for _, redirect := range statement.Redirs {
		read(redirect, false, false)
	}
	return words
}

// The files that a statement writes: those of its own > and of tee.
func (self *preparer) writtenWords(statement *syntax.Stmt) []*fileWord {
	words := []*fileWord{}
	if !isExec(statement) {
		for _, redirect := range statement.Redirs {
			if redirect.N != nil && redirect.N.Value != "1" {
				continue
			}
			switch redirect.Op {
			case syntax.RdrOut, syntax.RdrClob, syntax.RdrAll, syntax.DplOut:
				words = self.withFileWord(words, redirect.Word, false)
			}
		}
	}
	if call, ok := statement.Cmd.(*syntax.CallExpr); ok && commandWord(statement) == "tee" {
		for _, word := range call.Args[1:] {
			words = self.withFileWord(words, word, false)
		}
	}
	return words
}

func (self *preparer) withFileWord(words []*fileWord, word *syntax.Word, isExpanded bool) []*fileWord {
	if made := self.fileWord(word); made != nil {
		made.isExpanded = isExpanded
		return append(words, made)
	}
	return words
}

// Nil for a word that a pattern, a substitution or a sum makes: what comes of it is not a name that the script says.
func (self *preparer) fileWord(word *syntax.Word) *fileWord {
	if word == nil || len(word.Parts) == 0 {
		return nil
	}
	made := &fileWord{text: strings.NewReplacer(`"`, "", "'", "").Replace(self.textOf(word)), isPlain: true, parts: []syntax.WordPart{}}
	isTold, names := true, true
	var read func(parts []syntax.WordPart, isQuoted bool)
	add := func(text string) {
		made.end += text
		made.parts = append(made.parts, quotedPart(text))
	}
	variable := func(name string) {
		made.end, made.isPlain = "", false
		// one that isn't set is nothing here, whatever set -u has of it
		made.parts = append(made.parts, &syntax.DblQuoted{Parts: []syntax.WordPart{&syntax.ParamExp{Param: &syntax.Lit{Value: name}, Exp: &syntax.Expansion{Op: syntax.DefaultUnset, Word: &syntax.Word{}}}}})
	}
	read = func(parts []syntax.WordPart, isQuoted bool) {
		for i, part := range parts {
			switch part := part.(type) {
			case *syntax.Lit:
				text := part.Value
				if !isQuoted && strings.ContainsAny(strings.ReplaceAll(text, `\\`, ""), "*?[") {
					names = false
				}
				if rest, ok := strings.CutPrefix(text, "~"); ok && !isQuoted && i == 0 && (rest == "" || rest[0] == '/') {
					variable("HOME")
					text = rest
				}
				add(unescaped(text))
			case *syntax.SglQuoted:
				isTold = isTold && !part.Dollar
				add(part.Value)
			case *syntax.DblQuoted:
				read(part.Parts, true)
			case *syntax.ParamExp:
				if isPlainParameter(part) {
					variable(part.Param.Value)
					continue
				}
				made.end, made.isPlain, isTold = "", false, false
			default:
				names = false
			}
		}
	}
	read(word.Parts, false)
	if !names {
		return nil
	}
	if !isTold {
		made.parts = nil
	}
	return made
}

// $name, ${name} and $1, which have one value however often they are asked.
func isPlainParameter(part *syntax.ParamExp) bool {
	if part.Param == nil || part.Excl || part.Length || part.Width || part.Index != nil || part.Slice != nil || part.Repl != nil || part.Names != 0 || part.Exp != nil {
		return false
	}
	name := part.Param.Value
	return isDigits(name) || name != "" && isNameByte(name[0]) && name != "RANDOM" && name != "SRANDOM"
}

// Whether a word may come to the file that target does: they are written the same, or end alike as far as they are plain. An
// option may have the name in it, as in --file=f.
func (self *fileWord) mayBe(target *fileWord) bool {
	if self.text == target.text {
		return true
	}
	if self.parts == nil || target.parts == nil {
		return false
	}
	base := path.Base(target.end)
	if target.isPlain && self.isPlain {
		return strings.HasSuffix(strings.TrimRight(self.end, "/"), base)
	}
	return !target.isPlain || !self.isPlain && (strings.HasSuffix(self.end, base) || strings.HasSuffix(target.end, self.end))
}
