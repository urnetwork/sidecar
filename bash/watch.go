package bash

import (
	"io/fs"
	"strings"
)

// A search that a command of a script begins: grep, rg or find by a name.
type Search struct {
	// As they were given: patterns, or the globs of find's -name.
	Patterns []string
	// They are looked for as they are.
	Fixed bool
	// They are globs, and the names of files are looked at.
	Names bool
	// A | in a pattern stands for itself, since grep has no -E.
	PlainBars bool
	// What is searched, by whole names, "-" for standard input. None for a search that was given none.
	Places []string
}

// Hears what a search reads that doesn't fit, in the order it is read.
type SearchWatch interface {
	// A file whose name or lines are looked at next, by its whole name, "-" for standard input. A folder's ends with /.
	File(name string)
	// A line that doesn't fit, valid until the call returns.
	Line(number int, line []byte)
	// The search is over, and whether it found anything.
	End(found bool)
}

// Hears what a script's commands look for and move, for a caller that says more of it than they do: they print what they
// always print. Safe for concurrent use.
type Watch interface {
	// Nil for a search that needn't be heard.
	Search(search *Search) SearchWatch
	// A file or a folder that mv moved, by its whole names.
	Moved(from string, to string)
}

// The watch of one search of a command, which hears nothing once the search has found something.
type watchedSearch struct {
	call  *Call
	watch SearchWatch
}

// Begins to watch a search, nil where nobody does.
func (self *Call) watchSearch(search *Search) *watchedSearch {
	if self.shell == nil || self.shell.watch == nil {
		return nil
	}
	// the command keeps its own names for them
	places := []string{}
	for _, place := range search.Places {
		if place != "-" {
			place = self.Path(place)
		}
		places = append(places, place)
	}
	search.Places = places
	watch := self.shell.watch.Search(search)
	if watch == nil {
		return nil
	}
	return &watchedSearch{call: self, watch: watch}
}

func (self *watchedSearch) file(name string) {
	if self == nil || self.watch == nil {
		return
	}
	if name != "-" {
		name = self.call.Path(name)
	}
	self.watch.File(name)
}

// file, for a name of a walk.
func (self *watchedSearch) entry(name string, info fs.FileInfo) {
	if self == nil || self.watch == nil {
		return
	}
	if name = self.call.Path(name); info != nil && info.IsDir() {
		name = strings.TrimSuffix(name, "/") + "/"
	}
	self.watch.File(name)
}

func (self *watchedSearch) line(number int, line []byte) {
	if self != nil && self.watch != nil {
		self.watch.Line(number, line)
	}
}

// Something was found, or the search is over without.
func (self *watchedSearch) end(found bool) {
	if self != nil && self.watch != nil {
		self.watch.End(found)
		self.watch = nil
	}
}
