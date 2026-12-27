//go:build !ios_extension && !sidecar_http

// The revisions ur jj's arguments name (DESIGN-THIRD-PASS.md 52.4), stock jj's language as far as an agent uses it:
//
//	names      @, <workspace>@, a tag, a bookmark, <bookmark>@origin, the first digits of a commit id, the first letters
//	           of a change id. Among the changes that may be rewritten first, then among all, as stock jj shortens them
//	steps      x- its parents, x+ its children, ::x and x:: with all before and after, x::y, x..y what y has and x has
//	           not, x.. and ..y
//	sets       x | y, x & y, x ~ y, ~x and parentheses
//	functions  trunk() main, master or trunk on origin, else the root; mine() the caller's; immutable() what trunk(), a
//	           tag or an untracked bookmark of origin holds, and mutable() the rest; all() none() root() heads(x)
//	           bookmarks() remote_bookmarks() tags() conflicts() empty()
//
// Anything else answers "not supported by ur jj; supported: …".

package sidecar

import (
	"bytes"
	"container/heap"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// What a revset may hold, as a refusal lists it.
var jjRevsetForms = []string{
	"@", "<change id>", "<commit id>", "<bookmark>", "<bookmark>@origin", "x-", "x+", "::x", "x::", "x::y", "x..y", "x | y", "x & y", "x ~ y", "~x",
	"trunk()", "mine()", "mutable()", "immutable()", "all()", "none()", "root()", "heads(x)", "bookmarks()", "remote_bookmarks()", "tags()", "conflicts()", "empty()",
}

// The branches of origin one of which is trunk(), the first that stands.
var jjTrunkNames = []string{"main", "master", "trunk"}

// Commits, the root's among them by its all-zero oid.
type jjCommitSet map[EvsGitOid]bool

// The set of oids.
func jjSetOf(oids ...EvsGitOid) jjCommitSet {
	set := jjCommitSet{}
	for _, oid := range oids {
		set[oid] = true
	}
	return set
}

// Its commits without the root, which git's history does not hold, and whether it held it.
func (self jjCommitSet) inHistory() ([]EvsGitOid, bool) {
	oids := make([]EvsGitOid, 0, len(self))
	for oid := range self {
		if !jjIsRoot(oid) {
			oids = append(oids, oid)
		}
	}
	return oids, len(oids) < len(self)
}

// One revset being read.
type jjRevsetReader struct {
	command *jjCommand
	text    string
	at      int
}

// The commits text names.
func (self *jjCommand) revset(ctx context.Context, text string) (jjCommitSet, error) {
	reader := &jjRevsetReader{command: self, text: text}
	set, err := reader.union(ctx)
	if err != nil {
		return nil, err
	}
	if reader.peek(); reader.at < len(text) {
		return nil, reader.unsupported(text[reader.at:])
	}
	return set, nil
}

// The one commit text names.
func (self *jjCommand) revision(ctx context.Context, text string) (EvsGitOid, error) {
	set, err := self.revset(ctx, text)
	if err != nil {
		return EvsGitOid{}, err
	}
	for oid := range set {
		if len(set) == 1 {
			return oid, nil
		}
	}
	if len(set) == 0 {
		return EvsGitOid{}, fmt.Errorf("%s names no revision", text)
	}
	return EvsGitOid{}, fmt.Errorf("%s names %d revisions, and one is needed", text, len(set))
}

// The commits several revsets name, each once, a parent before its children.
func (self *jjCommand) revisions(ctx context.Context, texts []string) ([]EvsGitOid, error) {
	all := jjCommitSet{}
	for _, text := range texts {
		set, err := self.revset(ctx, text)
		if err != nil {
			return nil, err
		}
		for oid := range set {
			all[oid] = true
		}
	}
	ordered, err := self.ordered(ctx, all)
	slices.Reverse(ordered)
	return ordered, err
}

// The answer to what a revset may not hold.
func (self *jjRevsetReader) unsupported(what string) error {
	return &GitUnsupportedError{tool: "jj", Flag: what, Supported: jjRevsetForms}
}

// The next character past spaces, 0 at the end.
func (self *jjRevsetReader) peek() byte {
	for self.at < len(self.text) && (self.text[self.at] == ' ' || self.text[self.at] == '\n' || self.text[self.at] == '\t') {
		self.at += 1
	}
	if self.at == len(self.text) {
		return 0
	}
	return self.text[self.at]
}

// Takes operator where it comes next.
func (self *jjRevsetReader) take(operator string) bool {
	self.peek()
	if !strings.HasPrefix(self.text[self.at:], operator) {
		return false
	}
	self.at += len(operator)
	return true
}

// x | y.
func (self *jjRevsetReader) union(ctx context.Context) (jjCommitSet, error) {
	set, err := self.intersection(ctx)
	for err == nil && self.take("|") {
		var other jjCommitSet
		if other, err = self.intersection(ctx); err == nil {
			joined := jjCommitSet{}
			for _, held := range []jjCommitSet{set, other} {
				for oid := range held {
					joined[oid] = true
				}
			}
			set = joined
		}
	}
	return set, err
}

// x & y and x ~ y.
func (self *jjRevsetReader) intersection(ctx context.Context) (jjCommitSet, error) {
	set, err := self.negation(ctx)
	for err == nil {
		wanted := self.take("&")
		if !wanted && !self.take("~") {
			break
		}
		var other jjCommitSet
		if other, err = self.negation(ctx); err == nil {
			kept := jjCommitSet{}
			for oid := range set {
				if other[oid] == wanted {
					kept[oid] = true
				}
			}
			set = kept
		}
	}
	return set, err
}

// ~x.
func (self *jjRevsetReader) negation(ctx context.Context) (jjCommitSet, error) {
	if !self.take("~") {
		return self.span(ctx)
	}
	without, err := self.negation(ctx)
	if err != nil {
		return nil, err
	}
	all, err := self.command.ancestors(ctx, self.command.visible())
	for oid := range without {
		delete(all, oid)
	}
	return all, err
}

// x::y, x..y and the forms with one side.
func (self *jjRevsetReader) span(ctx context.Context) (jjCommitSet, error) {
	var from, to jjCommitSet
	var err error
	lineage, apart := self.take("::"), false
	if !lineage {
		apart = self.take("..")
	}
	if !lineage && !apart {
		if from, err = self.steps(ctx); err != nil {
			return nil, err
		}
		if lineage = self.take("::"); !lineage {
			if apart = self.take(".."); !apart {
				return from, nil
			}
		}
	}
	if next := self.peek(); next != 0 && !strings.ContainsRune("|&~)", rune(next)) {
		if to, err = self.steps(ctx); err != nil {
			return nil, err
		}
	}
	if to == nil {
		to = self.command.visible()
	}
	switch {
	case apart && from == nil:
		return self.command.apart(ctx, to, nil)
	case apart:
		return self.command.apart(ctx, to, from)
	case from == nil:
		return self.command.ancestors(ctx, to)
	}
	return self.command.between(ctx, from, to)
}

// x- and x+, as often as they stand.
func (self *jjRevsetReader) steps(ctx context.Context) (jjCommitSet, error) {
	set, err := self.primary(ctx)
	for err == nil && self.at < len(self.text) {
		switch self.text[self.at] {
		case '-':
			set, err = self.command.parentsOf(ctx, set)
		case '+':
			set, err = self.command.childrenOf(ctx, set)
		default:
			return set, nil
		}
		self.at += 1
	}
	return set, err
}

// Whether a name may hold c.
func jjNamePart(c rune) bool {
	return unicode.IsLetter(c) || unicode.IsDigit(c) || c == '_' || c == '/'
}

// A name, "" where none comes next: letters and digits, with a single . - or + between two of them, or anything in quotes.
func (self *jjRevsetReader) name() (string, error) {
	start := self.at
	if quote := self.peek(); quote == '"' || quote == '\'' {
		end := strings.IndexByte(self.text[self.at+1:], quote)
		if end < 0 {
			return "", self.unsupported(self.text[self.at:])
		}
		self.at += end + 2
		return self.text[self.at-end-1 : self.at-1], nil
	}
	start = self.at
	for self.at < len(self.text) {
		c, size := utf8.DecodeRuneInString(self.text[self.at:])
		if !jjNamePart(c) {
			next, _ := utf8.DecodeRuneInString(self.text[self.at+size:])
			if self.at == start || !strings.ContainsRune(".-+", c) || !jjNamePart(next) {
				break
			}
		}
		self.at += size
	}
	return self.text[start:self.at], nil
}

// A name, a function or what stands in parentheses.
func (self *jjRevsetReader) primary(ctx context.Context) (jjCommitSet, error) {
	if self.take("(") {
		set, err := self.union(ctx)
		if err == nil && !self.take(")") {
			err = self.unsupported(self.text)
		}
		return set, err
	}
	self.peek()
	name, err := self.name()
	if err != nil {
		return nil, err
	}
	if self.at < len(self.text) && self.text[self.at] == '@' {
		self.at += 1
		if name == "" {
			name = self.command.name
		} else if remote, err := self.name(); err != nil {
			return nil, err
		} else if remote != "" {
			if remote != GitRemoteName {
				return nil, self.unsupported(name + "@" + remote)
			}
			oid, err := self.command.repository.refs.Read(GitRemotePrefix + name)
			if err != nil {
				return nil, err
			}
			if oid == nil {
				return nil, fmt.Errorf("origin has no bookmark %s, as far as was fetched", name)
			}
			return jjSetOf(*oid), nil
		}
		oid, ok := self.command.view.workspaces[name]
		if !ok {
			return nil, fmt.Errorf("the workspace %s has no change here", name)
		}
		return jjSetOf(oid), nil
	}
	if name == "" {
		return nil, self.unsupported(self.text[self.at:])
	}
	if self.at < len(self.text) && self.text[self.at] == '(' {
		self.at += 1
		var given jjCommitSet
		if !self.take(")") {
			if given, err = self.union(ctx); err != nil {
				return nil, err
			}
			if !self.take(")") {
				return nil, self.unsupported(self.text)
			}
		}
		return self.function(ctx, name, given)
	}
	oid, err := self.command.named(ctx, name)
	return jjSetOf(oid), err
}

// What the function name answers for given, nil where it was called with nothing.
func (self *jjRevsetReader) function(ctx context.Context, name string, given jjCommitSet) (jjCommitSet, error) {
	command := self.command
	refs := func(prefix string) (jjCommitSet, error) {
		held, err := command.repository.refs.List(prefix)
		set := jjCommitSet{}
		for _, ref := range held {
			oid, peelErr := command.repository.peelCommit(ctx, ref.Oid)
			if peelErr == nil {
				set[oid] = true
			}
		}
		return set, err
	}
	matching := func(match func(commit *jjCommit) (bool, error)) (jjCommitSet, error) {
		all, err := command.ancestors(ctx, command.visible())
		if err != nil {
			return nil, err
		}
		set := jjCommitSet{}
		for oid := range all {
			commit, err := command.commit(ctx, oid)
			if err != nil {
				return nil, err
			}
			matched, err := match(commit)
			if err != nil {
				return nil, err
			}
			if matched {
				set[oid] = true
			}
		}
		return set, nil
	}
	if name == "heads" && given != nil {
		return command.headsOf(ctx, given)
	}
	if given != nil {
		return nil, self.unsupported(name + "(…)")
	}
	switch name {
	case "all":
		return command.ancestors(ctx, command.visible())
	case "none":
		return jjCommitSet{}, nil
	case "root":
		return jjSetOf(EvsGitOid{}), nil
	case "trunk":
		oid, err := command.trunk()
		return jjSetOf(oid), err
	case "mutable":
		return command.mutable(ctx)
	case "immutable":
		heads, err := command.immutableHeads(ctx)
		if err != nil {
			return nil, err
		}
		return command.ancestors(ctx, heads)
	case "bookmarks":
		set := jjCommitSet{}
		for _, oid := range command.view.bookmarks {
			set[oid] = true
		}
		return set, nil
	case "remote_bookmarks":
		return refs(GitRemotePrefix)
	case "tags":
		return refs(GitTagPrefix)
	case "mine":
		return matching(func(commit *jjCommit) (bool, error) { return command.mine(commit), nil })
	case "conflicts":
		return matching(func(commit *jjCommit) (bool, error) { return commit.tree.conflicted(), nil })
	case "empty":
		return matching(func(commit *jjCommit) (bool, error) { return command.empty(ctx, commit) })
	}
	return nil, self.unsupported(name + "()")
}

// Whether the caller wrote commit, by the author's address.
func (self *jjCommand) mine(commit *jjCommit) bool {
	return 0 < len(self.address) && bytes.Contains(bytes.ToLower(commit.author), bytes.ToLower(self.address))
}

// The commit a bare name names.
func (self *jjCommand) named(ctx context.Context, name string) (EvsGitOid, error) {
	if GitCheckRefName(GitTagPrefix+name) == nil {
		tag, err := self.repository.refs.Read(GitTagPrefix + name)
		if err != nil {
			return EvsGitOid{}, err
		}
		if tag != nil {
			return self.repository.peelCommit(ctx, *tag)
		}
	}
	if oid, ok := self.view.bookmarks[name]; ok {
		return oid, nil
	}
	if strings.Trim(name, "0123456789abcdefABCDEF") == "" {
		oid, err := self.repository.resolveHex(ctx, name)
		if err == nil {
			return self.repository.peelCommit(ctx, oid)
		}
		if !errors.Is(err, ErrGitRevUnknown) || strings.Contains(err.Error(), "ambiguous") {
			return EvsGitOid{}, err
		}
	}
	unknown := fmt.Errorf("Revision %s doesn't exist", name)
	if strings.Trim(name, "klmnopqrstuvwxyz") != "" {
		return EvsGitOid{}, unknown
	}
	if strings.Trim(name, "z") == "" {
		return EvsGitOid{}, nil
	}
	near, err := self.mutable(ctx)
	if err != nil {
		return EvsGitOid{}, err
	}
	for _, all := range []bool{false, true} {
		if all {
			if near, err = self.ancestors(ctx, self.visible()); err != nil {
				return EvsGitOid{}, err
			}
		}
		changes, found := map[string]bool{}, []EvsGitOid{}
		for oid := range near {
			commit, err := self.commit(ctx, oid)
			if err != nil {
				return EvsGitOid{}, err
			}
			if strings.HasPrefix(commit.change, name) {
				changes[commit.change] = true
				found = append(found, oid)
			}
		}
		switch {
		case 1 < len(changes):
			return EvsGitOid{}, fmt.Errorf("the change id %s is ambiguous: write more of it", name)
		case 1 < len(found):
			ids := make([]string, len(found))
			for i, oid := range found {
				ids[i] = self.short(oid)
			}
			slices.Sort(ids)
			return EvsGitOid{}, fmt.Errorf("the change %s is divergent, it has several visible commits: name one of %s, or abandon the others", name, strings.Join(ids, ", "))
		case len(found) == 1:
			return found[0], nil
		}
	}
	return EvsGitOid{}, unknown
}

// The commits all others that are visible come before.
func (self *jjCommand) visible() jjCommitSet {
	set := jjSetOf(EvsGitOid{})
	for oid := range self.view.heads {
		set[oid] = true
	}
	for _, held := range []map[string]EvsGitOid{self.view.workspaces, self.view.bookmarks} {
		for _, oid := range held {
			set[oid] = true
		}
	}
	for name, oid := range self.remotes {
		// what a tracked bookmark was already brought to, and a rewrite then left, is an older version
		if seen, tracked := self.view.tracked[name]; !tracked || seen != oid {
			set[oid] = true
		}
	}
	return set
}

// The commit trunk() names.
func (self *jjCommand) trunk() (EvsGitOid, error) {
	for _, name := range jjTrunkNames {
		if oid, ok := self.remotes[name]; ok {
			return oid, nil
		}
	}
	return EvsGitOid{}, nil
}

// What nothing may rewrite, with all that comes before: see the file header's functions row.
func (self *jjCommand) immutableHeads(ctx context.Context) (jjCommitSet, error) {
	trunk, err := self.trunk()
	if err != nil {
		return nil, err
	}
	set := jjSetOf(EvsGitOid{}, trunk)
	for name, oid := range self.remotes {
		if _, tracked := self.view.tracked[name]; !tracked {
			set[oid] = true
		}
	}
	tags, err := self.repository.refs.List(GitTagPrefix)
	if err != nil {
		return nil, err
	}
	for _, tag := range tags {
		if oid, err := self.repository.peelCommit(ctx, tag.Oid); err == nil {
			set[oid] = true
		}
	}
	return set, nil
}

// The visible commits that may be rewritten.
func (self *jjCommand) mutable(ctx context.Context) (jjCommitSet, error) {
	heads, err := self.immutableHeads(ctx)
	if err != nil {
		return nil, err
	}
	return self.apart(ctx, self.visible(), heads)
}

// What to and its ancestors hold and from and its ancestors do not; the root is always from's.
func (self *jjCommand) apart(ctx context.Context, to jjCommitSet, from jjCommitSet) (jjCommitSet, error) {
	first, _ := to.inHistory()
	second, _ := from.inHistory()
	set, _, err := gitHistoryApart(ctx, self.source, first, second, false, self.settings.HistorySlopCount)
	return set, err
}

// set with all that comes before.
func (self *jjCommand) ancestors(ctx context.Context, set jjCommitSet) (jjCommitSet, error) {
	if len(set) == 0 {
		return set, nil
	}
	all, err := self.apart(ctx, set, nil)
	if err != nil {
		return nil, err
	}
	all[EvsGitOid{}] = true
	return all, nil
}

// The parents of set's commits.
func (self *jjCommand) parentsOf(ctx context.Context, set jjCommitSet) (jjCommitSet, error) {
	parents := jjCommitSet{}
	for oid := range set {
		if jjIsRoot(oid) {
			continue
		}
		held, err := self.source.parentsOf(ctx, oid)
		if err != nil {
			return nil, err
		}
		if len(held) == 0 {
			held = []EvsGitOid{{}}
		}
		for _, parent := range held {
			parents[parent] = true
		}
	}
	return parents, nil
}

// The visible commits with a parent among set's.
func (self *jjCommand) childrenOf(ctx context.Context, set jjCommitSet) (jjCommitSet, error) {
	children := jjCommitSet{}
	for of := range set {
		// past one at a time: of two in a line, the later one's ancestors hold the earlier one's children
		later, err := self.apart(ctx, self.visible(), jjSetOf(of))
		if err != nil {
			return nil, err
		}
		for oid := range later {
			parents, err := self.parentsOf(ctx, jjSetOf(oid))
			if err != nil {
				return nil, err
			}
			if parents[of] {
				children[oid] = true
			}
		}
	}
	return children, nil
}

// from::to: the commits that descend from one of from's, itself among them, and that one of to's descends from.
func (self *jjCommand) between(ctx context.Context, from jjCommitSet, to jjCommitSet) (jjCommitSet, error) {
	set := jjCommitSet{}
	for start := range from {
		before, err := self.parentsOf(ctx, jjSetOf(start))
		if err != nil {
			return nil, err
		}
		near, err := self.apart(ctx, to, before)
		if err != nil {
			return nil, err
		}
		if jjIsRoot(start) && 0 < len(to) {
			near[start] = true
		}
		ordered, err := self.ordered(ctx, near)
		if err != nil {
			return nil, err
		}
		reaching := jjCommitSet{}
		for _, oid := range slices.Backward(ordered) {
			parents, err := self.parentsOf(ctx, jjSetOf(oid))
			if err != nil {
				return nil, err
			}
			reaches := oid == start
			for parent := range parents {
				reaches = reaches || reaching[parent]
			}
			if reaches {
				reaching[oid], set[oid] = true, true
			}
		}
	}
	return set, nil
}

// The commits of set that no other of it descends from.
func (self *jjCommand) headsOf(ctx context.Context, set jjCommitSet) (jjCommitSet, error) {
	oids, root := set.inHistory()
	if len(oids) == 0 {
		if root {
			return jjSetOf(EvsGitOid{}), nil
		}
		return jjCommitSet{}, nil
	}
	heads := jjSetOf(oids...)
	for i, oid := range oids {
		others := slices.Concat(oids[:i], oids[i+1:])
		others = slices.DeleteFunc(others, func(other EvsGitOid) bool { return !heads[other] })
		if len(others) == 0 {
			continue
		}
		reached, err := self.source.reachedBy(ctx, oid, others)
		if err != nil {
			return nil, err
		}
		if reached {
			delete(heads, oid)
		}
	}
	return heads, nil
}

// Commits whose children are out already, the newest first.
type jjNewestFirst struct {
	oids  []EvsGitOid
	times map[EvsGitOid]int64
}

// See heap.Interface.
func (self *jjNewestFirst) Len() int { return len(self.oids) }

// See heap.Interface.
func (self *jjNewestFirst) Less(i int, j int) bool {
	a, b := self.oids[i], self.oids[j]
	if self.times[a] != self.times[b] {
		return self.times[b] < self.times[a]
	}
	return bytes.Compare(a[:], b[:]) < 0
}

// See heap.Interface.
func (self *jjNewestFirst) Swap(i int, j int) {
	self.oids[i], self.oids[j] = self.oids[j], self.oids[i]
}

// See heap.Interface.
func (self *jjNewestFirst) Push(oid any) { self.oids = append(self.oids, oid.(EvsGitOid)) }

// See heap.Interface.
func (self *jjNewestFirst) Pop() any {
	oid := self.oids[len(self.oids)-1]
	self.oids = self.oids[:len(self.oids)-1]
	return oid
}

// set as a list, each commit after every one of its children in it, else the newest first, the root last.
func (self *jjCommand) ordered(ctx context.Context, set jjCommitSet) ([]EvsGitOid, error) {
	oids, root := set.inHistory()
	childCounts, parentsBy := map[EvsGitOid]int{}, map[EvsGitOid][]EvsGitOid{}
	queue := &jjNewestFirst{times: map[EvsGitOid]int64{}}
	for _, oid := range oids {
		parents, seconds, err := self.source.historyCommit(ctx, oid)
		if err != nil {
			return nil, err
		}
		parentsBy[oid], queue.times[oid] = parents, seconds
		for _, parent := range parents {
			childCounts[parent] += 1
		}
	}
	for _, oid := range oids {
		if childCounts[oid] == 0 {
			heap.Push(queue, oid)
		}
	}
	ordered := make([]EvsGitOid, 0, len(set))
	for 0 < queue.Len() {
		oid := heap.Pop(queue).(EvsGitOid)
		ordered = append(ordered, oid)
		for _, parent := range parentsBy[oid] {
			if childCounts[parent] -= 1; childCounts[parent] == 0 && set[parent] {
				heap.Push(queue, parent)
			}
		}
	}
	if root {
		ordered = append(ordered, EvsGitOid{})
	}
	return ordered, nil
}
