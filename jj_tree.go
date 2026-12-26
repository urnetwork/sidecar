//go:build !ios_extension && !sidecar_http

// Trees with conflicts in them (DESIGN-THIRD-PASS.md 52.4): merging, comparing, changing and writing them out.
//
//	merge    several trees are merged folder by folder, a path at a time (jj_conflict.go's rules), and a file's versions
//	         by their lines. What does not settle stays: every tree of the conflict holds its own version of that path,
//	         and all of them the same of every other
//	compare  the paths at which two trees differ, each with its value on both sides, in conflict or not
//	change   a tree with some paths given another value, only the folders that lead to them written again
//	files    a tree as a worktree holds it: a conflict of files is a text with markers, any other a text that says what
//	         stands against what
//
// A jjTrees is one command's: not safe for concurrent use.

package sidecar

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// A commit's tree: one, or a conflict's terms with what each is called, nil labels for none.
type jjTree struct {
	terms  []EvsGitOid
	labels []string
}

// The tree at oid.
func jjTreeOf(oid EvsGitOid) jjTree {
	return jjTree{terms: []EvsGitOid{oid}}
}

// Whether it holds a conflict.
func (self jjTree) conflicted() bool {
	return 1 < len(self.terms)
}

// Whether it holds what other does.
func (self jjTree) same(other jjTree) bool {
	return slices.Equal(self.terms, other.terms)
}

// Whether its files say what other's do: the same terms, called the same.
func (self jjTree) reads(other jjTree) bool {
	return self.same(other) && slices.Equal(self.labels, other.labels)
}

// What each term is called: label for a resolved tree, and its own for a conflict.
func (self jjTree) called(label string) []string {
	if !self.conflicted() {
		return []string{label}
	}
	if self.labels != nil {
		return self.labels
	}
	return make([]string, len(self.terms))
}

// A path's value in one tree: absent for no mode.
type jjValue struct {
	mode uint32
	oid  EvsGitOid
}

// Whether it is a file, executable or not.
func (self jjValue) file() bool {
	return self.mode == EvsGitModeFile || self.mode == EvsGitModeExecutable || self.mode == EvsGitModeFileGroupWritable
}

// Whether each value is a folder or nothing.
func jjFolders(values []jjValue) bool {
	return !slices.ContainsFunc(values, func(value jjValue) bool { return value.mode != 0 && value.mode != EvsGitModeDirectory })
}

// Values that are one in every term, as that one.
func jjSettled(values []jjValue) []jjValue {
	if slices.ContainsFunc(values, func(value jjValue) bool { return value != values[0] }) {
		return values
	}
	return values[:1]
}

// The trees of one repository.
type jjTrees struct {
	objects  *GitObjectStore
	settings *GitSettings
}

// A tree's entries, none for the empty one, which need not stand in the store.
func (self *jjTrees) readTree(ctx context.Context, oid EvsGitOid) ([]EvsGitRawEntry, error) {
	if oid == EvsGitEmptyTreeOid {
		return nil, nil
	}
	return self.objects.ReadTree(ctx, oid)
}

// A file's text.
func (self *jjTrees) readText(ctx context.Context, oid EvsGitOid) (string, error) {
	if err := self.objects.FetchPromised(ctx, []EvsGitOid{oid}); err != nil {
		return "", err
	}
	kind, content, err := self.objects.ReadGitObject(ctx, oid)
	if err != nil {
		return "", err
	}
	if kind != evsGitBlobKind {
		return "", fmt.Errorf("%w: a %s where a blob was named", ErrEvsGitObjectInvalid, kind)
	}
	return string(content), nil
}

// Writes a file's text.
func (self *jjTrees) writeText(text string) (EvsGitOid, error) {
	return self.objects.WriteBlob(strings.NewReader(text), int64(len(text)))
}

// The names several folders hold, each with its value in every one, visited in order.
func (self *jjTrees) folder(ctx context.Context, tally *evsGitTreeTally, prefix string, folders []jjValue, visit func(name string, values []jjValue) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	oids := make([]*EvsGitOid, len(folders))
	for i, folder := range folders {
		if folder.mode == EvsGitModeDirectory {
			oids[i] = &folders[i].oid
		}
	}
	sides, err := tally.openTrees(len(prefix), func(oid EvsGitOid) ([]EvsGitRawEntry, error) { return self.readTree(ctx, oid) }, oids...)
	if err != nil {
		return err
	}
	defer tally.leave()
	nameValues := map[string][]jjValue{}
	for i, entries := range sides {
		for _, entry := range entries {
			values := nameValues[string(entry.Name)]
			if values == nil {
				values = make([]jjValue, len(folders))
				nameValues[string(entry.Name)] = values
			}
			values[i] = jjValue{mode: entry.CanonMode, oid: entry.Oid}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(nameValues)) {
		if err := visit(name, nameValues[name]); err != nil {
			return err
		}
	}
	return nil
}

// The trees at terms, as folders.
func jjRoots(terms []EvsGitOid) []jjValue {
	folders := make([]jjValue, len(terms))
	for i, term := range terms {
		folders[i] = jjValue{mode: EvsGitModeDirectory, oid: term}
	}
	return folders
}

// Merges trees, each called as labels says where it is no conflict with names of its own: the first and what each
// change from a base to the tree after it does.
func (self *jjTrees) merge(ctx context.Context, trees []jjTree, labels []string) (jjTree, error) {
	terms, called := make([][]EvsGitOid, len(trees)), make([][]string, len(trees))
	for i, tree := range trees {
		terms[i], called[i] = tree.terms, tree.called(labels[i])
	}
	return self.settle(ctx, jjFlatten(terms), jjFlatten(called))
}

// The tree terms merge to.
func (self *jjTrees) settle(ctx context.Context, terms []EvsGitOid, labels []string) (jjTree, error) {
	if term, ok := jjTrivial(terms); ok {
		return jjTreeOf(term), nil
	}
	places := jjSimplified(terms)
	terms, labels = jjPicked(terms, places), jjPicked(labels, places)
	merged, err := self.mergeFolders(ctx, newGitTreeTally(self.settings), "", jjRoots(terms))
	if err != nil {
		return jjTree{}, err
	}
	trees := make([]EvsGitOid, len(merged))
	for i, value := range merged {
		if trees[i] = value.oid; value.mode == 0 {
			if trees[i], err = self.objects.WriteTree(&EvsGitTree{}); err != nil {
				return jjTree{}, err
			}
		}
	}
	return jjSimplify(trees, labels), nil
}

// The tree of terms with those that cancel gone.
func jjSimplify(terms []EvsGitOid, labels []string) jjTree {
	if len(terms) == 1 {
		return jjTreeOf(terms[0])
	}
	places := jjSimplified(terms)
	tree := jjTree{terms: jjPicked(terms, places)}
	if tree.conflicted() && labels != nil {
		if tree.labels = jjPicked(labels, places); !slices.ContainsFunc(tree.labels, func(label string) bool { return label != "" }) {
			tree.labels = nil
		}
	}
	return tree
}

// Merges folders: one value, absent for an empty folder, or each term's.
func (self *jjTrees) mergeFolders(ctx context.Context, tally *evsGitTreeTally, prefix string, folders []jjValue) ([]jjValue, error) {
	settled := []EvsGitTreeEntry{}
	open := make([][]EvsGitTreeEntry, len(folders))
	conflicted := false
	err := self.folder(ctx, tally, prefix, folders, func(name string, values []jjValue) error {
		var err error
		if value, ok := jjTrivial(values); ok {
			values = []jjValue{value}
		} else if jjFolders(values) {
			values, err = self.mergeFolders(ctx, tally, prefix+name+"/", values)
		} else if places := jjSimplified(values); jjFolders(jjPicked(values, places)) {
			// the files among them cancel, and what is left are folders, which merge in their terms' places
			var merged []jjValue
			merged, err = self.mergeFolders(ctx, tally, prefix+name+"/", jjPicked(values, places))
			if values = merged; 1 < len(merged) {
				values = make([]jjValue, len(folders))
				for i, place := range places {
					values[place] = merged[i]
				}
			}
		} else {
			values, err = self.mergeFile(ctx, values)
		}
		if err != nil {
			return err
		}
		if len(values) == 1 {
			if values[0].mode != 0 {
				settled = append(settled, EvsGitTreeEntry{Mode: values[0].mode, Name: []byte(name), Oid: values[0].oid})
			}
			return nil
		}
		conflicted = true
		for i, value := range values {
			if value.mode != 0 {
				open[i] = append(open[i], EvsGitTreeEntry{Mode: value.mode, Name: []byte(name), Oid: value.oid})
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if !conflicted {
		open = open[:1]
	}
	merged := make([]jjValue, len(open))
	for i := range open {
		entries := append(slices.Clone(settled), open[i]...)
		if len(entries) == 0 {
			continue
		}
		oid, err := self.objects.WriteTree(&EvsGitTree{Entries: entries})
		if err != nil {
			return nil, err
		}
		merged[i] = jjValue{mode: EvsGitModeDirectory, oid: oid}
	}
	return merged, nil
}

// Merges one path's values, at least one of them no folder: a file where all are files whose lines merge, else values.
func (self *jjTrees) mergeFile(ctx context.Context, values []jjValue) ([]jjValue, error) {
	simplified := jjPicked(values, jjSimplified(values))
	executables, oids := make([]bool, len(simplified)), make([]EvsGitOid, len(simplified))
	for i, value := range simplified {
		if !value.file() {
			return values, nil
		}
		executables[i], oids[i] = value.mode == EvsGitModeExecutable, value.oid
	}
	executable, ok := jjTrivial(executables)
	if !ok {
		return values, nil
	}
	merged := jjValue{mode: EvsGitModeFile}
	if executable {
		merged.mode = EvsGitModeExecutable
	}
	if merged.oid, ok = jjTrivial(oids); ok {
		return []jjValue{merged}, nil
	}
	oids = jjPicked(oids, jjSimplified(oids))
	if err := self.objects.FetchPromised(ctx, oids); err != nil {
		return nil, err
	}
	texts := make([]string, len(oids))
	for i, oid := range oids {
		var err error
		if texts[i], err = self.readText(ctx, oid); err != nil {
			return nil, err
		}
	}
	text, ok := jjMergeText(texts, self.settings.Jj)
	if !ok {
		return values, nil
	}
	var err error
	merged.oid, err = self.writeText(text)
	return []jjValue{merged}, err
}

// One path two trees differ at: its value in each, or each term's where that is a conflict.
type jjChange struct {
	path   string
	before []jjValue
	after  []jjValue
}

// Whether the path holds nothing before, or after.
func jjAbsent(values []jjValue) bool {
	return len(values) == 1 && values[0].mode == 0
}

// The paths before and after differ at that match takes, nil for all, in the order of a walk. A path that is a folder in
// one conflict's side and a file in another is one path.
func (self *jjTrees) compare(ctx context.Context, before jjTree, after jjTree, match func(path string) bool) ([]*jjChange, error) {
	changes := []*jjChange{}
	if before.same(after) {
		return changes, nil
	}
	tally := newGitTreeTally(self.settings)
	count := len(before.terms)
	var walk func(prefix string, folders []jjValue) error
	walk = func(prefix string, folders []jjValue) error {
		return self.folder(ctx, tally, prefix, folders, func(name string, values []jjValue) error {
			was, is := jjSettled(values[:count]), jjSettled(values[count:])
			if slices.Equal(was, is) {
				return nil
			}
			path := prefix + name
			nothing := func(count int) []jjValue { return make([]jjValue, count) }
			wasFolder, isFolder := jjFolders(was) && !jjAbsent(was), jjFolders(is) && !jjAbsent(is)
			if !wasFolder && !isFolder {
				if match == nil || match(path) {
					changes = append(changes, &jjChange{path: path, before: slices.Clone(was), after: slices.Clone(is)})
				}
				return nil
			}
			below := slices.Concat(values[:count], values[count:])
			if !wasFolder {
				if !jjAbsent(was) && (match == nil || match(path)) {
					changes = append(changes, &jjChange{path: path, before: slices.Clone(was), after: nothing(1)})
				}
				copy(below[:count], nothing(count))
			}
			if !isFolder {
				if !jjAbsent(is) && (match == nil || match(path)) {
					changes = append(changes, &jjChange{path: path, before: nothing(1), after: slices.Clone(is)})
				}
				copy(below[count:], nothing(len(values)-count))
			}
			return walk(path+"/", below)
		})
	}
	if err := walk("", slices.Concat(jjRoots(before.terms), jjRoots(after.terms))); err != nil {
		return nil, err
	}
	return changes, nil
}

// The paths in conflict in tree, each with its value in every term.
func (self *jjTrees) conflicts(ctx context.Context, tree jjTree) (map[string][]jjValue, error) {
	conflicts := map[string][]jjValue{}
	if !tree.conflicted() {
		return conflicts, nil
	}
	tally := newGitTreeTally(self.settings)
	var walk func(prefix string, folders []jjValue) error
	walk = func(prefix string, folders []jjValue) error {
		return self.folder(ctx, tally, prefix, folders, func(name string, values []jjValue) error {
			switch {
			case len(jjSettled(values)) == 1:
				return nil
			case jjFolders(values):
				return walk(prefix+name+"/", values)
			}
			conflicts[prefix+name] = slices.Clone(values)
			return nil
		})
	}
	return conflicts, walk("", jjRoots(tree.terms))
}

// What a change of a tree sets below one folder.
type jjEdits struct {
	value *jjValue
	names map[string]*jjEdits
}

// The tree at oid with each path of pathValues given its value, an absent one taken out.
func (self *jjTrees) edit(ctx context.Context, oid EvsGitOid, pathValues map[string]jjValue) (EvsGitOid, error) {
	root := &jjEdits{names: map[string]*jjEdits{}}
	for path, value := range pathValues {
		at := root
		for name := range strings.SplitSeq(path, "/") {
			if at.names == nil {
				at.names = map[string]*jjEdits{}
			}
			next := at.names[name]
			if next == nil {
				next = &jjEdits{}
				at.names[name] = next
			}
			at = next
		}
		at.value = &value
	}
	var write func(oid *EvsGitOid, edits *jjEdits) (*EvsGitOid, error)
	write = func(oid *EvsGitOid, edits *jjEdits) (*EvsGitOid, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		entries := map[string]jjValue{}
		if oid != nil {
			held, err := self.readTree(ctx, *oid)
			if err != nil {
				return nil, err
			}
			for _, entry := range held {
				entries[string(entry.Name)] = jjValue{mode: entry.CanonMode, oid: entry.Oid}
			}
		}
		for name, below := range edits.names {
			if below.value != nil {
				entries[name] = *below.value
			}
			if below.names == nil {
				continue
			}
			var folder *EvsGitOid
			held := entries[name]
			if held.mode == EvsGitModeDirectory {
				folder = &held.oid
			}
			folder, err := write(folder, below)
			if err != nil {
				return nil, err
			}
			switch {
			case folder != nil:
				entries[name] = jjValue{mode: EvsGitModeDirectory, oid: *folder}
			case held.mode == EvsGitModeDirectory:
				entries[name] = jjValue{}
			}
		}
		tree := &EvsGitTree{}
		for name, value := range entries {
			if value.mode != 0 {
				tree.Entries = append(tree.Entries, EvsGitTreeEntry{Mode: value.mode, Name: []byte(name), Oid: value.oid})
			}
		}
		if len(tree.Entries) == 0 {
			return nil, nil
		}
		written, err := self.objects.WriteTree(tree)
		return &written, err
	}
	written, err := write(&oid, root)
	if err != nil {
		return EvsGitOid{}, err
	}
	if written == nil {
		return self.objects.WriteTree(&EvsGitTree{})
	}
	return *written, nil
}

// tree with each path of pathValues given its value, or each term's for one in conflict.
func (self *jjTrees) with(ctx context.Context, tree jjTree, pathValues map[string][]jjValue) (jjTree, error) {
	if len(pathValues) == 0 {
		return tree, nil
	}
	terms, labels := slices.Clone(tree.terms), slices.Clone(tree.called(""))
	for _, values := range pathValues {
		for len(terms) < len(values) {
			terms, labels = append(terms, EvsGitEmptyTreeOid, EvsGitEmptyTreeOid), append(labels, "", "")
		}
	}
	terms, err := self.edited(ctx, terms, pathValues)
	return jjSimplify(terms, labels), err
}

// Trees with each path of pathValues given its value in each.
func (self *jjTrees) edited(ctx context.Context, terms []EvsGitOid, pathValues map[string][]jjValue) ([]EvsGitOid, error) {
	for i := range terms {
		own := map[string]jjValue{}
		for path, values := range pathValues {
			switch {
			case len(values) == 1:
				own[path] = values[0]
			case i < len(values):
				own[path] = values[i]
			default:
				own[path] = jjValue{}
			}
		}
		var err error
		if terms[i], err = self.edit(ctx, terms[i], own); err != nil {
			return nil, err
		}
	}
	return terms, nil
}

// What tree holds at the paths of pathValues and nothing else: as many versions as tree has, called as those are, though
// they may all be one.
func (self *jjTrees) only(ctx context.Context, tree jjTree, pathValues map[string][]jjValue) (jjTree, error) {
	terms, err := self.edited(ctx, slices.Repeat([]EvsGitOid{EvsGitEmptyTreeOid}, len(tree.terms)), pathValues)
	return jjTree{terms: terms, labels: tree.labels}, err
}

// A conflict of one path as a worktree's file holds it.
type jjConflictFile struct {
	values []jjValue
	// The versions its text is made of, where each is a file or nothing, their places among values, and how long the
	// markers are.
	places []int
	texts  []string
	length int
	// Where one is neither: the lines that say what each version is.
	described []string
	// The file.
	written jjValue
}

// The text a conflict's file holds, called by labels.
func (self *jjTrees) conflictFile(ctx context.Context, values []jjValue, labels []string) (*jjConflictFile, error) {
	file := &jjConflictFile{values: values, places: jjSimplified(values), written: jjValue{mode: EvsGitModeFile}}
	text := ""
	if slices.ContainsFunc(jjPicked(values, file.places), func(value jjValue) bool { return value.mode != 0 && !value.file() }) {
		// every version, those too that cancel, as stock jj tells them: the bases first, then the sides
		removed, added := []string{}, []string{}
		for i, value := range values {
			kind := "file"
			switch value.mode {
			case 0:
				continue
			case EvsGitModeDirectory:
				kind = "tree"
			case EvsGitModeSymlink:
				kind = "symlink"
			case EvsGitModeGitlink:
				kind = "Git submodule"
			case EvsGitModeExecutable:
				kind = "executable file"
			}
			line := fmt.Sprintf("%s with id %s", kind, value.oid)
			if label := labels[i]; label != "" {
				line += " (" + label + ")"
			}
			if i%2 == 1 {
				removed = append(removed, "  Removing "+line)
			} else {
				added = append(added, "  Adding "+line)
			}
		}
		file.places, file.described = nil, append(removed, added...)
		text = strings.Join(slices.Concat([]string{"Conflict:"}, file.described), "\n") + "\n"
	} else {
		executables := []bool{}
		for _, value := range jjPicked(values, file.places) {
			held := ""
			if value.mode != 0 {
				var err error
				if held, err = self.readText(ctx, value.oid); err != nil {
					return nil, err
				}
				executables = append(executables, value.mode == EvsGitModeExecutable)
			}
			file.texts = append(file.texts, held)
		}
		if !slices.Contains(executables, false) {
			file.written.mode = EvsGitModeExecutable
		}
		file.length = jjMarkerLength(file.texts, self.settings)
		hunks := jjMergeHunks(file.texts, self.settings.Jj)
		if !slices.ContainsFunc(hunks, func(hunk jjHunk) bool { return 1 < len(hunk) }) {
			// the lines merge, and something else of the file does not: whole versions tell more than one text would
			hunks = []jjHunk{jjHunk(file.texts)}
		}
		text = jjWriteConflicts(hunks, jjPicked(labels, file.places), file.length)
	}
	var err error
	file.written.oid, err = self.writeText(text)
	return file, err
}

// Whether text still says what the versions of a conflict are, which no edit beside that settles.
func (self *jjConflictFile) describes(text string) bool {
	for line := range strings.Lines(text) {
		if slices.Contains(self.described, strings.TrimRight(line, "\r\n")) {
			return true
		}
	}
	return false
}

// The values of a conflict whose file now holds text: the same where it says what it said, each version with what was
// settled in it, or one value where no conflict is left.
func (self *jjTrees) readConflictFile(ctx context.Context, file *jjConflictFile, now jjValue) ([]jjValue, error) {
	if now.mode == 0 || !now.file() || file.places == nil {
		return []jjValue{now}, nil
	}
	text, err := self.readText(ctx, now.oid)
	if err != nil {
		return nil, err
	}
	hunks := jjReadConflicts(text, len(file.texts), file.length)
	if hunks == nil {
		return []jjValue{now}, nil
	}
	texts := make([]string, len(file.texts))
	for _, hunk := range hunks {
		for i := range texts {
			if len(hunk) == 1 {
				texts[i] += hunk[0]
			} else {
				texts[i] += hunk[i]
			}
		}
	}
	values := slices.Clone(file.values)
	for i, place := range file.places {
		held := &values[place]
		if texts[i] == file.texts[i] {
			continue
		}
		if held.mode == 0 {
			// something was written where one version has no file, which has one now
			held.mode = EvsGitModeFile
		}
		if held.oid, err = self.writeText(texts[i]); err != nil {
			return nil, err
		}
	}
	return values, nil
}

// The git tree a worktree holds for tree, and its files in conflict by path.
func (self *jjTrees) materialize(ctx context.Context, tree jjTree) (EvsGitOid, map[string]*jjConflictFile, error) {
	files := map[string]*jjConflictFile{}
	conflicts, err := self.conflicts(ctx, tree)
	if err != nil || len(conflicts) == 0 {
		return tree.terms[0], files, err
	}
	written := map[string]jjValue{}
	for path, values := range conflicts {
		file, err := self.conflictFile(ctx, values, tree.called(""))
		if err != nil {
			return EvsGitOid{}, nil, err
		}
		files[path], written[path] = file, file.written
	}
	oid, err := self.edit(ctx, tree.terms[0], written)
	return oid, files, err
}
