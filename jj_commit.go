//go:build !ios_extension && !sidecar_http

// A commit as jj has it (DESIGN-THIRD-PASS.md 52.4): git's, with what jj adds in headers past the committer, in stock
// jj's own form, so either reads the other's:
//
//	change-id            the change's id, 32 letters from z down to k, one for each hex digit. It stays through every
//	                     rewrite. A commit without one has an id made of its oid, as stock jj makes it
//	jj:trees             a conflict's trees: a side, then a base and a side for each more, parted by spaces
//	jj:conflict-labels   what each of those trees is called in a conflict's markers, one a line
//
// The git tree of a commit in conflict holds the first side's files, each tree under .jjconflict-side-N and
// .jjconflict-base-N, and a file saying what that is, so git keeps and carries every part.
//
// The root commit, which every history starts at, is no object: its oid is all zeros and its change id all z.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
)

const (
	jjTreesHeader  = "jj:trees"
	jjLabelsHeader = "jj:conflict-labels"
	jjReadmeName   = "JJ-CONFLICT-README"
	jjReadme       = `This commit was made by jj, https://jj-vcs.dev/.
The commit contains file conflicts, and therefore looks wrong when used with
plain Git or other tools that are unfamiliar with jj.

The .jjconflict-* directories represent the different inputs to the conflict.
For details, see
https://docs.jj-vcs.dev/latest/git-compatibility/#format-mapping-details

If you see this file in your working copy, it probably means that you used a
regular ` + "`git` command to check out a conflicted commit. Use `jj abandon`" + ` to
recover.
`
)

// A commit whose bytes the strict codec refuses, which nothing here writes again.
var errJjCommitUnreadable = errors.New("the commit does not read strictly, so it can't be rewritten")

// One commit.
type jjCommit struct {
	oid EvsGitOid
	// The root alone for a commit git gives none; none for the root.
	parents   []EvsGitOid
	tree      jjTree
	change    string
	author    []byte
	committer []byte
	message   string
}

// The root commit.
func jjRootCommit() *jjCommit {
	return &jjCommit{tree: jjTreeOf(EvsGitEmptyTreeOid), change: strings.Repeat("z", 2*threadJjChangeIdByteCount)}
}

// Whether oid is the root commit's.
func jjIsRoot(oid EvsGitOid) bool {
	return oid == EvsGitOid{}
}

// The description's first line, "" for none.
func (self *jjCommit) subject() string {
	subject, _, _ := strings.Cut(self.message, "\n")
	return subject
}

// A new change's id from 16 random bytes.
func jjNewChangeId(random io.Reader) (string, error) {
	id := make([]byte, threadJjChangeIdByteCount)
	if _, err := io.ReadFull(random, id); err != nil {
		return "", err
	}
	letters := make([]byte, 0, 2*len(id))
	for _, c := range id {
		letters = append(letters, 'z'-c>>4, 'z'-c&0xf)
	}
	return string(letters), nil
}

// The commit an object's bytes hold.
func jjDecodeCommit(oid EvsGitOid, content []byte) (*jjCommit, error) {
	commit := &jjCommit{oid: oid}
	commit.change, _ = threadJjChange(oid, content)
	held, err := EvsGitCommitDecode(content)
	if err != nil {
		// imported history the strict codec refuses: its tree and parents by git's rule, and its text to show
		tree, parents, err := EvsGitCommitGraph(content)
		if err != nil {
			return nil, err
		}
		_, message, _ := strings.Cut(string(content), "\n\n")
		commit.tree, commit.parents, commit.message = jjTreeOf(tree), parents, message
	} else {
		commit.tree, commit.parents = jjTreeOf(held.TreeOid), held.ParentOids
		commit.author, commit.committer, commit.message = held.Author, held.Committer, string(held.Message)
		trees, labels, encoding := "", []string(nil), ""
		for name, value := range jjHeaders(held.ExtraHeaders) {
			switch name {
			case jjTreesHeader:
				trees = value
			case jjLabelsHeader:
				labels = strings.Split(value, "\n")
			case "encoding":
				encoding = value
			}
		}
		if encoding != "" {
			commit.author = indexDecodeCharset(encoding, commit.author)
			commit.message = string(indexDecodeCharset(encoding, held.Message))
		}
		if trees != "" {
			terms := []EvsGitOid{}
			for _, hex := range strings.Fields(trees) {
				term, err := evsGitOidDecodeHex([]byte(hex))
				if err != nil {
					return nil, err
				}
				terms = append(terms, term)
			}
			if len(terms)%2 != 1 {
				return nil, fmt.Errorf("%w: %s names an even number of trees", ErrEvsGitObjectInvalid, jjTreesHeader)
			}
			commit.tree = jjTree{terms: terms}
			if len(labels) == len(terms) && 1 < len(terms) {
				commit.tree.labels = labels
			}
		}
	}
	if len(commit.parents) == 0 {
		commit.parents = []EvsGitOid{{}}
	}
	return commit, nil
}

// Each of a commit's extra headers by name, its lines joined by LF.
func jjHeaders(headers []byte) func(yield func(name string, value string) bool) {
	return func(yield func(name string, value string) bool) {
		name, value := "", ""
		for line := range bytes.Lines(headers) {
			text := strings.TrimSuffix(string(line), "\n")
			if rest, continued := strings.CutPrefix(text, " "); continued {
				value += "\n" + rest
				continue
			}
			if name != "" && !yield(name, value) {
				return
			}
			name, value, _ = strings.Cut(text, " ")
		}
		if name != "" {
			yield(name, value)
		}
	}
}

// Writes commit, answering it with its oid.
func (self *jjTrees) writeCommit(ctx context.Context, commit *jjCommit) (*jjCommit, error) {
	if commit.author == nil || commit.committer == nil {
		return nil, errJjCommitUnreadable
	}
	headers := bytes.Buffer{}
	tree := commit.tree.terms[0]
	if commit.tree.conflicted() {
		var err error
		if tree, err = self.conflictTree(ctx, commit.tree.terms); err != nil {
			return nil, err
		}
		if commit.tree.labels != nil {
			headers.WriteString(jjLabelsHeader + " " + strings.Join(commit.tree.labels, "\n ") + "\n")
		}
		names := make([]string, len(commit.tree.terms))
		for i, term := range commit.tree.terms {
			names[i] = term.String()
		}
		headers.WriteString(jjTreesHeader + " " + strings.Join(names, " ") + "\n")
	}
	headers.WriteString(threadJjChangeIdHeader + commit.change + "\n")
	parents := commit.parents
	if len(parents) == 1 && jjIsRoot(parents[0]) {
		parents = []EvsGitOid{}
	} else if slices.ContainsFunc(parents, jjIsRoot) {
		return nil, errors.New("git has no merge with the root commit as a parent")
	}
	oid, err := self.objects.WriteCommit(&EvsGitCommit{
		TreeOid: tree, ParentOids: parents, Author: commit.author, Committer: commit.committer, ExtraHeaders: headers.Bytes(), Message: []byte(commit.message),
	})
	if err != nil {
		return nil, err
	}
	written := *commit
	written.oid = oid
	return &written, nil
}

// The tree git holds for a conflict of terms: see the file header.
func (self *jjTrees) conflictTree(ctx context.Context, terms []EvsGitOid) (EvsGitOid, error) {
	readme, err := self.objects.WriteBlob(strings.NewReader(jjReadme), int64(len(jjReadme)))
	if err != nil {
		return EvsGitOid{}, err
	}
	tree := &EvsGitTree{Entries: []EvsGitTreeEntry{{Mode: EvsGitModeFile, Name: []byte(jjReadmeName), Oid: readme}}}
	for i, term := range terms {
		name := ".jjconflict-side-" + strconv.Itoa(i/2)
		if i%2 == 1 {
			name = ".jjconflict-base-" + strconv.Itoa(i/2)
		}
		tree.Entries = append(tree.Entries, EvsGitTreeEntry{Mode: EvsGitModeDirectory, Name: []byte(name), Oid: term})
	}
	entries, err := self.readTree(ctx, terms[0])
	if err != nil {
		return EvsGitOid{}, err
	}
	for _, entry := range entries {
		if name := string(entry.Name); name == jjReadmeName || strings.HasPrefix(name, ".jjconflict-") {
			continue
		}
		tree.Entries = append(tree.Entries, EvsGitTreeEntry{Mode: entry.CanonMode, Name: entry.Name, Oid: entry.Oid})
	}
	return self.objects.WriteTree(tree)
}
