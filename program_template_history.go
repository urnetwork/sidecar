//go:build !ios_extension && !sidecar_http

// The recent history of a run's own repository, read object by object from the opened checkout and held to the ids the
// base commit fixes (DESIGN-COMPUTE §41.18, §41.19). A sweep looks there for a flag that was removed, and the eval suite
// for merged pull requests with tests. A commit's message and files are data: nothing in them is run or followed.
package sidecar

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The checkout cannot answer its repository's objects, so nothing is known of its history.
var errTemplateNoHistory = errors.New("the checkout has no history to read")

// One object of the checkout's repository by its hex id. The opened guest's TemplateObject, bound to its checkout.
type templateObjectReader func(ctx context.Context, oid string) (kind string, content []byte, err error)

// The object reader of an opened guest, nil where it answers no objects.
func templateObjectsOf(guest ProgramTemplateGuest, checkout ProgramTemplateCheckout) templateObjectReader {
	source, ok := guest.(interface {
		TemplateObject(ctx context.Context, checkout ProgramTemplateCheckout, oid string) (string, []byte, error)
	})
	if !ok {
		return nil
	}
	return func(ctx context.Context, oid string) (string, []byte, error) {
		return source.TemplateObject(ctx, checkout, oid)
	}
}

// One file a commit changed against its first parent. A text not there is false beside it.
type templateHistoryFile struct {
	path          string
	before, after string
	stood, stands bool
	// Whether what stands may be run.
	executable bool
}

// One commit on the branch's first-parent line, as a pull request's merge or squash leaves it.
type templateHistoryCommit struct {
	id     string
	parent string
	// The other parents, whose commits a merge brought.
	others  []string
	time    time.Time
	message string
	files   []templateHistoryFile
}

// The first-parent line from base back, newest first, each commit with its files, within the settings' bounds. Bytes that
// are not their id's are refused.
type templateHistory struct {
	read     templateObjectReader
	settings *ProgramSettings
	// Which merged changes may be an evaluation's tasks, nil for any (program_template_teach_library.go).
	only func(commit *templateHistoryCommit) bool
}

var _ EvsGitObjectSource = (*templateHistory)(nil)

// Reads one object, held to its id and the settings' bound.
func (self *templateHistory) ReadGitObject(ctx context.Context, oid EvsGitOid) (string, []byte, error) {
	if self.read == nil {
		return "", nil, errTemplateNoHistory
	}
	kind, content, err := self.read(ctx, oid.String())
	if err != nil {
		return "", nil, err
	}
	if self.settings.TemplateHistoryObjectMaxByteCount < len(content) || evsGitObjectOid(kind, content) != oid {
		return "", nil, fmt.Errorf("%w: object %s of the checkout", ErrEvsGitObjectInvalid, oid.String())
	}
	return kind, content, nil
}

// Whether the walk goes on after a commit it was shown.
type templateHistoryVisit func(commit *templateHistoryCommit) (bool, error)

// Walks the line to the first commit more than age older than base, all of it where age is zero. The clock is the
// repository's own, so one commit always reads the same. A base that is no commit's id has no history.
func (self *templateHistory) walk(ctx context.Context, base string, age time.Duration, visit templateHistoryVisit) error {
	if self.read == nil {
		return errTemplateNoHistory
	}
	next, since := base, time.Time{}
	for range self.settings.TemplateHistoryCommitMaxCount {
		oid, err := evsGitOidDecodeHex([]byte(next))
		if err != nil {
			return errTemplateNoHistory
		}
		commit, decoded, err := self.commit(ctx, oid)
		if err != nil {
			return err
		}
		if next == base && 0 < age {
			since = commit.time.Add(-age)
		}
		if commit.time.Before(since) {
			return nil
		}
		if err := self.changed(ctx, commit, decoded); err != nil {
			return err
		}
		more, err := visit(commit)
		if err != nil || !more || commit.parent == "" {
			return err
		}
		next = commit.parent
	}
	return nil
}

// One commit without its files.
func (self *templateHistory) commit(ctx context.Context, oid EvsGitOid) (*templateHistoryCommit, *EvsGitCommit, error) {
	kind, content, err := self.ReadGitObject(ctx, oid)
	if err != nil {
		return nil, nil, err
	}
	if kind != evsGitCommitKind {
		return nil, nil, ErrEvsGitObjectInvalid
	}
	decoded, err := EvsGitCommitDecode(content)
	if err != nil {
		return nil, nil, err
	}
	committer, err := EvsGitIdentDecode(decoded.Committer)
	if err != nil {
		return nil, nil, err
	}
	commit := &templateHistoryCommit{id: oid.String(), time: time.Unix(committer.TimeSeconds, 0), message: string(decoded.Message)}
	if len(decoded.ParentOids) != 0 {
		commit.parent = decoded.ParentOids[0].String()
		for _, other := range decoded.ParentOids[1:] {
			commit.others = append(commit.others, other.String())
		}
	}
	return commit, decoded, nil
}

// Fills in what a commit changed. A file past the settings' bound, a link, another repository's commit, which this one
// doesn't hold, and a directory are left out: none of them is a text a signal or a test is read from.
func (self *templateHistory) changed(ctx context.Context, commit *templateHistoryCommit, decoded *EvsGitCommit) error {
	var stood *EvsGitOid
	if len(decoded.ParentOids) != 0 {
		_, parent, err := self.commit(ctx, decoded.ParentOids[0])
		if err != nil {
			return err
		}
		stood = &parent.TreeOid
	}
	changes, err := evsGitNetChange(ctx, self, stood, decoded.TreeOid)
	if err != nil {
		return err
	}
	remaining := self.settings.TemplateHistoryCommitMaxByteCount
	text := func(mode uint32, oid EvsGitOid) (string, bool, error) {
		if mode == EvsGitModeSymlink || mode == EvsGitModeGitlink {
			return "", false, nil
		}
		kind, content, err := self.ReadGitObject(ctx, oid)
		if errors.Is(err, ErrEvsGitObjectInvalid) || err == nil && (kind != evsGitBlobKind || remaining < len(content)) {
			return "", false, nil
		}
		if err != nil {
			return "", false, err
		}
		remaining -= len(content)
		return string(content), true, nil
	}
	for _, change := range changes {
		file := templateHistoryFile{path: change.Path}
		if !templatePath(change.Path) {
			continue
		}
		if change.Stood == protocol.EvsEntryKind_EVS_ENTRY_FILE {
			if file.before, file.stood, err = text(change.StoodMode, change.StoodOid); err != nil {
				return err
			}
		}
		if change.Kind == protocol.EvsEntryKind_EVS_ENTRY_FILE {
			if file.after, file.stands, err = text(change.Mode, change.Oid); err != nil {
				return err
			}
			file.executable = file.stands && change.Mode == EvsGitModeExecutable
		}
		if file.stood || file.stands {
			commit.files = append(commit.files, file)
		}
	}
	return nil
}
