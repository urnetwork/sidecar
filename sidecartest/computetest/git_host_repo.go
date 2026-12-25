//go:build !js

// FakeGitHost's repositories (git_host.go): bare ones on disk that the machine's own git reads and writes, one folder
// each, with what the forge keeps beside them. A test makes them as people do: AddRepository with its first files,
// Commit onto a branch, Tag, DeleteBranch and RenameRepository, each an account's act at the fake's clock, so the same
// calls make the same commits. A commit given by Commit is what its author had pushed: it is no request and no push in
// the log, and it starts CI and moves pull requests as a push does. A client's own pushes come in through
// git_host_git.go.
//
// A repository's gitLock is taken for every change of its refs, before the host's stateLock and never under it.

package computetest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// What an account may do on a repository (identifiers).
type FakeGitRole string

const (
	FakeGitRoleNone  FakeGitRole = ""
	FakeGitRoleRead  FakeGitRole = "read"
	FakeGitRoleWrite FakeGitRole = "write"
	FakeGitRoleAdmin FakeGitRole = "admin"
)

// A role's place, each holding what those before it do.
func (self FakeGitRole) rank() int {
	switch self {
	case FakeGitRoleRead:
		return 1
	case FakeGitRoleWrite:
		return 2
	case FakeGitRoleAdmin:
		return 3
	}
	return 0
}

// One repository (AddRepository).
type FakeGitRepositoryArgs struct {
	// Accounts added before it. Required.
	Owner string
	Name  string
	// Seen by its collaborators alone; a stranger is told it isn't there.
	Private     bool
	Description string
	// Empty takes "main".
	DefaultBranch string
	// Beside the owner's admin and an organization's owners'.
	Collaborators map[string]FakeGitRole
	// The first commit's files by path; nil leaves the repository empty.
	Files map[string]string
	// The first commit's modes other than 100644: 100755, 120000 for a link whose content is its target.
	Modes map[string]string
	// The first commit's message, "Initial commit" where empty.
	Message string
	// The licence its page names, an SPDX id; empty names none.
	License string
	Stars   int
	// Takes no writes.
	Archived bool
	// Takes no pull requests, as a host that has none.
	PullsDisabled bool
	// The ways a pull request may be merged; nil takes merge, squash and rebase.
	MergeMethods []FakeGitMergeMethod
	// Deletes a merged pull request's branch.
	DeleteBranchOnMerge bool
	// When its page says it was made; zero takes the clock.
	CreatedAt time.Time
	// SHA-256 object names, 64 digits, in place of SHA-1's 40.
	Sha256 bool
}

// One commit made as its author pushed it (Commit).
type FakeGitCommitArgs struct {
	Repository string
	// Empty takes the default branch. A branch that isn't there is made from From.
	Branch string
	// Where a new branch starts: a branch, a tag or a commit; empty takes the default branch.
	From string
	// Starts a new branch from nothing, with no history in common with any other, as a site's pages have one.
	Orphan bool
	// An account. Empty takes the repository's owner, or for an organization its first owner.
	Author string
	// Another committer's account; empty takes the author.
	Committer string
	Message   string
	// Files written, by path, files' modes other than 100644, and paths removed.
	Files   map[string]string
	Modes   map[string]string
	Removes []string
	// The commit's own time; zero takes the clock.
	At time.Time
}

// One commit as the host holds it.
type FakeGitCommit struct {
	Id          string
	Tree        string
	Parents     []string
	Message     string
	AuthorName  string
	AuthorEmail string
	AuthoredAt  time.Time
	// The committer's.
	CommitterName  string
	CommitterEmail string
	CommittedAt    time.Time
}

type fakeGitRepository struct {
	id      int64
	dir     string
	gitLock sync.Mutex

	// guarded by the host's stateLock
	args        FakeGitRepositoryArgs
	owner       string
	name        string
	createdAt   time.Time
	pushedAt    time.Time
	pulls       []*fakeGitPull
	protections map[string]*FakeGitProtection
	statuses    map[string][]*FakeGitStatus
	runs        []*fakeGitCiRun
	checks      []*fakeGitCheck
	// archives served in place of a commit's own
	substitutions map[string]*FakeGitSubstitution
	pullCount     int
}

func (self *fakeGitRepository) fullNameWithLock() string {
	return self.owner + "/" + self.name
}

// Its full name, read under the host's lock.
func (self *FakeGitHost) fullNameOf(repository *fakeGitRepository) string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return repository.fullNameWithLock()
}

// The repository by full name, or an error naming what isn't there.
func (self *FakeGitHost) repositoryOf(fullName string) (*fakeGitRepository, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	owner, name, _ := strings.Cut(fullName, "/")
	repository := self.repositories[fakeGitRepositoryKey(owner, name)]
	if repository == nil {
		return nil, fmt.Errorf("%w: no repository %q here", ErrFakeGitArgs, fullName)
	}
	return repository, nil
}

// Runs git on the repository and answers what it printed; an error carries what it said.
func (self *FakeGitHost) git(ctx context.Context, repository *fakeGitRepository, stdin []byte, args ...string) ([]byte, error) {
	return self.gitWithEnv(ctx, repository, nil, stdin, args...)
}

func (self *FakeGitHost) gitWithEnv(ctx context.Context, repository *fakeGitRepository, env []string, stdin []byte, args ...string) ([]byte, error) {
	command := self.command(ctx, repository.dir, env, args...)
	command.Stdin = bytes.NewReader(stdin)
	out, said := &bytes.Buffer{}, &bytes.Buffer{}
	command.Stdout, command.Stderr = out, said
	if err := command.Run(); err != nil {
		return out.Bytes(), fmt.Errorf("%w %s: %w: %s", ErrFakeGitProgram, args[0], err, bytes.TrimSpace(said.Bytes()))
	}
	return out.Bytes(), nil
}

// Whether git ended with status 1: no, for a question it answers so.
func fakeGitSaidNo(err error) bool {
	var exit *exec.ExitError
	return errors.As(err, &exit) && exit.ExitCode() == 1
}

// One line git printed.
func (self *FakeGitHost) gitLine(ctx context.Context, repository *fakeGitRepository, args ...string) (string, error) {
	out, err := self.git(ctx, repository, nil, args...)
	return strings.TrimSpace(string(out)), err
}

// The commit a name says, "" where it says none: a branch, then a tag, then a commit id, whole or its first digits.
func (self *FakeGitHost) resolve(ctx context.Context, repository *fakeGitRepository, ref string) string {
	if ref == "" {
		ref = "HEAD"
	}
	names := []string{"refs/heads/" + ref, "refs/tags/" + ref}
	switch {
	case ref == "HEAD" || strings.HasPrefix(ref, "refs/") || fakeGitObjectName(ref):
		names = []string{ref}
	case fakeGitHexLike(ref):
		names = append(names, ref)
	case strings.HasPrefix(ref, "heads/") || strings.HasPrefix(ref, "tags/"):
		names = append(names, "refs/"+ref)
	}
	for _, name := range names {
		if commit, err := self.gitLine(ctx, repository, "rev-parse", "--verify", "--quiet", "--end-of-options", name+"^{commit}"); err == nil && commit != "" {
			return commit
		}
	}
	return ""
}

// As resolve, for a caller of the test's: an error where the name says none, or where ctx ended before git could say.
func (self *FakeGitHost) named(ctx context.Context, repository *fakeGitRepository, ref string) (string, error) {
	commit := self.resolve(ctx, repository, ref)
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if commit == "" {
		return "", fmt.Errorf("%w: no %q in %s", ErrFakeGitArgs, ref, self.fullNameOf(repository))
	}
	return commit, nil
}

func fakeGitHexLike(name string) bool {
	return 4 <= len(name) && len(name) <= 64 && strings.IndexFunc(name, func(r rune) bool {
		return !('0' <= r && r <= '9' || 'a' <= r && r <= 'f')
	}) < 0
}

// Adds a repository with its first commit, which starts no CI.
func (self *FakeGitHost) AddRepository(ctx context.Context, args *FakeGitRepositoryArgs) error {
	if args == nil || !fakeGitNameValid(args.Name) {
		return fmt.Errorf("%w: a repository's name", ErrFakeGitArgs)
	}
	copied := *args
	copied.Collaborators = maps.Clone(args.Collaborators)
	copied.Files, copied.Modes = nil, nil
	if copied.DefaultBranch == "" {
		copied.DefaultBranch = "main"
	}
	copied.MergeMethods = slices.Clone(args.MergeMethods)
	if copied.MergeMethods == nil {
		copied.MergeMethods = []FakeGitMergeMethod{FakeGitMergeCommit, FakeGitMergeSquash, FakeGitMergeRebase}
	}
	now := self.now()
	repository := &fakeGitRepository{
		args:          copied,
		name:          copied.Name,
		createdAt:     copied.CreatedAt,
		pushedAt:      now,
		protections:   map[string]*FakeGitProtection{},
		statuses:      map[string][]*FakeGitStatus{},
		substitutions: map[string]*FakeGitSubstitution{},
		pullCount:     self.settings.FirstPullNumber - 1,
	}
	if repository.createdAt.IsZero() {
		repository.createdAt = now
	}
	key := fakeGitRepositoryKey(copied.Owner, copied.Name)
	if err := func() error {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		owner := self.accountWithLock(copied.Owner)
		if owner == nil {
			return fmt.Errorf("%w: no account %q for a repository", ErrFakeGitArgs, copied.Owner)
		}
		for login := range copied.Collaborators {
			if self.accountWithLock(login) == nil {
				return fmt.Errorf("%w: no account %q for a collaborator", ErrFakeGitArgs, login)
			}
		}
		if self.repositories[key] != nil {
			return fmt.Errorf("%w: a second repository %s", ErrFakeGitArgs, key)
		}
		repository.owner = owner.args.Login
		repository.id = self.nextIdWithLock()
		repository.dir = filepath.Join(self.dir, fmt.Sprintf("repository-%d.git", repository.id))
		return nil
	}(); err != nil {
		return err
	}
	format := "sha1"
	if copied.Sha256 {
		format = "sha256"
	}
	if err := os.MkdirAll(repository.dir, 0o700); err != nil {
		return err
	}
	if _, err := self.git(ctx, repository, nil, "init", "--quiet", "--bare", "--template=", "--object-format="+format, "--initial-branch="+copied.DefaultBranch, "."); err != nil {
		return err
	}
	for _, setting := range [][2]string{
		{"core.hooksPath", os.DevNull},
		{"gc.auto", "0"},
		{"maintenance.auto", "false"},
		// what the forges let a fetch ask for
		{"uploadpack.allowFilter", "true"},
		{"uploadpack.allowAnySHA1InWant", "true"},
		{"receive.hideRefs", "refs/pull"},
		{"receive.advertiseAtomic", "true"},
	} {
		if _, err := self.git(ctx, repository, nil, "config", setting[0], setting[1]); err != nil {
			return err
		}
	}
	if err := func() error {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.repositories[key] != nil {
			return fmt.Errorf("%w: a second repository %s", ErrFakeGitArgs, key)
		}
		self.repositories[key] = repository
		delete(self.renamed, key)
		return nil
	}(); err != nil {
		return err
	}
	if args.Files == nil {
		return nil
	}
	message := copied.Message
	if message == "" {
		message = "Initial commit"
	}
	_, err := self.Commit(fakeGitHistory(ctx), &FakeGitCommitArgs{
		Repository: repository.owner + "/" + repository.name, Branch: copied.DefaultBranch,
		Message: message, Files: args.Files, Modes: args.Modes, At: copied.CreatedAt,
	})
	return err
}

// Changes what a repository's page and rules say: its stars, whether it is archived, private or takes pull requests.
// Its name, owner and default branch stay; RenameRepository changes the first.
func (self *FakeGitHost) ChangeRepository(fullName string, change func(args *FakeGitRepositoryArgs)) error {
	repository, err := self.repositoryOf(fullName)
	if err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	changed := repository.args
	changed.Collaborators = maps.Clone(repository.args.Collaborators)
	change(&changed)
	changed.Owner, changed.Name, changed.DefaultBranch = repository.args.Owner, repository.args.Name, repository.args.DefaultBranch
	repository.args = changed
	return nil
}

// Gives the repository another name, or another owner's: its old address answers with where it went.
func (self *FakeGitHost) RenameRepository(fullName string, newFullName string) error {
	repository, err := self.repositoryOf(fullName)
	if err != nil {
		return err
	}
	owner, name, _ := strings.Cut(newFullName, "/")
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	account := self.accountWithLock(owner)
	key := fakeGitRepositoryKey(owner, name)
	if account == nil || !fakeGitNameValid(name) || self.repositories[key] != nil {
		return fmt.Errorf("%w: no place for %q", ErrFakeGitArgs, newFullName)
	}
	old := fakeGitRepositoryKey(repository.owner, repository.name)
	delete(self.repositories, old)
	for from, to := range self.renamed {
		if to == old {
			self.renamed[from] = key
		}
	}
	delete(self.renamed, key)
	self.renamed[old] = key
	repository.owner, repository.name = account.args.Login, name
	self.repositories[key] = repository
	return nil
}

// The account a seeded commit is by where the test names none.
func (self *FakeGitHost) defaultAuthorWithLock(repository *fakeGitRepository) string {
	if owner := self.accountWithLock(repository.owner); owner != nil && owner.args.Organization && 0 < len(owner.args.Owners) {
		return owner.args.Owners[0]
	}
	return repository.owner
}

// Who a commit is by, as git writes it: name, address and time.
func fakeGitSignature(account *fakeGitAccount, at time.Time) string {
	return fmt.Sprintf("%s <%s> %d +0000", account.args.Name, account.args.Email, at.Unix())
}

// A path as fast-import reads one quoted.
func fakeGitQuotePath(name string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(name) + `"`
}

// Makes one commit on a branch as its author pushed it and answers its id. Nothing in it is checked against a branch's
// protection: it is history the test gives, not a client's push.
func (self *FakeGitHost) Commit(ctx context.Context, args *FakeGitCommitArgs) (string, error) {
	if args == nil {
		return "", fmt.Errorf("%w: a commit", ErrFakeGitArgs)
	}
	repository, err := self.repositoryOf(args.Repository)
	if err != nil {
		return "", err
	}
	at := args.At
	if at.IsZero() {
		at = self.now()
	}
	branch := args.Branch
	var author, committer *fakeGitAccount
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if branch == "" {
			branch = repository.args.DefaultBranch
		}
		login := args.Author
		if login == "" {
			login = self.defaultAuthorWithLock(repository)
		}
		author, committer = self.accountWithLock(login), self.accountWithLock(login)
		if args.Committer != "" {
			committer = self.accountWithLock(args.Committer)
		}
	}()
	if author == nil || committer == nil {
		return "", fmt.Errorf("%w: a commit by no account here", ErrFakeGitArgs)
	}
	repository.gitLock.Lock()
	defer repository.gitLock.Unlock()
	ref := "refs/heads/" + branch
	old := self.resolve(ctx, repository, ref)
	parent := old
	if args.Orphan && (old != "" || args.From != "") {
		return "", fmt.Errorf("%w: %s starts from nothing and from something", ErrFakeGitArgs, branch)
	}
	if parent == "" && !args.Orphan {
		from := args.From
		if parent = self.resolve(ctx, repository, from); parent == "" && from != "" {
			return "", fmt.Errorf("%w: no %q to start %s from", ErrFakeGitArgs, from, branch)
		}
	}
	commit, err := self.writeCommit(ctx, repository, parent, &fakeGitCommitWrite{
		author: fakeGitSignature(author, at), committer: fakeGitSignature(committer, at), message: args.Message,
		files: args.Files, modes: args.Modes, removes: args.Removes,
	})
	if err != nil {
		return "", err
	}
	return commit, self.moveRefsWithLock(ctx, repository, committer.args.Login, []*fakeGitRefMove{{ref: ref, old: old, new: commit}})
}

// A commit's own parts.
type fakeGitCommitWrite struct {
	author    string
	committer string
	message   string
	files     map[string]string
	modes     map[string]string
	removes   []string
}

// Writes a commit on parent, none where empty, that no ref holds yet.
func (self *FakeGitHost) writeCommit(ctx context.Context, repository *fakeGitRepository, parent string, write *fakeGitCommitWrite) (string, error) {
	// fast-import writes a ref, so the commit is made on one of its own and taken off again
	ref := "refs/computetest/" + self.drawName("commit")
	stream := &bytes.Buffer{}
	fmt.Fprintf(stream, "commit %s\nauthor %s\ncommitter %s\ndata %d\n%s\n", ref, write.author, write.committer, len(write.message), write.message)
	if parent != "" {
		fmt.Fprintf(stream, "from %s\n", parent)
	}
	for _, name := range write.removes {
		fmt.Fprintf(stream, "D %s\n", fakeGitQuotePath(name))
	}
	for _, name := range slices.Sorted(maps.Keys(write.files)) {
		mode := write.modes[name]
		if mode == "" {
			mode = "100644"
		}
		fmt.Fprintf(stream, "M %s inline %s\ndata %d\n%s\n", mode, fakeGitQuotePath(name), len(write.files[name]), write.files[name])
	}
	stream.WriteString("done\n")
	if _, err := self.git(ctx, repository, stream.Bytes(), "fast-import", "--quiet", "--done", "--date-format=raw"); err != nil {
		return "", err
	}
	commit, err := self.gitLine(ctx, repository, "rev-parse", "--verify", ref)
	if err != nil {
		return "", err
	}
	_, err = self.git(ctx, repository, nil, "update-ref", "-d", ref)
	return commit, err
}

// Tags a commit, or a branch's tip; a message makes the tag an annotated one.
func (self *FakeGitHost) Tag(ctx context.Context, fullName string, tag string, at string, message string) error {
	repository, err := self.repositoryOf(fullName)
	if err != nil {
		return err
	}
	repository.gitLock.Lock()
	defer repository.gitLock.Unlock()
	commit, err := self.named(ctx, repository, at)
	if err != nil {
		return err
	}
	args := []string{"tag", tag, commit}
	env := []string{}
	if message != "" {
		login := func() string {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			return self.defaultAuthorWithLock(repository)
		}()
		env = self.committerEnv(login, self.now())
		args = []string{"tag", "--annotate", "--message=" + message, tag, commit}
	}
	_, err = self.gitWithEnv(ctx, repository, env, nil, args...)
	return err
}

// git's committer and author environment for login at a time.
func (self *FakeGitHost) committerEnv(login string, at time.Time) []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	account := self.accountWithLock(login)
	if account == nil {
		return nil
	}
	date := fmt.Sprintf("%d +0000", at.Unix())
	return []string{
		"GIT_AUTHOR_NAME=" + account.args.Name, "GIT_AUTHOR_EMAIL=" + account.args.Email, "GIT_AUTHOR_DATE=" + date,
		"GIT_COMMITTER_NAME=" + account.args.Name, "GIT_COMMITTER_EMAIL=" + account.args.Email, "GIT_COMMITTER_DATE=" + date,
	}
}

// Deletes a branch at the host's site, as login.
func (self *FakeGitHost) DeleteBranch(ctx context.Context, fullName string, branch string, login string) error {
	repository, err := self.repositoryOf(fullName)
	if err != nil {
		return err
	}
	person, err := self.person(login)
	if err != nil {
		return err
	}
	repository.gitLock.Lock()
	defer repository.gitLock.Unlock()
	ref := "refs/heads/" + branch
	old := self.resolve(ctx, repository, ref)
	if old == "" {
		return fakeGitRefuse(http.StatusUnprocessableEntity, "Reference does not exist")
	}
	move := &fakeGitRefMove{ref: ref, old: old}
	if refusal := self.judgeMove(ctx, repository, person, move); refusal != "" {
		return fakeGitRefuse(http.StatusUnprocessableEntity, "%s", refusal)
	}
	return self.moveRefsWithLock(ctx, repository, person.login, []*fakeGitRefMove{move})
}

// One ref moved: made where old is empty, deleted where new is.
type fakeGitRefMove struct {
	ref string
	old string
	new string
	// set as it is judged
	forced  bool
	commits []string
}

// Moves the refs at once, each from what it is said to hold, then does what a forge does after a push: pull requests
// follow their branches and close with them, and CI starts. The caller holds gitLock and has judged each.
func (self *FakeGitHost) moveRefsWithLock(ctx context.Context, repository *fakeGitRepository, login string, moves []*fakeGitRefMove) error {
	if len(moves) == 0 {
		return nil
	}
	// a caller that leaves gets the whole move or none of it
	ctx = context.WithoutCancel(ctx)
	input := &bytes.Buffer{}
	for _, move := range moves {
		switch {
		case move.new == "":
			fmt.Fprintf(input, "delete %s %s\n", move.ref, move.old)
		case move.old == "":
			fmt.Fprintf(input, "create %s %s\n", move.ref, move.new)
		default:
			fmt.Fprintf(input, "update %s %s %s\n", move.ref, move.new, move.old)
		}
	}
	if _, err := self.git(ctx, repository, input.Bytes(), "update-ref", "--stdin"); err != nil {
		return err
	}
	now := self.now()
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		repository.pushedAt = now
	}()
	for _, move := range moves {
		branch, ok := strings.CutPrefix(move.ref, "refs/heads/")
		if !ok {
			continue
		}
		if err := self.followBranchWithLock(ctx, repository, login, branch, move); err != nil {
			return err
		}
		if move.new != "" {
			if err := self.startCi(ctx, repository, &fakeGitCiTrigger{event: FakeGitCiPush, branch: branch, commit: move.new, before: move.old}); err != nil {
				return err
			}
		}
	}
	return nil
}

// The branches and the commit each holds.
func (self *FakeGitHost) Branches(ctx context.Context, fullName string) (map[string]string, error) {
	repository, err := self.repositoryOf(fullName)
	if err != nil {
		return nil, err
	}
	return self.refs(ctx, repository, "refs/heads/")
}

// The refs under prefix by the rest of their name, a tag's by the commit it reaches.
func (self *FakeGitHost) refs(ctx context.Context, repository *fakeGitRepository, prefix string) (map[string]string, error) {
	out, err := self.git(ctx, repository, nil, "for-each-ref", "--format=%(refname)%00%(objectname)%00%(*objectname)", prefix)
	if err != nil {
		return nil, err
	}
	refs := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		fields := strings.Split(line, "\x00")
		if len(fields) != 3 {
			continue
		}
		commit := fields[1]
		if fields[2] != "" {
			commit = fields[2]
		}
		refs[strings.TrimPrefix(fields[0], prefix)] = commit
	}
	return refs, nil
}

// The commit a branch, a tag or a commit's name says; ErrFakeGitArgs where it says none.
func (self *FakeGitHost) Head(ctx context.Context, fullName string, ref string) (string, error) {
	repository, err := self.repositoryOf(fullName)
	if err != nil {
		return "", err
	}
	return self.named(ctx, repository, ref)
}

// The files at ref by path.
func (self *FakeGitHost) Files(ctx context.Context, fullName string, ref string) (map[string]string, error) {
	repository, err := self.repositoryOf(fullName)
	if err != nil {
		return nil, err
	}
	commit, err := self.named(ctx, repository, ref)
	if err != nil {
		return nil, err
	}
	entries, err := self.tree(ctx, repository, commit, true)
	if err != nil {
		return nil, err
	}
	entries = slices.DeleteFunc(entries, func(entry *fakeGitTreeEntry) bool { return entry.kind != "blob" })
	asked := &strings.Builder{}
	for _, entry := range entries {
		asked.WriteString(entry.object + "\n")
	}
	bodies, err := self.git(ctx, repository, []byte(asked.String()), "cat-file", "--batch")
	if err != nil {
		return nil, err
	}
	files := map[string]string{}
	for _, entry := range entries {
		// "<object> blob <size>\n<body>\n"
		_, rest, ok := bytes.Cut(bodies, []byte("\n"))
		if !ok || int64(len(rest)) <= entry.byteCount {
			return nil, fmt.Errorf("%w cat-file: a short answer for %s", ErrFakeGitProgram, entry.path)
		}
		files[entry.path] = string(rest[:entry.byteCount])
		bodies = rest[entry.byteCount+1:]
	}
	return files, nil
}

// One entry of a tree.
type fakeGitTreeEntry struct {
	path      string
	mode      string
	kind      string
	object    string
	byteCount int64
}

// A tree's entries, those of the folders in it too where recursive.
func (self *FakeGitHost) tree(ctx context.Context, repository *fakeGitRepository, treeish string, recursive bool) ([]*fakeGitTreeEntry, error) {
	args := []string{"ls-tree", "-z", "-l", "--full-tree"}
	if recursive {
		args = append(args, "-r", "-t")
	}
	out, err := self.git(ctx, repository, nil, append(args, treeish)...)
	if err != nil {
		return nil, err
	}
	entries := []*fakeGitTreeEntry{}
	for _, line := range strings.Split(string(out), "\x00") {
		head, name, ok := strings.Cut(line, "\t")
		fields := strings.Fields(head)
		if !ok || len(fields) != 4 {
			continue
		}
		byteCount, _ := strconv.ParseInt(fields[3], 10, 64)
		entries = append(entries, &fakeGitTreeEntry{path: name, mode: fields[0], kind: fields[1], object: fields[2], byteCount: byteCount})
	}
	return entries, nil
}

// The commits ref reaches, newest first, at most count of them; 0 for all.
func (self *FakeGitHost) Log(ctx context.Context, fullName string, ref string, count int) ([]*FakeGitCommit, error) {
	repository, err := self.repositoryOf(fullName)
	if err != nil {
		return nil, err
	}
	commit, err := self.named(ctx, repository, ref)
	if err != nil {
		return nil, err
	}
	return self.commits(ctx, repository, count, commit)
}

// The commits a revision range names, newest first, at most count of them; 0 for all.
func (self *FakeGitHost) commits(ctx context.Context, repository *fakeGitRepository, count int, revisions ...string) ([]*FakeGitCommit, error) {
	args := []string{"log", "-z", "--topo-order", "--no-show-signature", "--format=%H%x01%T%x01%P%x01%an%x01%ae%x01%at%x01%cn%x01%ce%x01%ct%x01%B"}
	if 0 < count {
		args = append(args, "--max-count="+strconv.Itoa(count))
	}
	out, err := self.git(ctx, repository, nil, append(append(args, revisions...), "--")...)
	if err != nil {
		return nil, err
	}
	commits := []*FakeGitCommit{}
	for _, record := range strings.Split(string(out), "\x00") {
		fields := strings.SplitN(record, "\x01", 10)
		if len(fields) != 10 {
			continue
		}
		authoredAt, _ := strconv.ParseInt(fields[5], 10, 64)
		committedAt, _ := strconv.ParseInt(fields[8], 10, 64)
		commits = append(commits, &FakeGitCommit{
			Id: fields[0], Tree: fields[1], Parents: strings.Fields(fields[2]), Message: strings.TrimRight(fields[9], "\n"),
			AuthorName: fields[3], AuthorEmail: fields[4], AuthoredAt: time.Unix(authoredAt, 0).UTC(),
			CommitterName: fields[6], CommitterEmail: fields[7], CommittedAt: time.Unix(committedAt, 0).UTC(),
		})
	}
	return commits, nil
}

// Whether commit is one of ref's history.
func (self *FakeGitHost) reaches(ctx context.Context, repository *fakeGitRepository, ref string, commit string) (bool, error) {
	_, err := self.git(ctx, repository, nil, "merge-base", "--is-ancestor", commit, ref)
	if fakeGitSaidNo(err) {
		return false, nil
	}
	return err == nil, err
}

// The commit two histories meet at, "" where they never do.
func (self *FakeGitHost) mergeBase(ctx context.Context, repository *fakeGitRepository, a string, b string) (string, error) {
	base, err := self.gitLine(ctx, repository, "merge-base", a, b)
	if fakeGitSaidNo(err) {
		return "", nil
	}
	return base, err
}

// One file a change touches.
type fakeGitFileChange struct {
	path string
	// the path it had, for a rename
	previous  string
	status    string
	additions int
	deletions int
	patch     string
	object    string
}

// What changed between two trees, renames found.
func (self *FakeGitHost) changes(ctx context.Context, repository *fakeGitRepository, from string, to string) ([]*fakeGitFileChange, error) {
	raw, err := self.git(ctx, repository, nil, "diff", "--no-ext-diff", "--no-textconv", "-M", "-z", "--raw", "--no-abbrev", from, to, "--")
	if err != nil {
		return nil, err
	}
	changes := []*fakeGitFileChange{}
	// ":<mode> <mode> <object> <object> <status>", its path, and for a rename the path it took
	fields := strings.Split(strings.TrimSuffix(string(raw), "\x00"), "\x00")
	for i := 0; i+1 < len(fields); i += 2 {
		head := strings.Fields(fields[i])
		if len(head) != 5 {
			return nil, fmt.Errorf("%w diff: %q", ErrFakeGitProgram, fields[i])
		}
		change := &fakeGitFileChange{path: fields[i+1], object: head[3]}
		switch head[4][0] {
		case 'A':
			change.status = "added"
		case 'D':
			change.status, change.object = "removed", head[2]
		case 'R', 'C':
			if len(fields) <= i+2 {
				return nil, fmt.Errorf("%w diff: a rename with one name", ErrFakeGitProgram)
			}
			change.status, change.previous, change.path = "renamed", fields[i+1], fields[i+2]
			i += 1
		default:
			change.status = "modified"
		}
		changes = append(changes, change)
	}
	if len(changes) == 0 {
		return changes, nil
	}
	patches, err := self.git(ctx, repository, nil, "diff", "--no-ext-diff", "--no-textconv", "-M", "--no-color", from, to, "--")
	if err != nil {
		return nil, err
	}
	// git writes the patches in the names' order, each from a line that starts "diff --git "
	parts := strings.Split("\n"+string(patches), "\ndiff --git ")[1:]
	if len(parts) != len(changes) {
		return nil, fmt.Errorf("%w: %d patches for %d files", ErrFakeGitProgram, len(parts), len(changes))
	}
	for i, change := range changes {
		_, hunks, ok := strings.Cut(parts[i], "\n@@ ")
		if ok {
			change.patch = "@@ " + strings.TrimSuffix(hunks, "\n")
			for _, line := range strings.Split(change.patch, "\n") {
				switch {
				case strings.HasPrefix(line, "+"):
					change.additions += 1
				case strings.HasPrefix(line, "-"):
					change.deletions += 1
				}
			}
		}
	}
	return changes, nil
}

// What an account may do on a repository: its owner's and an organization's owners' all, a collaborator's role, and
// reading for anyone where it is public.
func (self *FakeGitHost) roleWithLock(repository *fakeGitRepository, principal *fakeGitPrincipal) FakeGitRole {
	role := FakeGitRoleRead
	if repository.args.Private {
		role = FakeGitRoleNone
	}
	if principal == nil {
		return role
	}
	fullName := repository.fullNameWithLock()
	if principal.repositories != nil && !slices.ContainsFunc(principal.repositories, func(name string) bool {
		return strings.EqualFold(name, fullName)
	}) {
		return role
	}
	granted := FakeGitRoleNone
	for login, collaborator := range repository.args.Collaborators {
		if strings.EqualFold(login, principal.login) {
			granted = collaborator
		}
	}
	if owner := self.accountWithLock(repository.owner); strings.EqualFold(repository.owner, principal.login) ||
		owner != nil && slices.ContainsFunc(owner.args.Owners, func(login string) bool { return strings.EqualFold(login, principal.login) }) {
		granted = FakeGitRoleAdmin
	}
	if role.rank() < granted.rank() {
		role = granted
	}
	return role
}

// What a call needs of its repository: a role, and one of the scopes that let a token use it.
type fakeGitNeed struct {
	role FakeGitRole
	// a fine-grained permission, "pull_requests:write"; write grants read
	permission string
}

// Whether scopes hold the permission: by itself or its write, or by the classic scope that covers it.
func fakeGitScopesGrant(scopes []string, permission string, private bool) bool {
	if scopes == nil {
		return true
	}
	area, level, _ := strings.Cut(permission, ":")
	for _, scope := range scopes {
		switch {
		// any permission reads what a repository's page says
		case scope == permission || scope == area+":write" || area == "metadata" && scope != "":
			return true
		case area == "workflows":
			if scope == "workflow" {
				return true
			}
		case scope == "repo":
			return true
		case scope == "public_repo" && !private:
			return true
		case scope == "repo:status" && area == "statuses":
			return true
		case level == "read" && !private:
			return true
		}
	}
	return level == "read" && !private
}

// The repository a call names, once the caller may do what need says there; nil once it was refused. A repository the
// caller can't see answers as one that isn't there.
func (self *fakeGitCall) access(need fakeGitNeed) *fakeGitRepository {
	owner, name := self.r.PathValue("owner"), self.r.PathValue("repo")
	key := fakeGitRepositoryKey(owner, name)
	repository, movedTo, refusal := func() (*fakeGitRepository, string, *FakeGitRefusal) {
		self.host.stateLock.Lock()
		defer self.host.stateLock.Unlock()
		repository := self.host.repositories[key]
		if repository == nil {
			if moved := self.host.repositories[self.host.renamed[key]]; moved != nil && FakeGitRoleRead.rank() <= self.host.roleWithLock(moved, self.principal).rank() {
				return nil, moved.fullNameWithLock(), nil
			}
			return nil, "", fakeGitRefuse(http.StatusNotFound, "Not Found")
		}
		return repository, "", self.host.permitWithLock(repository, self.principal, need)
	}()
	if movedTo != "" {
		self.moved(owner+"/"+name, movedTo)
		return nil
	}
	if refusal != nil {
		self.refuse(refusal)
		return nil
	}
	self.repository = repository
	return repository
}

// Nil where the caller may, or the host's refusal.
func (self *FakeGitHost) permitWithLock(repository *fakeGitRepository, principal *fakeGitPrincipal, need fakeGitNeed) *FakeGitRefusal {
	role := self.roleWithLock(repository, principal)
	if role == FakeGitRoleNone {
		return fakeGitRefuse(http.StatusNotFound, "Not Found")
	}
	private := repository.args.Private
	if principal != nil && private && !fakeGitScopesGrant(principal.scopes, "contents:read", true) && !fakeGitScopesGrant(principal.scopes, need.permission, true) {
		return fakeGitRefuse(http.StatusNotFound, "Not Found")
	}
	writes := strings.HasSuffix(need.permission, ":write")
	if principal == nil && (writes || FakeGitRoleRead.rank() < need.role.rank()) {
		return fakeGitRefuse(http.StatusUnauthorized, "Requires authentication")
	}
	if role.rank() < need.role.rank() {
		if need.role == FakeGitRoleAdmin {
			return fakeGitRefuse(http.StatusForbidden, "Must have admin rights to Repository.")
		}
		return fakeGitRefuse(http.StatusForbidden, "Must have push access to repository")
	}
	if principal != nil && need.permission != "" && !fakeGitScopesGrant(principal.scopes, need.permission, private) {
		return fakeGitRefuse(http.StatusForbidden, "Resource not accessible by personal access token")
	}
	if writes && repository.args.Archived {
		return fakeGitRefuse(http.StatusForbidden, "Repository was archived so is read-only.")
	}
	return nil
}

// Archives of one commit served from other files (ServeOtherBytes).
type FakeGitSubstitution struct {
	host   *FakeGitHost
	commit string
	// guarded by the host's stateLock
	served []int
}

// How many archives went out changed.
func (self *FakeGitSubstitution) ServedCount() int {
	self.host.stateLock.Lock()
	defer self.host.stateLock.Unlock()
	return len(self.served)
}

// From now on commit's archives hold its files with these written over them, under the commit's own name: a host whose
// bytes no longer match what was pinned. Git's own fetches and the API stay true. Nil files end it.
func (self *FakeGitHost) ServeOtherBytes(ctx context.Context, fullName string, commit string, files map[string]string) (*FakeGitSubstitution, error) {
	repository, err := self.repositoryOf(fullName)
	if err != nil {
		return nil, err
	}
	if commit, err = self.named(ctx, repository, commit); err != nil {
		return nil, err
	}
	if files == nil {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		delete(repository.substitutions, commit)
		return nil, nil
	}
	repository.gitLock.Lock()
	defer repository.gitLock.Unlock()
	commits, err := self.commits(ctx, repository, 1, commit)
	if err != nil || len(commits) != 1 {
		return nil, errors.Join(ErrFakeGitArgs, err)
	}
	signature := fmt.Sprintf("%s <%s> %d +0000", commits[0].AuthorName, commits[0].AuthorEmail, commits[0].AuthoredAt.Unix())
	other, err := self.writeCommit(ctx, repository, commit, &fakeGitCommitWrite{author: signature, committer: signature, message: "other bytes", files: files})
	if err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	substitution := &FakeGitSubstitution{host: self, commit: other}
	repository.substitutions[commit] = substitution
	return substitution, nil
}

// The folder a path is in, "" at the root.
func fakeGitFolder(name string) string {
	if folder := path.Dir(name); folder != "." {
		return folder
	}
	return ""
}
