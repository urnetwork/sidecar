//go:build !js

// FakeGitHost's git (git_host.go): the smart protocol over HTTPS a real git client speaks. A fetch is the machine's own
// git upload-pack on the repository, in the protocol version the client asked for. A push is taken here, so the host
// decides each ref as a forge does and says why: the pack is indexed apart from the repository, each ref is judged
// against the pusher's rights, the token's scopes and the branch's protection (git_host_pulls.go), the pack joins the
// repository only where a ref was taken, and the refs move at once, each only from the commit the client named.
//
// A push of no rights is refused as the forges do: 401 with no token or a bad one, 403 where the account may only read,
// 404 for a repository the caller can't see. A file under .github/workflows or .forgejo/workflows needs the workflows
// permission. Nobody pushes to refs/pull. The dumb protocol is refused.

package computetest

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// The most a pkt-line carries, its length among them (gitprotocol-common).
const fakeGitPacketMaxByteCount = 65520

// One pkt-line.
func fakeGitPacket(text string) string {
	return fmt.Sprintf("%04x%s", len(text)+4, text)
}

// The next pkt-line's payload; nil for a flush.
func fakeGitReadPacket(reader io.Reader) ([]byte, error) {
	head := make([]byte, 4)
	if _, err := io.ReadFull(reader, head); err != nil {
		return nil, err
	}
	byteCount, err := strconv.ParseUint(string(head), 16, 16)
	if err != nil || 0 < byteCount && byteCount < 4 || fakeGitPacketMaxByteCount < byteCount {
		return nil, fmt.Errorf("%w: a packet of length %q", ErrFakeGitArgs, head)
	}
	if byteCount == 0 {
		return nil, nil
	}
	body := make([]byte, byteCount-4)
	_, err = io.ReadFull(reader, body)
	return body, err
}

// The advertisement both services start with.
func (self *fakeGitCall) serveGitRefs() {
	service := self.r.URL.Query().Get("service")
	var need fakeGitNeed
	switch service {
	case "git-upload-pack":
		need = fakeGitNeed{role: FakeGitRoleRead, permission: "contents:read"}
	case "git-receive-pack":
		need = fakeGitNeed{role: FakeGitRoleWrite, permission: "contents:write"}
	default:
		self.gitRefuse(fakeGitRefuse(http.StatusForbidden, "Please upgrade your git client: only the smart protocol is served."))
		return
	}
	repository := self.gitAccess(need)
	if repository == nil {
		return
	}
	refs, err := self.host.gitWithEnv(self.r.Context(), repository, self.gitProtocol(), nil, strings.TrimPrefix(service, "git-"), "--stateless-rpc", "--advertise-refs", ".")
	if err != nil {
		self.refuseError(err)
		return
	}
	self.gitHeaders("application/x-" + service + "-advertisement")
	body := refs
	if !bytes.HasPrefix(refs, []byte("000eversion 2")) {
		body = append([]byte(fakeGitPacket("# service="+service+"\n")+"0000"), refs...)
	}
	self.w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	self.w.Write(body)
}

// The protocol version a client asked for, for a fetch.
func (self *fakeGitCall) gitProtocol() []string {
	version := self.r.Header.Get("Git-Protocol")
	if version == "" || 64 < len(version) || strings.ContainsAny(version, "\x00\n") {
		return nil
	}
	return []string{"GIT_PROTOCOL=" + version}
}

func (self *fakeGitCall) gitHeaders(contentType string) {
	self.w.Header().Set("Content-Type", contentType)
	self.w.Header().Set("Cache-Control", "no-cache, max-age=0, must-revalidate")
}

// A refusal as a git client reads one: a challenge where a token could open it, and plain words.
func (self *fakeGitCall) gitRefuse(refusal *FakeGitRefusal) {
	if refusal.Status == http.StatusUnauthorized {
		self.w.Header().Set("WWW-Authenticate", fmt.Sprintf("Basic realm=%q", self.site.WebHost))
	}
	self.w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	self.w.WriteHeader(refusal.Status)
	io.WriteString(self.w, refusal.Message+"\n")
}

// As access, answered as git's own endpoints answer: a repository a client with no token can't see asks for one, so git
// asks its credential helper.
func (self *fakeGitCall) gitAccess(need fakeGitNeed) *fakeGitRepository {
	owner, name := self.r.PathValue("owner"), self.r.PathValue("repo")
	key := fakeGitRepositoryKey(owner, name)
	repository, movedTo, refusal := func() (*fakeGitRepository, string, *FakeGitRefusal) {
		self.host.stateLock.Lock()
		defer self.host.stateLock.Unlock()
		repository := self.host.repositories[key]
		if repository == nil {
			if moved := self.host.repositories[self.host.renamed[key]]; moved != nil {
				return nil, moved.fullNameWithLock(), nil
			}
			return nil, "", fakeGitRefuse(http.StatusNotFound, "Repository not found.")
		}
		return repository, "", self.host.permitWithLock(repository, self.principal, need)
	}()
	switch {
	case movedTo != "":
		target := *self.r.URL
		target.Path = strings.Replace(target.Path, "/"+owner+"/"+strings.TrimSuffix(name, ".git"), "/"+movedTo, 1)
		self.w.Header().Set("Location", "https://"+self.request.Host+target.RequestURI())
		self.w.WriteHeader(http.StatusMovedPermanently)
		return nil
	case refusal != nil:
		if refusal.Status == http.StatusNotFound {
			refusal = fakeGitRefuse(http.StatusNotFound, "Repository not found.")
			if self.principal == nil {
				refusal = fakeGitRefuse(http.StatusUnauthorized, "Repository not found.")
			}
		} else if refusal.Status == http.StatusForbidden && self.principal != nil {
			refusal = fakeGitRefuse(http.StatusForbidden, "Permission to %s/%s denied to %s: %s", owner, strings.TrimSuffix(name, ".git"), self.principal.login, refusal.Message)
		}
		self.gitRefuse(refusal)
		return nil
	}
	self.repository = repository
	return repository
}

// A service's request body, unpacked where the client packed it and bounded either way.
func (self *fakeGitCall) gitBody() (io.Reader, error) {
	limit := self.host.settings.GitBodyMaxByteCount
	var body io.Reader = http.MaxBytesReader(self.w, self.r.Body, limit)
	switch self.r.Header.Get("Content-Encoding") {
	case "", "identity":
		return body, nil
	case "gzip", "x-gzip":
		reader, err := gzip.NewReader(body)
		if err != nil {
			return nil, err
		}
		return http.MaxBytesReader(self.w, reader, limit), nil
	}
	return nil, fmt.Errorf("%w: a body in %q", ErrFakeGitArgs, self.r.Header.Get("Content-Encoding"))
}

// A fetch's negotiation and pack.
func (self *fakeGitCall) serveGitFetch() {
	repository := self.gitAccess(fakeGitNeed{role: FakeGitRoleRead, permission: "contents:read"})
	if repository == nil {
		return
	}
	body, err := self.gitBody()
	if err != nil {
		self.gitRefuse(fakeGitRefuse(http.StatusBadRequest, "%v", err))
		return
	}
	// read whole first: a server may not read a request once it has begun its answer
	asked, err := io.ReadAll(body)
	if err != nil {
		self.gitRefuse(fakeGitRefuse(http.StatusBadRequest, "%v", err))
		return
	}
	ctx, cancel := context.WithCancel(self.r.Context())
	command := self.host.command(ctx, repository.dir, self.gitProtocol(), "upload-pack", "--stateless-rpc", ".")
	command.Stdin = bytes.NewReader(asked)
	said := &bytes.Buffer{}
	command.Stderr = said
	answer, err := command.StdoutPipe()
	if err == nil {
		err = command.Start()
	}
	if err != nil {
		cancel()
		self.refuseError(err)
		return
	}
	self.gitHeaders("application/x-git-upload-pack-result")
	// the answer is copied here, not by the command, so a fault may cut it; git is ended and joined either way
	defer func() {
		cancel()
		command.Wait()
	}()
	buffer := make([]byte, 64*1024)
	for {
		count, err := answer.Read(buffer)
		if 0 < count {
			if _, err := self.w.Write(buffer[:count]); err != nil {
				return
			}
			self.w.Flush()
		}
		if err != nil {
			break
		}
	}
	if err := command.Wait(); err != nil && !self.w.wroteHeader {
		self.gitRefuse(fakeGitRefuse(http.StatusBadRequest, "%v: %s", err, bytes.TrimSpace(said.Bytes())))
	}
}

// One push's commands and what the client can be told.
type fakeGitPushRequest struct {
	moves        []*fakeGitRefMove
	capabilities []string
}

func (self *fakeGitPushRequest) can(capability string) bool {
	return slices.Contains(self.capabilities, capability)
}

// Reads the commands before a push's pack. No command at all is a client asking whether it may push.
func fakeGitReadCommands(reader io.Reader) (*fakeGitPushRequest, error) {
	push := &fakeGitPushRequest{}
	for {
		line, err := fakeGitReadPacket(reader)
		if err != nil {
			return nil, err
		}
		if line == nil {
			return push, nil
		}
		command, capabilities, first := strings.Cut(string(line), "\x00")
		if first {
			push.capabilities = strings.Fields(capabilities)
		}
		fields := strings.SplitN(strings.TrimSuffix(command, "\n"), " ", 3)
		if len(fields) != 3 || !fakeGitObjectName(fields[0]) || !fakeGitObjectName(fields[1]) {
			return nil, fmt.Errorf("%w: a push's command %q", ErrFakeGitArgs, command)
		}
		move := &fakeGitRefMove{ref: fields[2], old: fields[0], new: fields[1]}
		if strings.Trim(move.old, "0") == "" {
			move.old = ""
		}
		if strings.Trim(move.new, "0") == "" {
			move.new = ""
		}
		push.moves = append(push.moves, move)
	}
}

func fakeGitObjectName(name string) bool {
	return (len(name) == 40 || len(name) == 64) && fakeGitHexLike(name)
}

// A push: see the file header.
func (self *fakeGitCall) serveGitPush() {
	repository := self.gitAccess(fakeGitNeed{role: FakeGitRoleWrite, permission: "contents:write"})
	if repository == nil {
		return
	}
	body, err := self.gitBody()
	if err != nil {
		self.gitRefuse(fakeGitRefuse(http.StatusBadRequest, "%v", err))
		return
	}
	reader := bufio.NewReader(body)
	push, err := fakeGitReadCommands(reader)
	if err != nil {
		self.gitRefuse(fakeGitRefuse(http.StatusBadRequest, "%v", err))
		return
	}
	self.gitHeaders("application/x-git-receive-pack-result")
	if len(push.moves) == 0 {
		self.w.Header().Set("Content-Length", "0")
		self.w.WriteHeader(http.StatusOK)
		return
	}
	if push.can("push-options") {
		for {
			option, err := fakeGitReadPacket(reader)
			if err != nil {
				self.gitRefuse(fakeGitRefuse(http.StatusBadRequest, "%v", err))
				return
			}
			if option == nil {
				break
			}
		}
	}
	reasons, unpackErr := self.host.takePush(self.r.Context(), repository, self.principal, push, reader)
	self.logPush(repository, push.moves, reasons)
	taken := slices.Contains(reasons, "")
	if taken {
		self.applied()
	}
	self.reportPush(push, reasons, unpackErr)
}

// Logs what came of each ref a push named.
func (self *fakeGitCall) logPush(repository *fakeGitRepository, moves []*fakeGitRefMove, reasons []string) {
	now := self.host.now()
	self.host.stateLock.Lock()
	defer self.host.stateLock.Unlock()
	for i, move := range moves {
		self.host.pushes = append(self.host.pushes, &FakeGitPush{
			At: now, Repository: repository.fullNameWithLock(), Login: self.principal.login, Token: self.principal.token,
			Request: self.request.Index, Ref: move.ref, Old: move.old, New: move.new, Forced: move.forced, Refused: reasons[i], Commits: move.commits,
		})
	}
}

// The words after a refusal's code, for the remote lines a client prints.
func fakeGitReportReason(reason string) string {
	if code, _, ok := strings.Cut(reason, ": "); ok && strings.HasPrefix(code, "GH") {
		return "protected branch hook declined"
	}
	return reason
}

// Tells the client what came of each ref, the reasons on its error stream as a forge's hooks write them.
func (self *fakeGitCall) reportPush(push *fakeGitPushRequest, reasons []string, unpackErr error) {
	report := &bytes.Buffer{}
	unpacked := "ok"
	if unpackErr != nil {
		unpacked = strings.ReplaceAll(unpackErr.Error(), "\n", " ")
	}
	said := &bytes.Buffer{}
	report.WriteString(fakeGitPacket("unpack " + unpacked + "\n"))
	for i, move := range push.moves {
		if reasons[i] == "" {
			report.WriteString(fakeGitPacket("ok " + move.ref + "\n"))
			continue
		}
		report.WriteString(fakeGitPacket("ng " + move.ref + " " + fakeGitReportReason(reasons[i]) + "\n"))
		if fakeGitReportReason(reasons[i]) != reasons[i] {
			fmt.Fprintf(said, "error: %s\n", reasons[i])
		}
	}
	report.WriteString("0000")
	if !push.can("report-status") && !push.can("report-status-v2") {
		self.w.WriteHeader(http.StatusOK)
		return
	}
	if !push.can("side-band-64k") {
		self.w.Write(report.Bytes())
		return
	}
	answer := &bytes.Buffer{}
	for _, band := range []struct {
		number byte
		body   []byte
	}{{number: 2, body: said.Bytes()}, {number: 1, body: report.Bytes()}} {
		for part := range slices.Chunk(band.body, fakeGitPacketMaxByteCount-5) {
			answer.WriteString(fakeGitPacket(string(band.number) + string(part)))
		}
	}
	answer.WriteString("0000")
	self.w.Write(answer.Bytes())
}

// Judges and applies a push, answering each ref's refusal, "" for one taken, and an error where the pack didn't read.
func (self *FakeGitHost) takePush(ctx context.Context, repository *fakeGitRepository, principal *fakeGitPrincipal, push *fakeGitPushRequest, pack io.Reader) ([]string, error) {
	reasons := make([]string, len(push.moves))
	refuseAll := func(reason string) {
		for i := range reasons {
			if reasons[i] == "" {
				reasons[i] = reason
			}
		}
	}
	repository.gitLock.Lock()
	defer repository.gitLock.Unlock()
	quarantine := filepath.Join(repository.dir, self.drawName("quarantine"))
	if err := os.MkdirAll(filepath.Join(quarantine, "pack"), 0o700); err != nil {
		refuseAll("unpacker error")
		return reasons, err
	}
	defer os.RemoveAll(quarantine)
	env := []string{
		"GIT_OBJECT_DIRECTORY=" + quarantine,
		"GIT_ALTERNATE_OBJECT_DIRECTORIES=" + filepath.Join(repository.dir, "objects"),
	}
	if slices.ContainsFunc(push.moves, func(move *fakeGitRefMove) bool { return move.new != "" }) {
		command := self.command(ctx, repository.dir, env, "index-pack", "--stdin", "--fix-thin", "--strict")
		command.Stdin = pack
		said := &bytes.Buffer{}
		command.Stderr = said
		if err := command.Run(); err != nil {
			refuseAll("unpacker error")
			return reasons, fmt.Errorf("%w index-pack: %w: %s", ErrFakeGitProgram, err, bytes.TrimSpace(said.Bytes()))
		}
	}
	// the whole push is here: a client that leaves now changes nothing of what comes of it
	ctx = context.WithoutCancel(ctx)
	taken := []*fakeGitRefMove{}
	for i, move := range push.moves {
		if reasons[i] = self.judgePush(ctx, repository, env, principal, move); reasons[i] == "" {
			taken = append(taken, move)
		}
	}
	if push.can("atomic") && len(taken) < len(push.moves) {
		refuseAll("atomic transaction failed")
		return reasons, nil
	}
	if len(taken) == 0 {
		return reasons, nil
	}
	if err := fakeGitJoinPacks(quarantine, filepath.Join(repository.dir, "objects")); err != nil {
		refuseAll("unpacker error")
		return reasons, err
	}
	if err := self.moveRefsWithLock(ctx, repository, principal.login, taken); err != nil {
		refuseAll("failed to update ref")
		self.keep(fmt.Errorf("a push of %s: %w", push.moves[0].ref, err))
	}
	return reasons, nil
}

// Moves a push's packs into the repository's own, each index last, so a reader never finds one without its pack.
func fakeGitJoinPacks(quarantine string, objects string) error {
	packs, err := os.ReadDir(filepath.Join(quarantine, "pack"))
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(objects, "pack"), 0o700); err != nil {
		return err
	}
	for _, indexes := range []bool{false, true} {
		for _, pack := range packs {
			if strings.HasSuffix(pack.Name(), ".idx") == indexes {
				if err := os.Rename(filepath.Join(quarantine, "pack", pack.Name()), filepath.Join(objects, "pack", pack.Name())); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// Whether a client's push may move one ref, the pushed objects seen through env: "" or the host's reason.
func (self *FakeGitHost) judgePush(ctx context.Context, repository *fakeGitRepository, env []string, principal *fakeGitPrincipal, move *fakeGitRefMove) string {
	if strings.HasPrefix(move.ref, "refs/pull/") {
		return "deny updating a hidden ref"
	}
	if !strings.HasPrefix(move.ref, "refs/") {
		return "funny refname"
	}
	if _, err := self.git(ctx, repository, nil, "check-ref-format", move.ref); err != nil {
		return "funny refname"
	}
	held, _ := self.gitLine(ctx, repository, "rev-parse", "--verify", "--quiet", move.ref)
	if held != move.old {
		return "failed to update ref"
	}
	if move.new != "" {
		// everything the new tip reaches must have come, or have been here
		if _, err := self.gitWithEnv(ctx, repository, env, nil, "rev-list", "--objects", "--quiet", move.new, "--not", "--all"); err != nil {
			return "missing necessary objects"
		}
		commits, err := self.gitWithEnv(ctx, repository, env, nil, "rev-list", move.new, "--not", "--all")
		if err != nil {
			return "missing necessary objects"
		}
		move.commits = strings.Fields(string(commits))
	}
	if move.old != "" && move.new != "" {
		_, err := self.gitWithEnv(ctx, repository, env, nil, "merge-base", "--is-ancestor", move.old, move.new)
		move.forced = err != nil
	}
	private := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return repository.args.Private
	}()
	if !fakeGitScopesGrant(principal.scopes, "workflows:write", private) {
		for _, commit := range move.commits {
			out, err := self.gitWithEnv(ctx, repository, env, nil, "diff-tree", "-r", "--root", "--no-commit-id", "--name-only", "-m", "-z", commit)
			if err != nil {
				return "missing necessary objects"
			}
			for _, name := range strings.Split(string(out), "\x00") {
				if fakeGitWorkflowPath(name) {
					return fmt.Sprintf("refusing to allow a Personal Access Token to create or update workflow `%s` without `workflow` scope", name)
				}
			}
		}
	}
	return self.judgeMove(ctx, repository, principal, move)
}

// Lays the smart protocol under a repository's address, with and without .git.
func (self *FakeGitHost) gitRoutes(mux *http.ServeMux, site *FakeGitSite) {
	mux.Handle("GET /{owner}/{repo}/info/refs", self.route(site, "git.refs", (*fakeGitCall).serveGitRefs))
	for _, service := range []struct {
		name      string
		operation string
		serve     func(call *fakeGitCall)
	}{
		{name: "git-upload-pack", operation: "git.fetch", serve: (*fakeGitCall).serveGitFetch},
		{name: "git-receive-pack", operation: "git.push", serve: (*fakeGitCall).serveGitPush},
	} {
		whole, probe := self.route(site, service.operation, service.serve), self.route(site, "git.probe", service.serve)
		mux.Handle("POST /{owner}/{repo}/"+service.name, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// a client whose request is larger than its buffer sends one flush alone first, which a fault for the
			// push or the fetch must not be spent on
			if r.ContentLength == int64(len("0000")) {
				probe.ServeHTTP(w, r)
				return
			}
			whole.ServeHTTP(w, r)
		}))
	}
}
