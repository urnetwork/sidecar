//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// An import's own branch between its person's store and the repository's host (DESIGN-COMPUTE §43.12, §41.12, §25.4,
// §25.8, QD-2096; IMP-9, IMP-10, IMP-14, IMP-20). The person's device does all of it, outside the container: the import
// and its room see no connection, no token and no host.
//
//	branch   what an import pushed, read from the store's signed history: every push since the branch was made must be
//	         the import's own agent's, from its own enclave, or this device's own rewrite of it. The commits are those
//	         the store's main does not reach
//	text     a pull request's title is the first commit's subject. Its body is that commit's text, or the subjects of
//	         several. The import has no other say in either, and its person reads both whole
//	host     a connection of the person's that sees the repository, holds the commit the branch starts from on its
//	         default branch, and whose service's signed rules list the git push. The repository is named by the remotes
//	         of the person's own checkout of it, else by the owner/name the import was got with. With none, the branch
//	         stays in the store and its person is given the fetch
//	stage    commits rewritten without their AI attribution take the branch's place in the store, tainted and in the
//	         import's name, only while the branch is where the import left it. Nobody else has it yet
//	read     the host's own answers, again at every step: its default branch, the branch, and the pull requests from it
//	push     creates the branch at the host, and only that. An answer that does not tell stays unknown until it is read

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// What a branch's store and host answer from. Its functions are the owner's own reads.
type programImportStoreRepository struct {
	client *EvsClient
	repoId Id
	// The repository in the person's store, <net>/id:<repo_id>, as a remote names it.
	name string
	// The installation this work is under, and the owner/name it was got with, empty for one that asks.
	programId Id
	entryId   Id
	network   Id
	agentName string
	got       string
	models    []string
	settings  *ProgramImportSettings
	// The person's connections, nil on a device that makes none, and the folder of their own checkout of the
	// repository on this device, empty for none.
	services *ServiceComponent
	hosts    *threadHosts
	folder   string
	threads  *ThreadSettings
	// The devices the import's enclave has run as.
	devices func(ctx context.Context, run ProgramImportExecution) ([]Id, error)

	stateLock sync.Mutex
	host      *programImportHostRepository
}

// The repository at its host, through one connection.
type programImportHostRepository struct {
	*threadHost
	connection Id
	remote     *serviceGitRemote
}

var _ programImportRepository = (*programImportStoreRepository)(nil)

// The import's repository, built from this device's own enrollment. No enclave provider takes part.
func (self *programImportRuntime) repository(ctx context.Context, repoId Id) (programImportRepository, error) {
	owner := self.owner
	client := owner.member.EvsClient()
	if err := owner.current(ctx); err != nil {
		return nil, err
	}
	if client == nil || repoId == (Id{}) || client.NetworkId() != owner.networkId {
		return nil, ErrProgramImportUnavailable
	}
	network := owner.member.evsRepoNetworkName(owner.networkId)
	if network == "" {
		// no name is established: the id alone still names it
		network = owner.networkId.String()
	}
	remote := &GitRemoteUrl{Network: network, RepoId: repoId}
	repository := &programImportStoreRepository{
		client: client, repoId: repoId, name: strings.TrimPrefix(remote.String(), gitRemoteScheme),
		programId: self.binding.ProgramId, entryId: self.binding.EntryId, network: owner.networkId, agentName: self.ref.Name,
		models: []string{self.ref.Fields.Model}, settings: DefaultProgramImportSettings(), folder: evsMountFolder(client, repoId),
		threads: owner.member.settings.Harness.Threads, devices: owner.importDevices,
	}
	if importRepository(self.ref.Fields.Repo) {
		repository.got = self.ref.Fields.Repo
	}
	if services, err := owner.member.ServiceComponent(); err == nil {
		repository.services, repository.hosts = services, newThreadHosts(owner.member)
	}
	return repository, nil
}

// The devices the enclave of run has run as, from its sponsor's signed settings.
func (self *programImportOwner) importDevices(ctx context.Context, run ProgramImportExecution) ([]Id, error) {
	if err := self.current(ctx); err != nil {
		return nil, err
	}
	lifecycle, err := self.member.EnclaveLifecycle()
	if err != nil || lifecycle == nil || lifecycle.Sidecar != self.member || lifecycle.Store == nil {
		return nil, ErrProgramImportUnavailable
	}
	read, err := lifecycle.Store.Read(ctx, run.EnclaveId)
	if err != nil || read == nil || read.File == nil || read.File.EnclaveId != run.EnclaveId {
		return nil, ErrProgramImportUnavailable
	}
	return enclaveIncarnationDevices(read.File), nil
}

// See programImportRepository. A repository's main is its default branch (§11.11), and a name only a daemon writes is
// protected whoever asks, as is every ur/ name but the import's own ur/<import>/ (§43.12). What its host protects is
// read with the pull request.
func (self *programImportStoreRepository) protection(ctx context.Context, ref string) (*programImportProtection, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if ref == "" || GitCheckRefName(GitBranchPrefix+ref) != nil {
		return nil, errProgramPullParked
	}
	_, owned := EvsOwnedRefOwner([]byte(ref))
	own := self.agentName != "" && strings.HasPrefix(ref, evsOwnedRefPrefix+self.agentName+"/")
	reserved := owned || strings.HasPrefix(ref, evsOwnedRefPrefix) && !own ||
		slices.ContainsFunc(evsGitReservedBranchNames, func(name []byte) bool { return string(name) == ref })
	return &programImportProtection{NetworkId: self.network, RepoId: self.repoId, Ref: ref, Default: string(EvsMainRefName), Protected: reserved}, nil
}

// A bundled repository in a directory of its own, or in a page's memory (program_import_scratch.go), with the branches
// asked for fetched and every file's content left at the store until it is asked for. Nothing in it reaches a run.
type programImportScratch struct {
	*GitRepository
	// empty in a page's memory
	directory string
	tips      map[string]*EvsGitOid
	release   func()
}

// Fetches branches into a scratch repository. A branch that does not stand has no tip. One whose history a check
// refused fails the whole of it.
func (self *programImportStoreRepository) scratch(ctx context.Context, branches ...string) (*programImportScratch, error) {
	fileSystem, directory, closeFileSystem, err := programImportScratchFiles()
	if err != nil {
		return nil, err
	}
	scratch := &programImportScratch{directory: directory, tips: map[string]*EvsGitOid{}, release: sync.OnceFunc(closeFileSystem)}
	err = func() error {
		url := (&GitRemoteUrl{Network: self.client.NetworkId().String(), RepoId: self.repoId}).String()
		scratch.GitRepository, err = InitGitRepository(ctx, &GitInitArgs{FileSystem: fileSystem, Remote: url, Branch: branches[0]})
		if err != nil {
			return err
		}
		scratch.state.Lazy = true
		// what it reads is judged by owned, and reaches no run
		trust := func(ctx context.Context, signerSidecarId Id, provenance *EvsPushProvenance) bool { return true }
		if err := scratch.Connect(&GitEvsArgs{Evs: self.client, Trust: trust}); err != nil {
			return err
		}
		fetched, err := scratch.Fetch(ctx, branches)
		if err != nil {
			return err
		}
		for _, ref := range fetched.Refs {
			if 0 < len(ref.Refused) {
				return errProgramPullParked
			}
			scratch.tips[ref.Branch] = ref.Tip
		}
		return nil
	}()
	if err != nil {
		scratch.release()
		return nil, err
	}
	return scratch, nil
}

// Whether every push of the branch is run's own agent's, tainted as its every run is: from a device its enclave has run
// as, or from this device, which rewrites a branch in the agent's name (stage). A name an agent merely claims from
// another device proves nothing.
func (self *programImportStoreRepository) owned(ctx context.Context, run ProgramImportExecution, branch string) error {
	repo := self.client.Repo(self.repoId)
	refId, err := repo.RefIdOf(ctx, []byte(branch))
	if err != nil {
		return err
	}
	devices, err := self.devices(ctx, run)
	if err != nil {
		return err
	}
	identity := self.client.args.Identity()
	if identity == nil {
		return errProgramPullParked
	}
	devices = append(slices.Clone(devices), identity.SidecarId)
	done := self.client.pins.beginRead(self.repoId, refId)
	defer done()
	head, err := repo.pinnedHead(ctx, refId)
	if err != nil {
		return err
	}
	verified, err := repo.verifiedHistory(ctx, head)
	if err != nil {
		return err
	}
	if verified == nil || uint64(len(verified.Statements)) != verified.Version {
		return errProgramPullParked
	}
	reads := newEvsProvenanceReads(repo, refId, verified, newEvsReadKeys(repo))
	for _, statement := range verified.Statements {
		provenance, err := reads.of(ctx, statement)
		if err != nil {
			return err
		}
		if signer, ok := programImportPusher(statement.Statement, provenance, run.AgentId); !ok || !slices.Contains(devices, signer) {
			return errProgramPullParked
		}
	}
	return nil
}

// See programImportRepository. The branch it answers holds its objects until it is released.
func (self *programImportStoreRepository) branch(ctx context.Context, run ProgramImportExecution, ref string, tip EvsGitOid) (*programImportBranch, Id, []string, error) {
	if !strings.HasPrefix(ref, "ur/"+self.agentName+"/") || run.ProgramId != self.programId || run.EntryId != self.entryId {
		return nil, Id{}, nil, errProgramPullParked
	}
	if err := self.owned(ctx, run, ref); err != nil {
		return nil, Id{}, nil, err
	}
	main := string(EvsMainRefName)
	scratch, err := self.scratch(ctx, ref, main)
	if err != nil {
		return nil, Id{}, nil, err
	}
	if at := scratch.tips[ref]; !gitOidEqual(at, &tip) {
		scratch.release()
		if at == nil {
			return nil, Id{}, nil, errProgramPullParked
		}
		return nil, Id{}, nil, &programImportBranchMovedError{tip: *at}
	}
	branch := &programImportBranch{Run: run.RunId, Repository: self.name, Target: main, Branch: ref, Tip: tip, Objects: scratch.objects, release: scratch.release}
	if err := self.commits(ctx, scratch, branch); err != nil {
		scratch.release()
		return nil, Id{}, nil, err
	}
	if branch.Base == (EvsGitOid{}) {
		// a history of its own, or one past what a pull request holds: its person fetches it
		return branch, Id{}, nil, nil
	}
	branch.Title, branch.Body, err = self.text(ctx, scratch, branch.Commits)
	if err != nil {
		scratch.release()
		return nil, Id{}, nil, err
	}
	host, view, err := self.connect(ctx, branch.Base)
	if err != nil || host == nil {
		// no connection, no signed rule or a host out of reach: the branch is the person's to fetch meanwhile
		return branch, Id{}, nil, nil
	}
	identity := self.client.args.Identity()
	if identity == nil {
		return branch, Id{}, nil, nil
	}
	branch.Host, branch.Target, branch.Committer = host.Name, view.DefaultBranch, SidecarCommitterEmail(identity.ClientId)
	return branch, host.connection, slices.Clone(self.models), nil
}

// Gives branch its commits, oldest first, along the first parent from its tip to the first one the store's main
// reaches, and that one as its base: no base where there is none within the bound.
func (self *programImportStoreRepository) commits(ctx context.Context, scratch *programImportScratch, branch *programImportBranch) error {
	source := newGitPushSource(scratch.objects)
	// what the branch has past the store's main, nil where that has no commit yet
	var past map[EvsGitOid]bool
	if main := scratch.tips[string(EvsMainRefName)]; main != nil {
		var err error
		if past, err = source.past(ctx, branch.Tip, []EvsGitOid{*main}); err != nil {
			return err
		}
	}
	at := branch.Tip
	for past == nil || past[at] {
		parents, err := source.parentsOf(ctx, at)
		if err != nil {
			return err
		}
		if len(parents) == 0 || self.settings.BranchCommitMaxCount <= len(branch.Commits) {
			return nil
		}
		branch.Commits = append(branch.Commits, at)
		at = parents[0]
	}
	slices.Reverse(branch.Commits)
	branch.Base = at
	return nil
}

// A pull request's title and body from commits, oldest first, with the AI attribution of their messages left out.
func (self *programImportStoreRepository) text(ctx context.Context, scratch *programImportScratch, commits []EvsGitOid) (string, string, error) {
	subjects, body := []string{}, ""
	for _, oid := range commits {
		commit, err := importGitReader{source: scratch.objects}.commit(ctx, oid)
		if err != nil {
			return "", "", err
		}
		message, err := importStripAttribution(string(commit.Message), self.models)
		if err != nil {
			// nothing but attribution, or no text: no pull request is proposed
			return "", "", nil
		}
		subject, rest, _ := strings.Cut(strings.TrimSpace(message), "\n")
		subjects, body = append(subjects, threadTextCut(subject, self.settings.PullTitleMaxCharCount)), strings.TrimSpace(rest)
	}
	if len(subjects) == 0 {
		return "", "", nil
	}
	switch {
	case 1 < len(subjects):
		body = "- " + strings.Join(subjects, "\n- ")
	case body == "":
		body = subjects[0]
	}
	return subjects[0], body, nil
}

// The repositories to look for at a host, the remotes of the person's own checkout first: a host of "" is any the
// connection reaches.
func (self *programImportStoreRepository) candidates() []*threadRemote {
	remotes := []*threadRemote{}
	if self.folder != "" {
		if read, err := threadRemotes(self.folder, self.threads.Scan); err == nil {
			remotes = append(remotes, read...)
		}
	}
	if self.got != "" {
		remotes = append(remotes, &threadRemote{repository: self.got})
	}
	return remotes
}

// The repository at its host, with what the host says of it now, through the first connection that proves it: see the
// file header's host row. nil for none. An error is a host that could not be asked.
func (self *programImportStoreRepository) connect(ctx context.Context, base EvsGitOid) (*programImportHostRepository, *threadHostView, error) {
	if self.services == nil || self.hosts == nil {
		return nil, nil, nil
	}
	store, err := self.services.store()
	if err != nil {
		return nil, nil, nil
	}
	entries, err := store.List(ctx)
	if err != nil {
		return nil, nil, err
	}
	var unanswered error
	for _, candidate := range self.candidates() {
		for _, entry := range entries {
			if connectionUsable(entry.Connection) != nil {
				continue
			}
			definition, err := store.Definition(entry.Connection)
			if err != nil {
				continue
			}
			hosts := []string{candidate.host}
			if candidate.host == "" {
				hosts = definition.Narrow(entry.Connection.ApiHosts, entry.Connection.FeatureNames()).ApiHosts
			}
			for _, host := range hosts {
				found, view, err := self.at(ctx, store, entry, definition, &threadRemote{host: host, repository: candidate.repository, known: &base})
				if err != nil {
					unanswered = err
				}
				if err == nil && found != nil {
					self.stateLock.Lock()
					defer self.stateLock.Unlock()
					self.host = found
					return found, view, nil
				}
			}
		}
	}
	return nil, nil, unanswered
}

// remote through entry's connection, nil where that proves no repository a branch can be sent to.
func (self *programImportStoreRepository) at(ctx context.Context, store *ConnectionStore, entry *ConnectionEntry, definition *ServiceDefinition, remote *threadRemote) (*programImportHostRepository, *threadHostView, error) {
	found, view, err := self.hosts.connected(ctx, self.services, store, entry, remote)
	if err != nil || found == nil || view == nil {
		return nil, nil, err
	}
	// a draft is asked for in the one dialect that has it, whose API is at its host's root (§41.12)
	if strings.Contains(strings.TrimPrefix(found.api, serviceCallScheme), "/") || view.DefaultBranch == "" ||
		// it is put into the host's paths and a command, where another name would mean something else
		gitFetchCommand(gitRemoteScheme+self.name, view.DefaultBranch) == "" {
		return nil, nil, nil
	}
	// the host may hold a commit of a fork's: the branch must start from its own default branch
	published, err := importPublished(ctx, found, view.DefaultBranch, *remote.known)
	if err != nil || !published {
		return nil, nil, err
	}
	pushed, _, err := self.services.gitRemote(ctx, found.label, definition, entry.Connection, found.Name)
	if threadHostRefused(err) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	return &programImportHostRepository{threadHost: found, connection: entry.RepoId, remote: pushed}, view, nil
}

// Whether target at the host reaches commit.
func importPublished(ctx context.Context, host *threadHost, target string, commit EvsGitOid) (bool, error) {
	compared := struct {
		Status  string `json:"status"`
		AheadBy *int   `json:"ahead_by"`
	}{}
	if _, err := host.Get(ctx, "/compare/"+target+"..."+commit.String(), nil, &compared); err != nil {
		if threadHostRefused(err) {
			return false, nil
		}
		return false, err
	}
	return compared.AheadBy != nil && *compared.AheadBy == 0 && (compared.Status == "identical" || compared.Status == "behind"), nil
}

// The host's word on one branch: its head, nil for none, and whether the host protects it.
func importHostBranch(ctx context.Context, host *threadHost, name string) (*EvsGitOid, bool, error) {
	branch := struct {
		Commit struct {
			Sha string `json:"sha"`
		} `json:"commit"`
		Protected bool `json:"protected"`
	}{}
	_, err := host.Get(ctx, "/branches/"+name, nil, &branch)
	var status *threadHostStatusError
	if errors.As(err, &status) && status.Status == http.StatusNotFound {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	head, err := evsGitOidDecodeHex([]byte(branch.Commit.Sha))
	if err != nil {
		return nil, false, err
	}
	return &head, branch.Protected, nil
}

// The repository of an earlier branch call, still the one the proposal names.
func (self *programImportStoreRepository) reviewed(proposal *programPullProposal) *programImportHostRepository {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if host := self.host; host != nil && host.connection == proposal.Connection && host.Name == proposal.Repository {
		return host
	}
	return nil
}

// See programImportRepository.
func (self *programImportStoreRepository) read(ctx context.Context, proposal programPullProposal) (*programPullView, error) {
	host := self.reviewed(&proposal)
	base, err := evsGitOidDecodeHex([]byte(proposal.Base))
	if host == nil || err != nil {
		return nil, errProgramPullParked
	}
	repository := &threadHostView{}
	if _, err := host.Get(ctx, "", nil, repository); err != nil {
		return nil, err
	}
	if repository.FullName != host.Name {
		return nil, errProgramPullParked
	}
	if _, err := host.remote.judgePush(ctx); err != nil {
		return nil, err
	}
	published, err := importPublished(ctx, host.threadHost, repository.DefaultBranch, base)
	if err != nil {
		return nil, err
	}
	head, protected, err := importHostBranch(ctx, host.threadHost, proposal.Branch)
	if err != nil {
		return nil, err
	}
	view := &programPullView{
		ImportCurrent: true, ImportEntry: self.entryId.String(), ImportName: self.agentName, Program: self.programId,
		Prefix: "ur/" + self.agentName + "/", BranchGranted: true, PolicyAllowsGit: true,
		Protected: protected || proposal.Branch == repository.DefaultBranch, Target: repository.DefaultBranch, FastForward: published && head == nil,
	}
	if published {
		view.Base = proposal.Base
	}
	if head != nil {
		view.Head = head.String()
		view.Pushed = view.Head == proposal.NewHead
	}
	if err := self.pulls(ctx, host, &proposal, view); err != nil {
		return nil, err
	}
	view.Draft, err = self.draft(ctx, host, &proposal)
	return view, err
}

// Reads the pull requests from the proposal's branch into view: the person's own open one from exactly the approved head
// to the target is the one the proposal opened. Any other open one, and a closed one of that head, leaves it uncertain.
func (self *programImportStoreRepository) pulls(ctx context.Context, host *programImportHostRepository, proposal *programPullProposal, view *programPullView) error {
	owner, _, _ := strings.Cut(host.Name, "/")
	pulls := []*threadHostPull{}
	more, err := host.Get(ctx, "/pulls", url.Values{"state": {"all"}, "head": {owner + ":" + proposal.Branch}}, &pulls)
	if err != nil {
		return err
	}
	view.Uncertain = more
	for _, pull := range pulls {
		if pull == nil || pull.Head.Ref != proposal.Branch || pull.Head.Repo == nil || pull.Head.Repo.FullName != host.Name {
			continue
		}
		if pull.State != "open" {
			view.Uncertain = view.Uncertain || pull.Head.Sha == proposal.NewHead
			continue
		}
		if view.OpenPull != "" || host.Login == "" || pull.User == nil || pull.User.Login != host.Login || pull.Number <= 0 ||
			pull.Head.Sha != proposal.NewHead || pull.Base.Ref != proposal.Target || !view.Pushed {
			view.Uncertain = true
			continue
		}
		view.OpenPull, view.Sent = strconv.Itoa(pull.Number), true
	}
	return nil
}

// The one request that opens the proposal's draft, as the policy and the service's rules judge it now.
func (self *programImportStoreRepository) draft(ctx context.Context, host *programImportHostRepository, proposal *programPullProposal) (ServiceCall, error) {
	body, err := programCanonicalJson(map[string]any{
		"title": proposal.Title, "body": proposal.Body, "head": proposal.Branch, "base": proposal.Target, "draft": true,
	})
	if err != nil {
		return ServiceCall{}, err
	}
	raw, err := json.Marshal(serviceCallJson{Connection: host.label, Method: http.MethodPost, Path: "/repos/" + proposal.Repository + "/pulls", Body: json.RawMessage(body)})
	if err != nil {
		return ServiceCall{}, err
	}
	arguments, err := serviceCallArgumentsOf(raw, self.services.settings)
	if err != nil {
		return ServiceCall{}, err
	}
	judgment, err := self.services.judge(ctx, arguments)
	if err != nil {
		return ServiceCall{}, err
	}
	return *judgment.call, nil
}

// See programImportRepository. A branch with nothing to take out stays as the import pushed it.
func (self *programImportStoreRepository) stage(ctx context.Context, run ProgramImportExecution, oldTip EvsGitOid, proposal programPullProposal, commits [][]byte) error {
	next, err := evsGitOidDecodeHex([]byte(proposal.NewHead))
	if err != nil || !strings.HasPrefix(proposal.Branch, "ur/"+self.agentName+"/") {
		return errProgramPullParked
	}
	scratch, err := self.scratch(ctx, proposal.Branch)
	if err != nil {
		return err
	}
	defer scratch.release()
	if !gitOidEqual(scratch.tips[proposal.Branch], &oldTip) {
		return errProgramPullParked
	}
	if next == oldTip {
		return nil
	}
	for _, raw := range commits {
		if _, err := scratch.objects.WriteGitObject(evsGitCommitKind, raw); err != nil {
			return err
		}
	}
	if err := scratch.refs.Update(GitBranchPrefix+proposal.Branch, next, nil); err != nil {
		return err
	}
	agentId := run.AgentId
	_, err = scratch.push(ctx, &GitPushArgs{
		Branch: proposal.Branch, RemoteBranch: proposal.Branch, RunTainted: true, AgentId: &agentId, rewrites: true,
	}, false)
	return err
}

// See programImportRepository. The permit is the draft's own to check, before this is called.
func (self *programImportStoreRepository) push(ctx context.Context, proposal programPullProposal, permit programPullPermit) error {
	host := self.reviewed(&proposal)
	next, err := evsGitOidDecodeHex([]byte(proposal.NewHead))
	if host == nil || err != nil || proposal.OldHead != "" || proposal.Pull != "" {
		return errProgramPullParked
	}
	scratch, err := self.scratch(ctx, proposal.Branch)
	if err != nil {
		return err
	}
	defer scratch.release()
	if !gitOidEqual(scratch.tips[proposal.Branch], &next) {
		// the import pushed again after its person's review
		return errProgramPullParked
	}
	spool, closeSpool, err := scratch.packSpool()
	if err != nil {
		return err
	}
	defer closeSpool()
	pack, err := importPack(ctx, scratch.objects, &proposal, spool)
	if err != nil {
		return err
	}
	return host.remote.update(ctx, &serviceGitUpdate{ref: GitBranchPrefix + proposal.Branch, next: next, pack: pack, packByteCount: pack.PackByteCount()})
}

// What the proposal's commits add to its base: the commits, and the trees and files each changes from the one before.
func importPack(ctx context.Context, objects *GitObjectStore, proposal *programPullProposal, spool EvsGitPackSpool) (*EvsGitPackWriter, error) {
	parent, err := evsGitOidDecodeHex([]byte(proposal.Base))
	if err != nil {
		return nil, err
	}
	base, err := objects.ReadCommit(ctx, parent)
	if err != nil {
		return nil, err
	}
	tree := base.TreeOid
	added, order := map[EvsGitOid]bool{}, []EvsGitOid{}
	add := func(oid EvsGitOid) bool {
		if added[oid] {
			return false
		}
		added[oid] = true
		order = append(order, oid)
		return true
	}
	blobs := []EvsGitOid{}
	read := func(oid EvsGitOid) ([]EvsGitRawEntry, error) { return objects.ReadTree(ctx, oid) }
	var changed func(tally *evsGitTreeTally, pathByteCount int, before *EvsGitOid, after EvsGitOid) error
	changed = func(tally *evsGitTreeTally, pathByteCount int, before *EvsGitOid, after EvsGitOid) error {
		if before != nil && *before == after || !add(after) {
			return nil
		}
		sides, err := tally.openTrees(pathByteCount, read, before, &after)
		if err != nil {
			return err
		}
		defer tally.leave()
		stood := map[string]EvsGitRawEntry{}
		for _, entry := range sides[0] {
			stood[string(entry.Name)] = entry
		}
		for _, entry := range sides[1] {
			old, held := stood[string(entry.Name)]
			switch {
			case held && old.Oid == entry.Oid || entry.CanonMode == EvsGitModeGitlink:
				// the base holds it, or another repository does
			case entry.CanonMode == EvsGitModeDirectory:
				var below *EvsGitOid
				if held && old.CanonMode == EvsGitModeDirectory {
					oid := old.Oid
					below = &oid
				}
				if err := changed(tally, pathByteCount+len(entry.Name)+1, below, entry.Oid); err != nil {
					return err
				}
			default:
				if add(entry.Oid) {
					blobs = append(blobs, entry.Oid)
				}
			}
		}
		return ctx.Err()
	}
	for _, name := range proposal.Commits {
		oid, err := evsGitOidDecodeHex([]byte(name))
		if err != nil {
			return nil, err
		}
		commit, err := objects.ReadCommit(ctx, oid)
		if err != nil {
			return nil, err
		}
		if len(commit.ParentOids) != 1 || commit.ParentOids[0] != parent {
			return nil, errProgramPullParked
		}
		add(oid)
		before := tree
		// each commit is held to what one push may change
		if err := changed(&evsGitTreeTally{settings: DefaultEvsGitTreeSettings()}, 0, &before, commit.TreeOid); err != nil {
			return nil, err
		}
		parent, tree = oid, commit.TreeOid
	}
	if parent.String() != proposal.NewHead {
		return nil, errProgramPullParked
	}
	if err := objects.FetchPromised(ctx, blobs); err != nil {
		return nil, err
	}
	pack := NewEvsGitPackWriter(spool)
	for _, oid := range order {
		if err := func() error {
			kind, size, content, err := objects.OpenGitObject(ctx, oid)
			if err != nil {
				return err
			}
			defer content.Close()
			written, err := pack.Add(kind, content, size)
			if err == nil && written != oid {
				err = ErrEvsGitObjectInvalid
			}
			return err
		}(); err != nil {
			return nil, err
		}
	}
	return pack, nil
}
