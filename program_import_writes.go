//go:build !ios_extension && !sidecar_http

// K-126 applies inside this import's dedicated container. It never supplies
// a network permission or overrides an action's own approval rules.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"sync"
	"time"
)

// No denied, expired or pending write may reach a tool or a remote.
var ErrProgramImportHeld = errors.New("this import's write needs the person's decision")

// The host resolves the current verified snapshot, incarnation, run and
// private mark without relying on the container's command line or arguments.
type ProgramImportExecution struct {
	NetworkId   Id
	EntryId     Id
	ProgramId   Id
	RunId       Id
	MemberId    Id
	AgentId     Id
	EnclaveId   Id
	Incarnation uint64
	Tainted     bool
}

// The exact contents shown privately to the person, never a general grant.
// A Git write includes the object id and its authenticated predecessor.
type ProgramImportWrite struct {
	Execution   ProgramImportExecution
	Name        string
	Operation   string
	Arguments   []byte
	RepoId      Id
	Branch      string
	OldHead     string
	NewHead     string
	BaseChain   ProgramSha256
	BaseVersion uint64
	// A read that takes the person's private data into the import's container, from where it could leave (§7.8, §43.8).
	Private bool `json:",omitempty"`
}

// The host's decision is local to one consumed review and one program run.
type ProgramImportWriteUse struct {
	RequestId Id
	Digest    ProgramSha256
	NotAfter  time.Time
}

// The member host is responsible for the sealed request record, exact
// approval verification and atomic single use. An unanswered or declined
// request returns an error. Other calls never wait behind its review.
type ProgramImportWriteHost interface {
	CurrentImportRun(ctx context.Context) (*ProgramImportExecution, error)
	ImportBranchProtected(ctx context.Context, repoId Id, branch string) (bool, error)
	// Whether anything can leave the import's enclave now, by its egress in force or a rule letting it dial, never by
	// the egress signed at its install (QD-2062). What cannot be read reaches out.
	ImportReachesOut(ctx context.Context) bool
	ConsumeImportWrite(ctx context.Context, request ProgramImportWrite, digest ProgramSha256) (*ProgramImportWriteUse, error)
}

// A write host that also takes an import's pushed branch further, to its person's review and their git host. It is told
// once a push has committed, and answers a line for the import, or nothing: a host without it leaves the branch in the
// store.
type ProgramImportBranchHost interface {
	ImportBranchPushed(ctx context.Context, execution ProgramImportExecution, repoId Id, branch string, tip EvsGitOid) string
}

// Bound once when provisioning the enrolled enclave. Nothing in a tool
// call, RPC hello or supplied environment can install or clear this scope.
type ProgramImportWrites struct {
	name      string
	entryId   Id
	programId Id
	enclaveId Id
	networkId Id
	clock     Clock
	host      ProgramImportWriteHost
	// Whether a device is one of the member's own that may hold the import's link. Nil where none may.
	owner func(ctx context.Context, deviceId Id) bool
}

// Attach only to an enrolled runtime whose active version was read from
// the same member vault. A later replacement must provision a fresh host. The host answers on ownerId, the member's device.
func (self *ProgramSettings) ImportRuntimeSettings(ctx context.Context, ref *ProgramImportReference, networkId Id, ownerId Id, host ProgramImportWriteHost, clock Clock) (*ProgramSettings, error) {
	if self == nil || self.importStore == nil || host == nil || clock == nil || networkId == (Id{}) || ownerId == (Id{}) || self.importWrites != nil {
		return nil, ErrProgramImportUnavailable
	}
	version, err := self.importVersion(ctx, ref)
	if err != nil || version == nil {
		return nil, ErrProgramImportChanged
	}
	id, err := ParseId(ref.Enclave)
	if err != nil || id == (Id{}) {
		return nil, ErrProgramImportChanged
	}
	settings := *self
	scope := &ProgramImportWrites{name: ref.Name, entryId: version.EntryId, programId: version.Program.Id, enclaveId: id, networkId: networkId, clock: clock, host: host,
		owner: func(_ context.Context, deviceId Id) bool { return deviceId == ownerId }}
	settings.importWrites = func() *ProgramImportWrites { return scope }
	// A running import cannot install other programs or use the person's
	// release registry, even when its sponsor can.
	settings.importStore = nil
	settings.ImportHost = nil
	settings.TemplateHost = nil
	return &settings, nil
}

// A normal Sidecar has no import scope. A dedicated instance keeps it
// even when the runtime host can no longer supply a current decision.
func (self *Sidecar) ProgramImportWrites() *ProgramImportWrites {
	if self == nil || self.settings == nil || self.settings.Program == nil {
		return nil
	}
	if reserved := self.settings.Program.importReserved; reserved != nil {
		return reserved()
	}
	if self.settings.Program.importWrites == nil {
		return nil
	}
	if scope := self.settings.Program.importWrites(); scope != nil {
		return scope
	}
	// An unavailable binding still marks this instance as dedicated.
	return &ProgramImportWrites{}
}

// The write scope of an enclave's one container, which its daemon reserves before anything runs: whether the room is an
// import's is known only once its settings are read, and which run it is only while its owner's link stands. Until the
// first is known, and whenever the second is not, every write is refused. Safe for concurrent use.
type ProgramImportWritesHolder struct {
	stateLock sync.Mutex
	ordinary  bool
	scope     *ProgramImportWrites
	host      ProgramImportWriteHost
	clock     Clock
}

// Reserves the scope of a daemon's settings, before its Sidecar is made from them.
func (self *ProgramSettings) ReserveProgramImport(clock Clock) (*ProgramImportWritesHolder, error) {
	if self == nil || self.importWrites != nil || self.importReserved != nil || clock == nil {
		return nil, ErrProgramImportUnavailable
	}
	holder := &ProgramImportWritesHolder{clock: clock}
	self.importReserved = holder.current
	return holder, nil
}

// The room is an ordinary agents' enclave's, whose calls no import's scope holds. Once, and never after a bind.
func (self *ProgramImportWritesHolder) Release() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.scope == nil {
		self.ordinary = true
	}
}

// Nil for an ordinary room, else the bound scope, or one that refuses.
func (self *ProgramImportWritesHolder) current() *ProgramImportWrites {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.ordinary {
		return nil
	}
	if self.scope == nil {
		return &ProgramImportWrites{}
	}
	return self.scope
}

// Holds every call to host's answers for this installed import. Only a device that passes owner may hold its link.
func (self *ProgramImportWritesHolder) bind(name string, entryId, programId, enclaveId, networkId Id, host ProgramImportWriteHost, owner func(ctx context.Context, deviceId Id) bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.ordinary, self.host = false, host
	self.scope = &ProgramImportWrites{name: name, entryId: entryId, programId: programId, enclaveId: enclaveId, networkId: networkId, clock: self.clock, host: host,
		owner: owner}
}

// Refuses every write again once host's link ended, unless a newer link is bound. A nil host unbinds any.
func (self *ProgramImportWritesHolder) unbind(host ProgramImportWriteHost) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if host == nil || self.host == host {
		self.scope, self.host = nil, nil
	}
}

// The context key of what a held call does while its person decides (WithProgramImportWait).
type programImportWaitKey struct{}

// ctx whose held call runs wait as it begins to wait for the person, and wait's answer once they decided, before the
// call goes on. The caller's own limit on a call stands still between the two: the request's not_after is the wait's
// (K-126). An error of resume's ends the call unrun. A call held for a private input waits so too (HumanInput.resolve).
func WithProgramImportWait(ctx context.Context, wait func(ctx context.Context) (resume func() error)) context.Context {
	return context.WithValue(ctx, programImportWaitKey{}, wait)
}

// Begins the person's wait of the call ctx runs.
func programImportWait(ctx context.Context) (resume func() error) {
	if wait, ok := ctx.Value(programImportWaitKey{}).(func(ctx context.Context) (resume func() error)); ok && wait != nil {
		return wait(ctx)
	}
	return ctx.Err
}

// Verify the run on the enrolled incarnation immediately before a write.
func (self *ProgramImportWrites) current(ctx context.Context) (ProgramImportExecution, error) {
	if self == nil || self.host == nil || self.clock == nil || self.entryId == (Id{}) || self.enclaveId == (Id{}) || self.programId == (Id{}) ||
		self.networkId == (Id{}) || !isDnsLowerLdhLabel(self.name) {
		return ProgramImportExecution{}, ErrProgramImportHeld
	}
	active, err := self.host.CurrentImportRun(ctx)
	if err != nil || active == nil || !active.Tainted || active.RunId == (Id{}) || active.AgentId == (Id{}) || active.MemberId == (Id{}) ||
		active.EntryId != self.entryId || active.ProgramId != self.programId || active.NetworkId != self.networkId ||
		active.EnclaveId != self.enclaveId || active.Incarnation == 0 {
		return ProgramImportExecution{}, ErrProgramImportHeld
	}
	return *active, ctx.Err()
}

// Consume only the exact reviewed bytes, then reread authority and time.
func (self *ProgramImportWrites) decide(ctx context.Context, request ProgramImportWrite) (time.Time, error) {
	raw, err := programCanonicalJson(request)
	if err != nil {
		return time.Time{}, ErrProgramImportHeld
	}
	digest := sha256.Sum256(raw)
	use, err := self.host.ConsumeImportWrite(ctx, request, digest)
	if err != nil || use == nil || use.RequestId == (Id{}) || use.Digest != digest {
		return time.Time{}, ErrProgramImportHeld
	}
	current, err := self.current(ctx)
	if err != nil || current != request.Execution || !self.clock.Now().Before(use.NotAfter) {
		return time.Time{}, ErrProgramImportHeld
	}
	return use.NotAfter, ctx.Err()
}

// The installed catalogue defines tool names and tiers. A covered
// outward call still requires a personal decision on this exact payload.
func (self *ProgramImportWrites) Tool(ctx context.Context, networkId, runId Id, agentId *Id, name string, arguments []byte, write bool) error {
	_, err := self.AdmitTool(ctx, networkId, runId, agentId, name, arguments, write)
	return err
}

// Keep the exact run and the consumed deadline through a file upload.
// A later retry must never transfer this review to another run.
func (self *ProgramImportWrites) AdmitTool(ctx context.Context, networkId, runId Id, agentId *Id, name string, arguments []byte, write bool) (context.Context, error) {
	return self.AdmitCall(ctx, networkId, runId, agentId, name, arguments, write, false)
}

// AdmitTool for a call that may also read the person's private data: such a read waits for the person as a write does,
// unless the import's enclave doesn't reach out as the read is made, where the mark restricts nothing (§7.8, §43.8).
func (self *ProgramImportWrites) AdmitCall(ctx context.Context, networkId, runId Id, agentId *Id, name string, arguments []byte, write, private bool) (context.Context, error) {
	current, err := self.current(ctx)
	if err != nil || networkId != current.NetworkId || runId != current.RunId || agentId == nil || *agentId != current.AgentId ||
		name == "" || strings.HasPrefix(name, "enclave_") {
		return nil, ErrProgramImportHeld
	}
	switch name {
	case "agent_send", "agent_launch", "agent_prompt", "agent_broadcast", "evs_write", "evs_delete":
		write = true
	}
	private = private && self.host.ImportReachesOut(ctx)
	if !write && !private {
		return ctx, nil
	}
	if _, err := CanonicalJson(arguments); err != nil {
		return nil, ErrProgramImportHeld
	}
	expires, err := self.decide(ctx, ProgramImportWrite{Execution: current, Name: self.name, Operation: name, Arguments: bytes.Clone(arguments), Private: private})
	if err != nil {
		return nil, err
	}
	if name != "evs_write" && name != "evs_delete" {
		return ctx, nil
	}
	check := func() error {
		live, err := self.current(ctx)
		if err != nil || live != current || !self.clock.Now().Before(expires) {
			return ErrProgramImportHeld
		}
		return ctx.Err()
	}
	return context.WithValue(ctx, evsExecutionCheckKey{}, check), nil
}

// Only an EVS push to the active import's own ordinary branch skips the
// personal park. The existing grant and verified-head checks still apply.
func (self *ProgramImportWrites) push(ctx context.Context, repoId Id, branch string, old *EvsGitOid, next EvsGitOid, version uint64, chain ProgramSha256) (func() error, error) {
	active, err := self.current(ctx)
	if err != nil {
		return nil, err
	}
	return self.pushFor(ctx, active, repoId, branch, old, next, version, chain)
}

// Match the execution captured before the command, even on a new branch.
func (self *ProgramImportWrites) pushFor(ctx context.Context, active ProgramImportExecution, repoId Id, branch string, old *EvsGitOid, next EvsGitOid, version uint64, chain ProgramSha256) (func() error, error) {
	current, err := self.current(ctx)
	if err != nil || current != active || repoId == (Id{}) || next == (EvsGitOid{}) || GitCheckRefName(GitBranchPrefix+branch) != nil {
		return nil, ErrProgramImportHeld
	}
	protected, err := self.host.ImportBranchProtected(ctx, repoId, branch)
	if err != nil || protected {
		return nil, ErrProgramImportHeld
	}
	var expires time.Time
	if !strings.HasPrefix(branch, "ur/"+self.name+"/") {
		request := ProgramImportWrite{Execution: current, Name: self.name, Operation: "git.push", RepoId: repoId, Branch: branch, NewHead: next.String(), BaseVersion: version, BaseChain: chain}
		if old != nil {
			request.OldHead = old.String()
		}
		expires, err = self.decide(ctx, request)
		if err != nil {
			return nil, err
		}
	}
	// A long upload can cross the decision deadline, a change of host
	// protections or a new run. Check again before each attempted POST.
	check := func() error {
		protected, err := self.host.ImportBranchProtected(ctx, repoId, branch)
		if err != nil || protected {
			return ErrProgramImportHeld
		}
		live, err := self.current(ctx)
		if err != nil || live != current || !expires.IsZero() && !self.clock.Now().Before(expires) {
			return ErrProgramImportHeld
		}
		return ctx.Err()
	}
	return check, check()
}

// The device that signed a push of an import's work: tainted, naming the import's agent, and of no commits from outside
// the network. False for any other push; whose device it is remains the caller's to check, since a name alone is no proof.
func programImportPusher(statement *EvsStatement, provenance *EvsPushProvenance, agentId Id) (Id, bool) {
	if statement == nil || statement.Push == nil || provenance == nil || provenance.Refused || provenance.Imported || !provenance.Tainted ||
		provenance.AgentId == nil || *provenance.AgentId != agentId || agentId == (Id{}) {
		return Id{}, false
	}
	signer, err := IdFromBytes(statement.Push.GetSignerSidecarId())
	return signer, err == nil && signer != (Id{})
}

// The devices an enclave has run as, from its sponsor's signed settings.
func enclaveIncarnationDevices(file *EnclaveSettingsFile) []Id {
	devices := []Id{}
	for _, incarnation := range file.Incarnations {
		if incarnation != nil && incarnation.SidecarId != nil {
			devices = append(devices, *incarnation.SidecarId)
		}
	}
	return devices
}
