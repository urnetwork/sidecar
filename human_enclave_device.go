//go:build !ios_extension && !sidecar_http && !js

// The device's side of ur bash and enclave_exec (DESIGN-COMPUTE §37.16): it picks the person's own agents' enclave from
// their signed settings, checks its evidence, its registered keys and the provider's disclosure, and runs the command
// over the evidence-bound SSH session, on no other path. In order:
//
//	enclave   the one the call names, else the person's only running agents' enclave
//	taint     an attached run takes the untrusted-data taint before the dialog and before the command
//	key       the ReaderKey gkm serves for the incarnation, signed by the identity key its provisioning evidence names
//	approval  a call with stand-ins is approved by its dialog's Submit (§37.15). One without, from an attached run whose
//	          command can reach out, asks for kind 24 as ssh_exec's does (§7.8)
//	run       each value is sealed to that key for this one command (human_private.go), and the enclave runs it beside
//	          its agents' container under the Harness's default bash limit
//
// An enclave that gave no attestation takes no such command.
package sidecar

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	errHumanEnclaveSeveral  = &humanEnclaveRefusal{reason: "you have more than one enclave running; name one with --enclave"}
	errHumanEnclaveUnproved = &humanEnclaveRefusal{reason: "this enclave gave no attestation, so no private input goes to it"}
	errHumanEnclaveKey      = &humanEnclaveRefusal{reason: "this enclave has no ReaderKey its evidence proves, so no private input goes to it"}
	errHumanEnclaveSecret   = &humanEnclaveRefusal{reason: "the command holds a secret of this device; use a stand-in for it"}
	errHumanEnclaveCommand  = &humanEnclaveRefusal{reason: "the command is empty, too long or not text"}
	errHumanEnclaveValues   = &humanEnclaveRefusal{reason: "the private input is too long for one command"}
	errHumanEnclaveApproval = &humanEnclaveRefusal{reason: "the command was not approved"}
	errHumanEnclaveUnknown  = &humanEnclaveRefusal{reason: "this device could not check your enclave yet; try again in a moment"}
	errHumanEnclaveAway     = &humanEnclaveRefusal{reason: "the enclave can't be reached now, or it did not confirm the command"}
)

// Every native build that dials an enclave has this host. A page has none.
func init() {
	humanEnclaveDeviceHost = func(core *Sidecar, person bool) HumanEnclaveHost {
		return &humanEnclaveDevice{core: core, person: person}
	}
}

// One caller's host: the person's own command, an attached run's, or one call of this device's own Harness.
type humanEnclaveDevice struct {
	core   *Sidecar
	person bool
	// The Harness call's own authority, which ends with the call's run. Nil for the other two.
	harness *EnclaveTools
}

// Whether the Harness call's authority is this very request's: its device, run and agent, for a command its person is
// asked about. One that asks nothing goes by ssh_exec's own path.
func (self *humanEnclaveDevice) harnessCall(request *HumanInputRequest, asks int) bool {
	return !self.person && self.harness.core == self.core && self.harness.run == request.RunId && self.harness.agent == request.AgentId && asks != 0
}

// The person's agents' enclave the command goes to. A name is only ever one of their own signed settings'.
func (self *humanEnclaveDevice) name(ctx context.Context, typed string) (string, error) {
	if typed != "" {
		if self.person {
			return self.core.typedEnclaveName(ctx, typed), nil
		}
		return typed, nil
	}
	store, err := self.core.EnclaveSettingsStore()
	if err != nil || store == nil {
		return "", ErrHumanInputEnclave
	}
	return humanEnclaveDefault(ctx, store)
}

// The person's only running agents' enclave by their signed settings. None is chosen for them where several run.
func humanEnclaveDefault(ctx context.Context, store *EnclaveSettingsStore) (string, error) {
	running := []string{}
	if err := store.walk(ctx, func(file *EnclaveSettingsFile) error {
		if file.Role != "agents" || len(file.Incarnations) == 0 {
			return nil
		}
		if last := file.Incarnations[len(file.Incarnations)-1]; last != nil && last.Step == EnclaveStepRunning {
			running = append(running, file.Name)
		}
		return nil
	}); err != nil || len(running) == 0 {
		return "", ErrHumanInputEnclave
	}
	if 1 < len(running) {
		return "", errHumanEnclaveSeveral
	}
	return running[0], nil
}

// Why no route to the enclave called name stands: the ordinary refusal unless the person's own signed settings hold an
// enclave of that name, which this device then could not check.
func humanEnclaveUnresolved(ctx context.Context, store *EnclaveSettingsStore, name string) error {
	if store == nil {
		return ErrHumanInputEnclave
	}
	if id, err := store.ResolveName(ctx, name); err != nil || id == (Id{}) {
		return ErrHumanInputEnclave
	}
	return errHumanEnclaveUnknown
}

// The incarnation's newest ReaderKey, held to the identity key its provisioning evidence names. gkm serves it and is
// trusted for neither.
func (self *humanEnclaveDevice) readerKey(ctx context.Context, route *sshCommandRoute) (*GkmReaderKey, error) {
	host := &deviceSealSidecarHost{sidecar: self.core, gkmSettings: self.core.settings.Gkm}
	return humanEnclaveReaderKey(ctx, host, route.read.vaultId, route.target.writer, route.grant.enclave.keys.GetIdentityPublicKey(), clockOrReal(self.core.clock))
}

// The ReaderKey host serves for writer, where writer's identity key is the one proved names by its hash.
func humanEnclaveReaderKey(ctx context.Context, host deviceSealHost, vaultId Id, writer Id, proved []byte, clock Clock) (*GkmReaderKey, error) {
	identityKey, err := host.identityKey(writer)
	if err != nil || len(identityKey) == 0 {
		return nil, errHumanEnclaveKey
	}
	hash := bridge.SigningKeyHash(identityKey)
	if !bytes.Equal(hash[:], proved) {
		return nil, errHumanEnclaveKey
	}
	served, err := host.servedReaderKeys(ctx, vaultId, []Id{writer})
	if err != nil || len(served) != 1 || served[0] == nil || len(served[0].GetBody()) == 0 {
		return nil, errHumanEnclaveKey
	}
	key, err := CheckGkmReaderKey(served[0], writer, identityKey, clock.Now().UnixMilli())
	if err != nil {
		return nil, errHumanEnclaveKey
	}
	return key, nil
}

// See HumanEnclaveHost. Nothing is asked of the person and nothing is dialed until every check here holds.
func (self *humanEnclaveDevice) Begin(ctx context.Context, request HumanInputRequest, enclave string) (HumanEnclaveSession, error) {
	core := self.core
	if core == nil || core.settings == nil || core.settings.Ssh == nil || core.settings.Harness == nil || ctx.Err() != nil {
		return nil, ErrHumanInputEnclave
	}
	found, err := humanStandIns(request.Call)
	if err != nil {
		return nil, ErrHumanInputField
	}
	limit, err := harnessBashTimeout(core.settings.Harness, nil)
	if err != nil || !sshCommandTextValid(core.settings.Ssh, request.Call) || !sshCommandLimit(core.settings.Harness, uint32(limit/time.Second)) {
		return nil, errHumanEnclaveCommand
	}
	name, err := self.name(ctx, enclave)
	if err != nil {
		return nil, err
	}
	op := sshOperation{operation: "private", user: "agent", exec: sshExecFields{Command: request.Call}, timeout: uint32(limit / time.Second)}
	matcher, err := core.SecretMatcher()
	if err != nil {
		return nil, ErrHumanInputEnclave
	}
	if !op.safeCommand(matcher) {
		return nil, errHumanEnclaveSecret
	}
	command := &humanEnclaveCommand{core: core, asks: len(found)}
	switch {
	case self.harness != nil:
		if !self.harnessCall(&request, command.asks) {
			return nil, ErrHumanInputEnclave
		}
		command.tools = self.harness
	case !self.person:
		if request.AgentId == (Id{}) {
			return nil, ErrHumanInputEnclave
		}
		runs, err := core.Runs()
		if err != nil || runs == nil {
			return nil, ErrHumanInputEnclave
		}
		command.tools, err = core.EnclaveTools(ctx, request.RunId, request.AgentId, func(ctx context.Context) bool { return ctx.Err() == nil },
			func(ctx context.Context, reason RunTaintReason) error { return runs.Taint(ctx, request.RunId, reason) })
		if err != nil {
			return nil, ErrHumanInputEnclave
		}
	}
	if command.tools != nil {
		// what comes back is the enclave's, so the run is tainted before anything is asked or sent (§7.8)
		if err := command.tools.taint(ctx, RunTaintUntrustedData); err != nil {
			return nil, ErrHumanInputEnclave
		}
	}
	command.route, err = core.resolveSshCommand(ctx, name, "agent")
	if err != nil {
		store, _ := core.EnclaveSettingsStore()
		return nil, humanEnclaveUnresolved(ctx, store, name)
	}
	if command.route.grant.enclave.result == nil {
		return nil, errHumanEnclaveUnproved
	}
	command.view, err = command.route.reach(ctx)
	if err != nil {
		return nil, errHumanEnclaveMoved
	}
	command.disclosure, err = (&EnclaveTools{core: core}).disclosure(ctx, command.view.enclave.GetProvider())
	if err != nil {
		return nil, err
	}
	op.egress, op.dials, op.key = command.view.mode, command.view.dials, make([]byte, sha256.Size)
	if _, err := rand.Read(op.key); err != nil {
		return nil, ErrHumanInputEnclave
	}
	command.op = op
	if command.asks != 0 {
		command.key, err = self.readerKey(ctx, command.route)
		if err != nil {
			return nil, err
		}
	}
	command.destination = HumanDestination{Origin: name, EnclaveId: command.route.target.EnclaveId, IncarnationId: command.route.target.writer,
		Provider: command.view.enclave.GetProvider(), Label: command.view.enclave.GetLabel(), Egress: string(command.view.mode)}
	command.ctx, command.cancel = context.WithCancel(ctx)
	if !command.current(command.ctx) {
		command.cancel()
		return nil, errHumanEnclaveMoved
	}
	return command, nil
}

// One command to one incarnation, from its checks to its result. A newer configuration, setting, disclosure or
// incarnation ends it.
type humanEnclaveCommand struct {
	core   *Sidecar
	ctx    context.Context
	cancel context.CancelFunc
	// Nil for the person's own command.
	tools       *EnclaveTools
	route       *sshCommandRoute
	view        *harnessCrossingView
	disclosure  uint32
	key         *GkmReaderKey
	op          sshOperation
	asks        int
	destination HumanDestination
	lock        sync.Mutex
	truncated   bool
	timedOut    bool
}

var _ HumanEnclaveOutcome = (*humanEnclaveCommand)(nil)

// The reviewed destination, or none once it stopped being current.
func (self *humanEnclaveCommand) Destination() HumanDestination {
	if !self.current(self.ctx) {
		return HumanDestination{}
	}
	return self.destination
}

// See HumanEnclaveSession.
func (self *humanEnclaveCommand) Close() {
	self.cancel()
}

// See HumanEnclaveOutcome.
func (self *humanEnclaveCommand) Outcome() (truncated bool, timedOut bool) {
	self.lock.Lock()
	defer self.lock.Unlock()
	return self.truncated, self.timedOut
}

// Whether the same enclave, incarnation, provider terms and reach that were shown still serve, and the run is live.
func (self *humanEnclaveCommand) current(ctx context.Context) bool {
	if ctx == nil || ctx.Err() != nil || self.tools != nil && self.tools.current(ctx) == nil {
		return false
	}
	version, err := (&EnclaveTools{core: self.core}).disclosure(ctx, self.view.enclave.GetProvider())
	if err != nil || version != self.disclosure {
		return false
	}
	view, err := self.route.reach(ctx)
	return err == nil && view.guest == self.view.guest && view.sponsor == self.view.sponsor && view.mode == self.view.mode && view.dials == self.view.dials &&
		Id(view.enclave.GetEnclaveId()) == self.destination.EnclaveId && view.enclave.GetIncarnation() == self.view.enclave.GetIncarnation() &&
		view.enclave.GetProvider() == self.destination.Provider && view.enclave.GetLabel() == self.destination.Label && view.enclave.GetName() == self.destination.Origin
}

// Seals the values to the enclave for this one command of origin's. The caller clears them.
func (self *humanEnclaveCommand) seal(op *sshOperation, origin *HarnessOrigin, values [][]byte) error {
	if len(values) == 0 {
		return nil
	}
	if self.key == nil || self.key.Body.GetNotAfter() <= clockOrReal(self.core.clock).Now().UnixMilli() {
		return errHumanEnclaveKey
	}
	action, err := self.route.grant.commandAction(op.key, origin)
	if err != nil {
		return ErrHumanInputEnclave
	}
	op.private.reader, op.private.count = self.key.KeySha256, uint32(len(values))
	op.private.sealed, err = sealHumanPrivate(self.core.settings.Ssh, self.key.PublicKey, op.privateBinding(action), values)
	if err != nil {
		return errHumanEnclaveValues
	}
	return nil
}

// Reads each value whole, one byte past the settings' most at the most, so a longer one is refused and never cut. Each
// has one buffer of that size, since a buffer that grew would leave the start of a value behind uncleared.
func (self *humanEnclaveCommand) values(descriptors []io.Reader) ([][]byte, error) {
	values := [][]byte{}
	for _, descriptor := range descriptors {
		buffer := make([]byte, max(0, self.core.settings.Ssh.ExecPrivateMaxByteCount)+1)
		count, err := io.ReadFull(descriptor, buffer)
		values = append(values, buffer[:count])
		if count == 0 || err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
			clearHumanPrivate(values)
			return nil, ErrHumanInputEnclave
		}
	}
	return values, nil
}

// See HumanEnclaveSession. The command text names descriptors where the call had stand-ins.
func (self *humanEnclaveCommand) Run(ctx context.Context, command string, descriptors []io.Reader) ([]byte, []byte, int, error) {
	if len(descriptors) != self.asks || !sshCommandTextValid(self.core.settings.Ssh, command) {
		return nil, nil, 0, ErrHumanInputEnclave
	}
	if !self.current(ctx) {
		return nil, nil, 0, errHumanEnclaveMoved
	}
	values, err := self.values(descriptors)
	if err != nil {
		return nil, nil, 0, err
	}
	defer clearHumanPrivate(values)
	op := self.op
	op.exec.Command = command
	run := self.runAttached
	if self.tools == nil {
		run = self.runPerson
	}
	result, begun, err := run(ctx, &op, values)
	if err != nil {
		return nil, nil, 0, humanEnclaveFailure(err, begun)
	}
	self.lock.Lock()
	self.truncated, self.timedOut = result.Truncated, result.TimedOut
	self.lock.Unlock()
	return []byte(result.Stdout), []byte(result.Stderr), int(result.ExitCode), nil
}

// What the caller hears of a command that gave no result: whether the enclave can have run it, and nothing more. begun
// says that the enclave confirmed its start, after which no other reason is the one to read.
func humanEnclaveFailure(err error, begun bool) error {
	if begun {
		return ErrHumanBashLost
	}
	var refusal *humanEnclaveRefusal
	if errors.As(err, &refusal) {
		return refusal
	}
	if errors.Is(err, errSshCommandUnconfirmed) {
		return errHumanEnclaveAway
	}
	return fmt.Errorf("%w: %w", ErrHumanInputEnclave, err)
}

// The person's own command, which no run stands behind. begun says whether the enclave confirmed its start.
func (self *humanEnclaveCommand) runPerson(ctx context.Context, op *sshOperation, values [][]byte) (result *SshExecResult, begun bool, err error) {
	origin := HarnessPersonOrigin()
	if err := self.seal(op, origin, values); err != nil {
		return nil, false, err
	}
	started := &atomic.Bool{}
	call := &sshCommandCall{core: self.core, route: self.route, op: *op, origin: origin, current: self.current, begun: started}
	result, err = call.do(ctx)
	return result, started.Load(), err
}

// An attached run's command: approved by its dialog's Submit, or by kind 24 where it can reach out and asked no dialog.
func (self *humanEnclaveCommand) runAttached(ctx context.Context, op *sshOperation, values [][]byte) (result *SshExecResult, begun bool, err error) {
	tools := self.tools
	file := tools.current(ctx)
	if file == nil || !file.Tainted || !slices.Contains(file.TaintReasons, RunTaintUntrustedData) {
		return nil, false, ErrSshCommandRefused
	}
	if err := self.seal(op, HarnessRunOrigin(tools.run, tools.agent, file.Tainted), values); err != nil {
		return nil, false, err
	}
	tool := &SshExecTool{tools: tools, tool: "enclave_exec", route: self.route, reach: self.view, run: file, op: *op, disclosure: self.disclosure,
		submitted: len(values) != 0}
	var outcome *SidecarOutcome
	if !tool.submitted && sshExecOutward(file, self.view) {
		if tool.request, err = tool.action(); err != nil {
			return nil, false, err
		}
		if outcome, err = sshRunApproval(ctx, self.core, tool.Approval(), tool.tool, tools.run, tools.agent); err != nil {
			return nil, tool.begun.Load(), errHumanEnclaveApproval
		}
		if changed := harnessYesChangedOf(outcome); changed != nil {
			// nothing was sent, and the next try of the same command asks with a new card
			return nil, false, &humanEnclaveRefusal{reason: changed.Error()}
		}
	}
	result, err = tool.Finish(ctx, outcome)
	return result, tool.begun.Load(), err
}
