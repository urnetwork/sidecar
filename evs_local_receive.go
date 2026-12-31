//go:build !sidecar_http && !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// The receive path (DESIGN-DETAILS 8.2.8, 8.2.9, 8.5; EVS1-M2-36): stock git pushes to a mount's bare repository, and
// the daemon answers each ref update after evs does, through the pre-receive and proc-receive hooks
// (evs_local_hook.go).
//
//	pre-receive    refuses the whole push, printing why, for an update of a ref outside refs/heads/ and refs/tags/;
//	               one bringing a new commit (8.2.3's C) whose committer is no client of this sidecar, printing
//	               git's and jj's commands for both config values and naming `ur evs import`; and a new commit or
//	               tree that is not canonical, a tree the reader refuses or a blob past ReceiveBlobMaxByteCount,
//	               §11.19's 2 GiB. It reads the quarantined objects.
//	proc-receive   git's protocol, version 1 and no atomic, each update answered on its own, ReceiveRefCount at once
//
//	a shared ref   refused before any evs write as `ng <r> <reason>`: a name only branches and tags reach, a reserved
//	               name (erasure, ur/index, ur/lfs), another sidecar's owned ref, a ref in file mode, which has no
//	               commits, with the tools that change its files, a standing tag, a tag of a non-commit, anything but a deletion of a ref stopped at a refused version; then P_r within
//	               ReceiveWaitTimeout (else busy); under L_r settle, the local ref held to old (else
//	               non-fast-forward), the journal's RECEIVED, and (b, E) read; publish, journaling each attempt SENT
//	               before its first POST; then `ok` once the push id is in the history and the local ref moved,
//	               `non-fast-forward` only when the tip moved and no attempt is in the history, `remote outcome
//	               pending` with the outcome unknown, `busy` past ReceiveWaitTimeout with nothing live, `too slow` at
//	               ReceivePublishTimeout, `storage full` where the store's device has no room, `storage is moving` on
//	               the device that holds a store on its way elsewhere, and `<CODE>` otherwise
//	an owned ref   ur/<this sidecar>/...: accepted at once: the journal's RECEIVED, git update-ref new old, LOCAL, ok;
//	               then the queue, QueueFirstDelay after and once per QueueInterval, one push for everything queued;
//	               a final refusal, evs's or the token exchange's refusal of the push's scope for good, holds the
//	               queue until the local ref moves or `ur evs retry`; so does no enrolled client, offline, which a
//	               reconnect, the next client generation's start, also releases (`no enrolled client`). A ref under
//	               ur/<this sidecar>/import/ takes only its deletion, refused before the journal as `import helper`
//	away           on Community, a shared ref's update whose publish, or the git-lfs check before it, meets the store's
//	               holder away (EVS_HOLDER_OFFLINE) with nothing sent, or a store that is changing hands and refuses it
//	               (MOVING, MOVED; §11.13), is accepted as an owned ref's is (§11.11's queue
//	               row; STORAGE-814 T46): git update-ref new old, LOCAL, ok; a later update of the ref queues behind
//	               it so, in the order made; the queue publishes them once the holder answers, asking again every
//	               EvsSettings.QueueRetryInterval meanwhile, an owned ref's queue alike, and a tip another device moved
//	               meanwhile answers 412 TIP, settle moving the commits to a conflict branch. Their count is the write
//	               queue's status's git updates (evs_queue.go)
//	moved          an update that is on its way as the device goes over to another store, nothing of it taken by the one it was
//	               for, which may answer no more by then, is taken again for the store now in use, by the row that applies there: git hears `ok` where that
//	               one is another device's and away, and never that the store changed (§11.13). One that the store took
//	               before it went over is read back at its next holder, whether git still waits or an answer was lost, and
//	               what an owned ref queued while this device or our servers held the store waits for that holder
//	removed        a device that knows it is out of the network can deliver nothing it queues, so no row above takes a push
//	               there, and one that its own removal cut off as it was sent is refused, in the words of the device's next
//	               push: `this computer is no longer one of the network's devices` (§11.11's queue row). The store that the
//	               device holds itself takes pushes as ever
//	refused        the store's holder is there and refuses this device, as one that its log has removed or suspended: a push
//	               is refused too, `the device that keeps this repo doesn't let this computer in`, though the device hasn't
//	               read of its removal, since the queue is for a holder that is away
//	restart        stale git lock files removed; journals read; RECEIVED settled (shared deleted; owned moved when its
//	               local ref is still old, then LOCAL); settle where applied_tip is not the tip; resolve for each SENT
//	               (evs_local_journal.go); a conflict branch with no journal queued; then listeners open
//
// SEGMENT_GONE, 429 and GATE_CLOSED never reach git as non-fast-forward; `ok` comes only after the local ref moved;
// each ref reports its own status and `git push --atomic` fails before any write (receive.advertiseAtomic false). No
// statement is sent again after a restart.
//
// Under a general repo's prefix rules (DESIGN-DETAILS 8.2.8, 16.2.7; QD-801) publish's own check answers before any
// request to evs, the journal's update deleted and nothing sent: `ng <r> prefix rule: <path>`, the first refused file
// in the tree reader's order; `prefix rule: pending` or `update` for a set this device cannot read, at the check or
// where a 409's replay waits on one; `prefix rule: tainted paths` for a tainted token path it holds no name for; and
// for a new shared ref, `prefix rule: no shared base: <path>` and `prefix rule: not a shared branch's tip: <path>`; a merge
// into a shared branch is told what to do instead.
// The path is the client's own, printed to its own git client and written to no log (I-13). An owned ref asks nothing.
// Of one git push the tag updates are published after every branch update has been answered, each group
// ReceiveRefCount at once, so a tag finds its proof in the tip index the branch's applied version wrote; the order
// holds with or without a rule set.
//
// Desktop legs only. Safe for concurrent use.

package sidecar

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The zero oid git names none by.
const evsGitZeroOidText = "0000000000000000000000000000000000000000"

// One mount's receive path and owned refs' queue.
type EvsGitReceiver struct {
	mounts   *EvsMounts
	mount    *EvsLocalRepo
	client   *EvsClient
	repo     *EvsRepo
	engine   *EvsGitSyncEngine
	settings *EvsSettings
	clock    Clock

	stateLock sync.Mutex
	// each owned ref's next push time, and the queue loop's wake
	queueDue    map[Id]time.Time
	queueWakeup chan struct{}
	// the last push the queue made per ref, which QueueInterval spaces
	queuedAt map[Id]time.Time
	// a client generation began since the queue's last round, whose next round releases the holds offline left
	// (reconnected)
	reconnectDue bool
	// the refs whose restart steps did not end, as on a full disk, each with what the restart found: a round from
	// recoverAt on tries them again (recoverOwed)
	recoverRefs map[Id]*evsGitRestart
	recoverAt   time.Time
	// when the restart began, until the refs that had a journal are listed; 0 then
	restartMs int64
	// why the last try failed, which is logged once
	recoverSaid string
	// the refs that had a journal at the restart, until the conflict branches that had none are queued; nil then
	restartRefIds map[Id]bool
	// the repo's git-lfs store, which the tip check reads and touches (evs_lfs_tipcheck.go); made at first use
	lfs *EvsLfsStore
}

// The receiver of mount.
func newEvsGitReceiver(mounts *EvsMounts, mount *EvsLocalRepo) *EvsGitReceiver {
	self := &EvsGitReceiver{
		mounts: mounts, mount: mount, client: mounts.client, repo: mounts.client.Repo(mount.RepoId), engine: mount.sync,
		settings: mounts.client.settings, clock: mounts.client.clock, queueDue: map[Id]time.Time{},
		queueWakeup: make(chan struct{}, 1), queuedAt: map[Id]time.Time{}, recoverRefs: map[Id]*evsGitRestart{},
	}
	mount.sync.setQueueWake(func(refId Id) { self.queue(refId, 0) })
	return self
}

// What git shows of a push to a device whose identity ended, as a sign-out, a start over or a close ends it.
const evsGitNoIdentity = "this device is signed out or closing"

// This sidecar's clients, whose commits a push may carry as new: the host's Sidecar.ClientIds, else this client, and none
// once the device left its network.
func (self *EvsGitReceiver) ownClient() func(clientId Id) bool {
	clientIds := []Id{}
	if identity := self.client.args.Identity(); identity != nil {
		clientIds = append(clientIds, identity.ClientId)
	}
	if lookup := self.mounts.ownClients(); lookup != nil {
		if listed, err := lookup(); err == nil {
			clientIds = listed
		}
	}
	return func(clientId Id) bool {
		return slices.Contains(clientIds, clientId)
	}
}

// pre-receive: see the file header. It answers the hook's exit code.
func (self *EvsGitReceiver) preReceive(ctx context.Context, session *EvsGitReceiveSession, header *EvsGitHookHeader, stdin io.Reader, stdout io.Writer, stderr io.Writer) int {
	refuse := func(format string, values ...any) int {
		fmt.Fprintf(stderr, "ur: "+format+"\n", values...)
		return 1
	}
	if _, err := session.runsTainted(); err != nil {
		return refuse("%v", err)
	}
	env, err := self.mount.quarantineEnvironment(header)
	if err != nil {
		return refuse("%v", err)
	}
	objects, err := self.mount.objectsWith(ctx, env)
	if err != nil {
		return refuse("the pushed objects cannot be read: %v", err)
	}
	defer objects.Close()
	own := self.ownClient()
	identity := self.client.args.Identity()
	if identity == nil {
		return refuse(evsGitNoIdentity)
	}
	scanner := bufio.NewScanner(stdin)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) != 3 {
			return refuse("pre-receive read an update it cannot parse")
		}
		oldText, newText, gitRef := fields[0], fields[1], fields[2]
		if !strings.HasPrefix(gitRef, evsGitBranchPrefix) && !strings.HasPrefix(gitRef, evsGitTagPrefix) {
			return refuse("%s is no branch or tag: only refs/heads/ and refs/tags/ reach evs", gitRef)
		}
		if newText == evsGitZeroOidText {
			continue
		}
		newOid, err := evsGitOidDecodeHex([]byte(newText))
		if err != nil {
			return refuse("%s: an update to no oid", gitRef)
		}
		peeled, _, err := evsGitPeel(ctx, objects, newOid)
		if err != nil {
			return refuse("%s: %v", gitRef, err)
		}
		args := []string{"rev-list", "--topo-order", "--reverse", peeled.String(), "--not"}
		if oldText != evsGitZeroOidText {
			args = append(args, oldText)
		}
		args = append(args, "--glob="+evsLocalEvsRefPrefix+"*")
		out, err := self.mount.git.RunWith(ctx, &EvsGitRunArgs{Dir: self.mount.BareDir, Args: args, Env: env})
		if err != nil {
			return refuse("%s: the pushed history cannot be walked", gitRef)
		}
		for _, line := range strings.Fields(string(out)) {
			oid, err := evsGitOidDecodeHex([]byte(line))
			if err != nil {
				return refuse("%s: rev-list answered no oid", gitRef)
			}
			sealed, _, err := evsGitSealCommit(ctx, objects, oid)
			if err != nil {
				return refuse("%s: commit %s: %v", gitRef, oid, err)
			}
			if err := evsGitCheckNewCommit(oid, sealed, own); err != nil {
				decoded, decodeErr := EvsGitCommitDecode(sealed.GetObject())
				found := "unreadable"
				if decodeErr == nil {
					found = string(decoded.Committer)
				}
				label := session.Mount.AgentLabel
				// jj reads none of git's committer settings, so its own commands stand beside them
				jj := EvsJjSettingsOf(&EvsJjIdentity{ClientId: identity.ClientId, SidecarId: identity.SidecarId, AgentLabel: label})
				return refuse("%s: %v\n  its committer is %s\n  this sidecar's is: git config committer.name '%s' and git config committer.email '%s'\n"+
					"  in jj: %s and %s\n  or ur jj setup, which also restates the changes already made\n"+
					"  history by others goes in with ur evs import", gitRef, err, found, label, SidecarCommitterEmail(identity.ClientId),
					jj[0].Command(), jj[1].Command())
			}
			for _, change := range sealed.GetChanges() {
				if len(change.GetGitOid()) == 0 || change.GetMode() == EvsGitModeGitlink {
					continue
				}
				size, err := objects.size(EvsGitOid(change.GetGitOid()))
				if err != nil {
					return refuse("%s: commit %s names a blob it does not bring", gitRef, oid)
				}
				if self.settings.ReceiveBlobMaxByteCount < size {
					return refuse("%s: commit %s brings a blob of %d bytes, past the %d a file may hold", gitRef, oid, size,
						self.settings.ReceiveBlobMaxByteCount)
				}
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return refuse("pre-receive's input: %v", err)
	}
	return 0
}

// A mount's objects read through one cat-file --batch and one --batch-check with env added: the quarantine's for a
// hook. The caller closes it.
type evsLocalHookObjects struct {
	*EvsLocalObjects
	check   *EvsGitProcess
	checked *bufio.Reader
}

// Starts the readers.
func (self *EvsLocalRepo) objectsWith(ctx context.Context, env []string) (*evsLocalHookObjects, error) {
	process, err := self.git.StartWith(ctx, self.BareDir, env, "cat-file", "--batch")
	if err != nil {
		return nil, err
	}
	check, err := self.git.StartWith(ctx, self.BareDir, env, "cat-file", "--batch-check")
	if err != nil {
		process.Close()
		return nil, err
	}
	return &evsLocalHookObjects{
		EvsLocalObjects: newEvsLocalObjects(process, self.git.settings),
		check:           check, checked: bufio.NewReader(check.Stdout),
	}, nil
}

// Ends both readers.
func (self *evsLocalHookObjects) Close() error {
	self.check.Close()
	return self.EvsLocalObjects.Close()
}

// An object's size, by --batch-check.
func (self *evsLocalHookObjects) size(oid EvsGitOid) (int64, error) {
	if _, err := io.WriteString(self.check.Stdin, oid.String()+"\n"); err != nil {
		return 0, err
	}
	line, err := self.checked.ReadString('\n')
	if err != nil {
		return 0, err
	}
	fields := strings.Fields(line)
	if len(fields) != 3 || fields[0] != oid.String() {
		return 0, ErrEvsGitObjectMissing
	}
	var size int64
	if _, err := fmt.Sscan(fields[2], &size); err != nil {
		return 0, err
	}
	return size, nil
}

// One update proc-receive was given, and the lines its answer prints to the pusher's terminal before the report.
type evsGitReceiveCommand struct {
	gitRef string
	old    *EvsGitOid
	new    *EvsGitOid
	lines  []string
	// True once this command durably joined the Community queue, before its remote outcome is known.
	queued bool
	// The device went over to another store while this command was on its way, and the store it was for took nothing of it.
	storeLeft bool
	// The writing run's tainted bit and its agent, which the push's sealed provenance carries
	// (EvsLocalPublishArgs.RunTainted, AgentId): WriteAtTip's. A git client's push names no agent, and the bit is that of
	// the runs the daemon found above the client (EvsGitReceiveSession.runs).
	runTainted bool
	agentId    *Id
}

// proc-receive: git's protocol (gitprotocol-common's pkt-lines; githooks(5)'s proc-receive): the version, the
// commands, each answered on its own, ReceiveRefCount at once, then every status in the commands' order.
func (self *EvsGitReceiver) procReceive(ctx context.Context, session *EvsGitReceiveSession, stdin io.Reader, stdout io.Writer, stderr io.Writer) int {
	fail := func(format string, values ...any) int {
		fmt.Fprintf(stderr, "ur: "+format+"\n", values...)
		return 1
	}
	reader := NewEvsPktLineReader(stdin)
	write := func(lines ...EvsPktLine) error {
		for _, line := range lines {
			encoded, err := line.Encode()
			if err != nil {
				return err
			}
			if _, err := stdout.Write(encoded); err != nil {
				return err
			}
		}
		return nil
	}
	readUntilFlush := func() ([][]byte, error) {
		lines := [][]byte{}
		for {
			line, err := reader.Next()
			if err != nil {
				return nil, err
			}
			if line.Kind == EvsPktLineFlush {
				return lines, nil
			}
			lines = append(lines, bytes.Clone(line.Text()))
		}
	}
	versions, err := readUntilFlush()
	if err != nil || len(versions) == 0 || !bytes.HasPrefix(versions[0], []byte("version=1")) {
		return fail("proc-receive's version negotiation failed")
	}
	// version 1 and no capability: no push-options, no atomic
	if err := write(EvsPktLine{Kind: EvsPktLineData, Payload: []byte("version=1\n")}, EvsPktLine{Kind: EvsPktLineFlush}); err != nil {
		return fail("proc-receive's version line: %v", err)
	}
	lines, err := readUntilFlush()
	if err != nil {
		return fail("proc-receive's commands: %v", err)
	}
	runTainted, err := session.runsTainted()
	if err != nil {
		return fail("%v", err)
	}
	commands := []*evsGitReceiveCommand{}
	for _, line := range lines {
		fields := strings.Fields(string(line))
		if len(fields) != 3 {
			return fail("proc-receive read a command it cannot parse")
		}
		command := &evsGitReceiveCommand{gitRef: fields[2], runTainted: runTainted}
		for i, text := range fields[:2] {
			if text == evsGitZeroOidText {
				continue
			}
			oid, err := evsGitOidDecodeHex([]byte(text))
			if err != nil {
				return fail("proc-receive read a command with no oid")
			}
			if i == 0 {
				command.old = &oid
			} else {
				command.new = &oid
			}
		}
		commands = append(commands, command)
	}
	// git shows the pushing person the hook's stderr as it comes, so the estimate is there before the upload starts
	ctx = evsStorageShowContext(ctx, func(text string) { fmt.Fprintln(stderr, text) })
	statuses := make([]string, len(commands))
	slots := make(chan struct{}, max(1, self.settings.ReceiveRefCount))
	// the branch updates first, every one answered, then the tag updates (DESIGN-DETAILS 8.2.8's tags after branches)
	for _, tags := range []bool{false, true} {
		wait := sync.WaitGroup{}
		for i, command := range commands {
			if strings.HasPrefix(command.gitRef, evsGitTagPrefix) != tags {
				continue
			}
			wait.Add(1)
			slots <- struct{}{}
			go func() {
				defer wait.Done()
				defer func() { <-slots }()
				statuses[i] = self.receive(ctx, session, command)
			}()
		}
		wait.Wait()
	}
	for i, command := range commands {
		for _, line := range command.lines {
			fmt.Fprintln(stderr, line)
		}
		if statuses[i] == "ng "+command.gitRef+" non-fast-forward" {
			// git advises a person only of what it finds itself, before it sends
			fmt.Fprintf(stderr, "ur: %s holds commits this push does not: git pull, then push again\n", command.gitRef)
		}
	}
	answer := []EvsPktLine{}
	for _, status := range statuses {
		answer = append(answer, EvsPktLine{Kind: EvsPktLineData, Payload: []byte(status + "\n")})
	}
	answer = append(answer, EvsPktLine{Kind: EvsPktLineFlush})
	if err := write(answer...); err != nil {
		return fail("proc-receive's report: %v", err)
	}
	return 0
}

// One update's answer, "ok <ref>" or "ng <ref> <reason>": see the file header.
func (self *EvsGitReceiver) receive(ctx context.Context, session *EvsGitReceiveSession, command *evsGitReceiveCommand) string {
	ng := func(reason string) string {
		return "ng " + command.gitRef + " " + reason
	}
	refName, err := EvsGitRefName(command.gitRef)
	if err != nil {
		return ng("only branches and tags reach evs, and no branch named refs/...")
	}
	for _, reserved := range evsGitReservedBranchNames {
		if bytes.Equal(refName, reserved) {
			return ng("a ref only the daemon names")
		}
	}
	sidecarId, err := self.client.ownSidecarId()
	if err != nil {
		return ng(evsGitNoIdentity)
	}
	owned := false
	if ownerId, ok := EvsOwnedRefOwner(refName); ok {
		if ownerId != sidecarId {
			return ng("another sidecar's ref")
		}
		owned = true
	} else if bytes.HasPrefix(refName, []byte(evsOwnedRefPrefix)) {
		return ng("a ref under ur/ that names no sidecar")
	}
	if _, _, _, ok := ParseEvsImportHelperRefName(refName); ok && command.new != nil {
		return ng("import helper")
	}
	for {
		// each take is for the store in use as it begins. One that the device leaves meanwhile, as when it moves to another
		// device, took nothing: the next one goes to the store now in use, which holds or queues it as any other push
		bound, _ := self.client.http.withQueueEndpoint(ctx)
		command.storeLeft = false
		answer := self.receiveAt(bound, session, refName, owned, command)
		if !command.storeLeft || bound == ctx || ctx.Err() != nil {
			return answer
		}
	}
}

// Whether err says that the device went over to another store since ctx was bound to one, which command then waits for. The
// one it left can also just answer no more.
func (self *EvsGitReceiver) leftStore(ctx context.Context, command *evsGitReceiveCommand, err error) bool {
	_, away := EvsHolderOfflineOf(err)
	if !away && !errors.Is(err, errEvsQueueStoreChanged) || !self.client.http.queueEndpointLeft(ctx) {
		return false
	}
	command.storeLeft = true
	return true
}

// receive's update at the store that ctx is bound to.
func (self *EvsGitReceiver) receiveAt(ctx context.Context, session *EvsGitReceiveSession, refName []byte, owned bool, command *evsGitReceiveCommand) string {
	ng := func(reason string) string {
		return "ng " + command.gitRef + " " + reason
	}
	refId, err := self.repo.resolveRefId(ctx, refName, nil)
	if err != nil {
		return ng("the repo's keys are not held")
	}
	record, err := self.engine.GitRef(ctx, refId)
	if err != nil {
		return ng("the ref's state cannot be read")
	}
	if record.Mode == protocol.EvsRefMode_EVS_REF_FILE {
		// its head moves with every file written, so a publish would call each push non-fast-forward, for good
		command.lines = append(command.lines, "ur: "+evsLocalFilesText(self.mount.RepoId))
		return ng("the ref keeps files, not commits")
	}
	if record.StuckAt != 0 && command.new != nil {
		return ng(fmt.Sprintf("ref refused at version %d", record.StuckAt))
	}
	if command.new != nil {
		if strings.HasPrefix(command.gitRef, evsGitTagPrefix) && (record.Tip != nil || command.old != nil) {
			return ng("tag exists")
		}
		objects, err := self.mount.Objects(ctx)
		if err != nil {
			return ng("the pushed objects cannot be read")
		}
		_, _, err = evsGitPeel(ctx, objects, *command.new)
		objects.Close()
		if err != nil {
			return ng("tag of a non-commit")
		}
	}
	if err := evsLocalKilled(evsLocalReceiveKillHook, "receive.bound"); err != nil {
		return ng("killed")
	}
	if owned {
		return self.receiveOwned(ctx, refId, refName, command)
	}
	return self.receiveShared(ctx, session, refId, refName, record, command)
}

// The test hook at the receive path's points (publish.sent, publish.answer, receive.local), nil outside tests: an
// error stops the update there, as a kill would.
var evsLocalReceiveKillHook func(point string) error

// The receive path's barriers (DESIGN-DETAILS 8.6), keyed <repo>:<ref>.
const (
	evsLocalBarrierPublishSent   = "evs.local.publish.sent"
	evsLocalBarrierPublishAnswer = "evs.local.publish.answer"
	evsLocalBarrierReceiveLocal  = "evs.local.receive.local"
	evsLocalBarrierQueueSend     = "evs.local.queue.send"
	// after an owned ref's queue is held and its journal written, the apply lock released
	evsLocalBarrierQueueHeld = "evs.local.queue.held"
)

// A shared ref's receive: see the file header.
func (self *EvsGitReceiver) receiveShared(ctx context.Context, session *EvsGitReceiveSession, refId Id, refName []byte, record *EvsGitRef, command *evsGitReceiveCommand) string {
	ng := func(reason string) string {
		return "ng " + command.gitRef + " " + reason
	}
	releaseUpkeep, err := self.mount.locks.LockUpkeepShared(ctx)
	if err != nil {
		return ng("busy")
	}
	defer releaseUpkeep()
	waitCtx, cancelWait := context.WithTimeout(ctx, self.settings.ReceiveWaitTimeout)
	releasePublish, err := self.mount.locks.LockPublish(waitCtx, refId)
	cancelWait()
	if err != nil {
		return ng("busy")
	}
	defer releasePublish()
	ctx, _ = self.client.http.withQueueEndpoint(ctx)
	source, err := self.client.gitJournalSource(ctx)
	if self.leftStore(ctx, command, err) {
		return ng(evsGitStorageMovingRefusal)
	}
	if err != nil {
		return ng(evsOneLine(err.Error()))
	}
	// an attempt a restart left SENT is resolved first: its update is open until it is
	if err := self.resolve(ctx, refId); err != nil && self.client.log.V(1).Enabled() {
		self.client.log.Infof("[evs]resolve of repo %s ref %s: %v", self.mount.RepoId, refId, err)
	}
	online := &evsQueueOnline{}
	defer self.releaseGit(ctx, online)
	var update *EvsJournalUpdate
	reason := ""
	behindQueued := false
	err = self.withApply(ctx, refId, func() error {
		if err := self.engine.checkJournalSource(ctx, refId); err != nil {
			return err
		}
		ref, err := self.engine.state.gitRef(refId)
		if err != nil {
			return err
		}
		if _, err := self.engine.settleWithLock(ctx, ref); err != nil {
			return err
		}
		local, err := self.mount.localRef(ctx, EvsGitRefOfName(refName))
		if err != nil {
			return err
		}
		journal, err := self.engine.state.journal(refId)
		if err != nil {
			return err
		}
		if journal.TransferFrom != nil || journal.Conflict != nil {
			return ErrEvsJournalInvalid
		}
		for _, pending := range slices.Clone(journal.Updates) {
			if pending.Queue != nil && pending.State != EvsJournalSent {
				if err := self.recoverGit(ctx, refId, journal, pending); err != nil {
					return err
				}
			}
		}
		// updates accepted while the store's holder was away and not yet published, LOCAL alone (the file header's
		// away row): this one queues behind them, in the order made
		queuedAway := 0 < len(journal.Updates)
		for _, queued := range journal.Updates {
			queuedAway = queuedAway && queued.State == EvsJournalLocal
		}
		switch {
		case !evsOidEqual(local, command.old):
			reason = "non-fast-forward"
		case queuedAway:
			behindQueued = true
			return nil
		case ref.StuckAt == 0 && !evsOidEqual(ref.Tip, command.old):
			reason = "non-fast-forward"
		case 0 < len(journal.Updates):
			reason = "remote outcome pending"
		}
		if reason != "" {
			return nil
		}
		self.client.setJournalStore(ctx, journal, source)
		journal.RefName = refName
		update = journal.add(command.old, command.new, EvsJournalReceived, EvsJournalKindReceive, self.clock.Now())
		update.Tainted = command.runTainted
		*record = *ref
		err = self.reserveGit(ctx, refId, journal, update, command, online)
		if errors.Is(err, errEvsQueueEnqueued) {
			behindQueued = true
			return nil
		}
		return err
	})
	if self.leftStore(ctx, command, err) {
		return ng(evsGitStorageMovingRefusal)
	}
	if err != nil {
		return ng("the ref's state cannot be read")
	}
	if reason != "" {
		return ng(reason)
	}
	if behindQueued {
		return self.receiveOwned(ctx, refId, refName, command)
	}
	old := record.Tip
	if record.StuckAt != 0 {
		// a stopped ref's deletion is built on the head's version with no old tip (8.5)
		old = nil
	}
	// the git-lfs tip check (evs_lfs_tipcheck.go): old is the tip the push's TIP CAS names, none after a DELETE
	checkOld := old
	if record.Deleted {
		checkOld = nil
	}
	refuseMissing := func(missing []*EvsLfsMissingObject) string {
		command.lines = append(command.lines, EvsLfsMissingLines(command.gitRef, missing, self.settings)...)
		self.dropReceived(ctx, refId, update)
		return ng(evsLfsTipCheckRefusal)
	}
	checked, err := self.lfsTipCheck(ctx, checkOld, command.new)
	if self.queuesAway(ctx, update, err) {
		// the check runs again before the queue's push
		return self.receiveAway(ctx, refId, update, command)
	}
	if evsHolderRefuses(err) {
		self.dropReceived(ctx, refId, update)
		return ng(evsGitHolderRefusal)
	}
	if err != nil {
		self.dropReceived(ctx, refId, update)
		if self.leftStore(ctx, command, err) {
			return ng(evsGitStorageMovingRefusal)
		}
		return ng("lfs objects unchecked: " + evsOneLine(err.Error()))
	}
	if checked != nil && 0 < len(checked.Missing) {
		return refuseMissing(checked.Missing)
	}
	publishCtx, cancelPublish := context.WithTimeout(ctx, self.settings.ReceivePublishTimeout)
	defer cancelPublish()
	sent := false
	var missingAgain []*EvsLfsMissingObject
	result, err := EvsLocalPublish(publishCtx, &EvsLocalPublishArgs{
		Mount: self.mount, Repo: self.repo, RefName: refName, Old: old, New: command.new,
		BaseVersion: record.Version, BaseChain: record.Chain, Deleted: record.Deleted, LastTip: record.LastTip,
		Tainted: record.Tainted, Base: record.Base, State: self.engine, OwnClient: self.ownClient(),
		RunTainted: command.runTainted, AgentId: command.agentId,
		OnAttempt: func(attempt *EvsGitPublishAttempt) error {
			// a check over LfsCheckMaxAge old runs again before a push id's first POST
			again, err := self.lfsTipCheckAgain(ctx, checked, checkOld, command.new)
			if again != nil {
				missingAgain = again.Missing
			}
			if err != nil {
				return err
			}
			checked = again
			first := !sent
			sent = true
			if err := self.journalAttempt(ctx, refId, attempt); err != nil {
				return err
			}
			testHookBarrier(evsLocalBarrierPublishSent, self.engine.barrierKey(refId))
			if err := evsLocalKilled(evsLocalReceiveKillHook, "publish.sent"); err != nil {
				return err
			}
			if update.Queue != nil {
				if err := self.client.checkQueuedSend(publishCtx); err != nil && first {
					return &evsUnsentPushError{cause: err}
				} else if err != nil {
					return err
				}
			}
			return nil
		},
	})
	if errors.Is(err, ErrEvsLfsObjectsMissing) && 0 < len(missingAgain) {
		return refuseMissing(missingAgain)
	}
	testHookBarrier(evsLocalBarrierPublishAnswer, self.engine.barrierKey(refId))
	if killErr := evsLocalKilled(evsLocalReceiveKillHook, "publish.answer"); killErr != nil {
		return ng("killed")
	}
	if !sent && self.queuesAway(ctx, update, err) {
		// nothing of it reached the holder: accepted as an owned ref's update is (the file header's away row)
		return self.receiveAway(ctx, refId, update, command)
	}
	if evsQueueStoreCutover(err) && update.Queue != nil {
		// the store took nothing of it, as it is changing hands: the queue holds it for the next holder (the same row)
		if err := self.takeBack(ctx, refId, update, EvsJournalReceived); err != nil {
			return ng("the ref's state cannot be written")
		}
		return self.receiveAway(ctx, refId, update, command)
	}
	if err != nil {
		return self.answerRefusal(ctx, refId, update, command, err, sent, publishCtx)
	}
	// committed: applied through replay, which settles; ok once the history holds it and the local ref moved
	deadline := self.clock.Now().Add(self.settings.ReceiveWaitTimeout)
	for {
		if self.client.http.queueEndpointLeft(ctx) {
			// the store took it and has gone to another device since, with all that it held: it is read back there
			ctx = self.client.http.rebindQueueEndpoint(ctx)
		}
		var replayErr error
		if update.Queue != nil {
			replayErr = self.resolve(ctx, refId)
		} else {
			replayErr = self.engine.Replay(ctx, refId)
		}
		ref, err := self.engine.GitRef(ctx, refId)
		if err == nil && replayErr == nil && result.Version <= ref.Version {
			local, err := self.mount.localRef(ctx, EvsGitRefOfName(refName))
			if err == nil && evsOidEqual(local, command.new) {
				return "ok " + command.gitRef
			}
		}
		if !self.clock.Now().Before(deadline) || ctx.Err() != nil {
			return ng("committed remotely, local update pending")
		}
		select {
		case <-ctx.Done():
			return ng("committed remotely, local update pending")
		case <-self.clock.After(self.settings.QueueInterval):
		}
	}
}

// What git says where the store's device is at its cap or its disk's reserve (owner decision 816), with the command that
// shows which.
const evsGitStorageFullRefusal = "storage full: the device that holds the store has no room, see ur storage status"

// What git says on the device that holds the store while the store goes to another one or to our servers: it keeps no
// write queue to hold the push in (§11.11), so the person sends it again, and the command shows when.
const evsGitStorageMovingRefusal = "storage is moving: push again once ur storage status shows it at its new place"

// A publish's error as git hears it (DESIGN-DETAILS 8.2.8's answers): non-fast-forward only when the tip moved and no
// attempt is in the history; an unknown outcome pending, the update kept SENT; storage full where the store's device has
// no room; busy for evs's waits; too slow at the publish bound; that the device is out of the network, where it learned so
// before anything was sent; the code otherwise, the update deleted.
func (self *EvsGitReceiver) answerRefusal(ctx context.Context, refId Id, update *EvsJournalUpdate, command *evsGitReceiveCommand, err error, sent bool, publishCtx context.Context) string {
	ng := func(reason string) string {
		return "ng " + command.gitRef + " " + reason
	}
	drop := func() {
		self.withApply(ctx, refId, func() error {
			journal, err := self.engine.state.journal(refId)
			if err != nil {
				return err
			}
			journal.deleteUpdate(update.Seq)
			return self.engine.state.writeJournal(refId, journal)
		})
	}
	evsError, isEvs := EvsErrorOf(err)
	var ruleErr *EvsPrefixRuleError
	var unsent *evsUnsentPushError
	switch {
	case !sent && self.client.checkPushNotOut() != nil:
		// whatever ended it, no later try of this device's lands either
		drop()
		return ng(evsGitOutRefusal)
	case !sent && evsHolderRefuses(err):
		drop()
		return ng(evsGitHolderRefusal)
	case errors.As(err, &ruleErr):
		// the prefix check refused before any request for this attempt: nothing planned, sealed or sent
		drop()
		return ng(evsGitPrefixRuleReason(ruleErr))
	case errors.Is(err, ErrEvsGitTipMoved):
		drop()
		if wait := self.ruleWait(ctx, refId); wait != "" {
			// the replay to the head waits on a rule set this device cannot read: no verdict, so no non-fast-forward
			return ng("prefix rule: " + wait)
		}
		return ng("non-fast-forward")
	case publishCtx.Err() != nil && ctx.Err() == nil:
		if sent {
			return ng("remote outcome pending")
		}
		drop()
		return ng("too slow")
	case isEvs && evsError.OutcomeUnknown:
		return ng("remote outcome pending")
	case isEvs && evsError.storeFull():
		// no wait ends it: the store's device has to get room first
		drop()
		return ng(evsGitStorageFullRefusal)
	case evsQueueStoreCutover(err), errors.Is(err, errEvsQueueStoreChanged) && (!sent || errors.As(err, &unsent)),
		!sent && self.leftStore(ctx, command, err):
		// the store took nothing of it: where the device has gone over to the next one by now, it is taken there (receive)
		drop()
		command.storeLeft = self.client.http.queueEndpointLeft(ctx)
		return ng(evsGitStorageMovingRefusal)
	case isEvs && evsError.RefusesNothing():
		drop()
		return ng("busy")
	case isEvs:
		drop()
		return ng(strings.TrimPrefix(evsError.Code.String(), "EVS_REFUSAL_"))
	case errors.Is(err, ErrEvsDirectoryFull):
		drop()
		return ng("DIRECTORY_FULL")
	case errors.Is(err, ErrEvsGitUpdateInvalid), errors.Is(err, ErrEvsGitObjectInvalid), errors.Is(err, ErrEvsWriteInvalid):
		drop()
		return ng("refused: " + evsOneLine(err.Error()))
	case sent:
		// no answer to an attempt sent: the history decides, never this daemon (G7)
		return ng("remote outcome pending")
	default:
		drop()
		return ng("refused: " + evsOneLine(err.Error()))
	}
}

// The `ng` reason of a prefix refusal (DESIGN-DETAILS 8.2.8): the path is the client's own, quoted where it holds a
// byte a status line cannot carry, and goes into no log (I-13).
func evsGitPrefixRuleReason(ruleErr *EvsPrefixRuleError) string {
	path := ruleErr.Path
	if strings.ContainsFunc(path, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		path = fmt.Sprintf("%q", path)
	}
	switch ruleErr.Detail {
	case EvsPrefixDetailPending:
		return "prefix rule: pending"
	case EvsPrefixDetailUpdate:
		return "prefix rule: update"
	case EvsPrefixDetailBase:
		return "prefix rule: no shared base: " + path
	case EvsPrefixDetailTag:
		return "prefix rule: not a shared branch's tip: " + path
	case EvsPrefixDetailMerge:
		return "prefix rule: a merge brings " + path + " into this branch: push it as a new branch or to a branch of your own, or merge this branch into main"
	}
	if path == "" {
		return "prefix rule: tainted paths"
	}
	return "prefix rule: " + path
}

// What a ref's replay to its head waits on under the repo's prefix rules, as its `ng` names it: pending, update, or
// empty where it waits on none.
func (self *EvsGitReceiver) ruleWait(ctx context.Context, refId Id) string {
	if err := self.engine.Replay(ctx, refId); err != nil {
		return ""
	}
	ref, err := self.engine.GitRef(ctx, refId)
	if err != nil {
		return ""
	}
	switch ref.WaitingRules {
	case EvsGitRuleWaitHeld:
		return string(EvsPrefixDetailPending)
	case EvsGitRuleWaitUpdate:
		return string(EvsPrefixDetailUpdate)
	}
	return ""
}

// An error's text on one line, as a status line carries it.
func evsOneLine(text string) string {
	return strings.Join(strings.Fields(text), " ")
}

// Runs f under L_r.
func (self *EvsGitReceiver) withApply(ctx context.Context, refId Id, f func() error) error {
	release, err := self.mount.locks.LockApply(ctx, refId)
	if err != nil {
		return err
	}
	defer release()
	return f()
}

// Journals an attempt before its first POST (8.2.8's SENT row): its push id, statement hash, base and time, every
// update it covers SENT.
func (self *EvsGitReceiver) journalAttempt(ctx context.Context, refId Id, attempt *EvsGitPublishAttempt) error {
	return self.journalPrefix(ctx, refId, attempt, nil)
}

// Recheck the chosen end of a queued prefix under the apply lock before its first POST.
func (self *EvsGitReceiver) journalPrefix(ctx context.Context, refId Id, attempt *EvsGitPublishAttempt, last *EvsJournalUpdate) error {
	return self.withApply(ctx, refId, func() error {
		journal, err := self.engine.state.journal(refId)
		if err != nil {
			return err
		}
		source, err := self.client.gitJournalSource(ctx)
		if err != nil {
			return err
		}
		if err := journal.checkSource(source); err != nil {
			return err
		}
		var through uint64
		if last != nil {
			update := journal.update(last.Seq)
			if update == nil || update.Queue == nil || *update.Queue != *last.Queue || update.New != evsOidText(attempt.New) || journal.Conflict != nil {
				return ErrEvsJournalInvalid
			}
			through = last.Seq
		}
		if last == nil && len(journal.Updates) == 1 && journal.Updates[0].Queue != nil {
			through = journal.Updates[0].Seq
		}
		upgrade, err := journal.legacySharedQueue(attempt.New)
		if err != nil {
			return err
		}
		if upgrade {
			local, err := self.mount.localRef(ctx, EvsGitRefOfName(journal.RefName))
			if err != nil {
				return err
			}
			if !evsOidEqual(local, attempt.New) {
				return ErrEvsJournalInvalid
			}
			// Persist the marker together with the first SENT, before its POST.
			for _, update := range journal.Updates {
				update.Kind = EvsJournalKindQueue
			}
		}
		self.client.setJournalStore(ctx, journal, source)
		journal.addAttempt(&EvsJournalAttempt{
			Through: through,
			PushId:  attempt.PushId, StatementSha256: evsStatementHashText(attempt.StatementSha256),
			BaseVersion: attempt.BaseVersion, BaseChain: hex.EncodeToString(attempt.BaseChain[:]), Old: evsOidText(attempt.Old),
			New: evsOidText(attempt.New), TimeMs: attempt.TimeMs, Parts: attempt.Parts,
		})
		return self.engine.state.writeJournal(refId, journal)
	})
}

// Refuses a push that this device could only keep for a store it knows it is out of (the file header's removed row). The
// store it holds itself is at hand whatever became of the device in the network.
func (self *EvsClient) checkPushNotOut() error {
	if _, own := self.ownHolderOf(self.http.currentEndpoint()); own {
		return nil
	}
	return self.checkNotOut()
}

// An owned ref's receive (see the file header): accepted at once, its push queued.
func (self *EvsGitReceiver) receiveOwned(ctx context.Context, refId Id, refName []byte, command *evsGitReceiveCommand) string {
	ng := func(reason string) string {
		return "ng " + command.gitRef + " " + reason
	}
	if self.client.checkPushNotOut() != nil {
		return ng(evsGitOutRefusal)
	}
	ctx, _ = self.client.http.withQueueEndpoint(ctx)
	source, err := self.client.gitJournalSource(ctx)
	if err == nil && source != nil {
		err = self.recoverGitTransfer(ctx, refId, source)
	}
	if self.leftStore(ctx, command, err) {
		return ng(evsGitStorageMovingRefusal)
	}
	if err != nil {
		return ng(evsOneLine(err.Error()))
	}
	answer := ""
	err = self.withApply(ctx, refId, func() error {
		journal, err := self.engine.state.journal(refId)
		if err != nil {
			return err
		}
		if err := journal.checkSource(source); err != nil {
			return err
		}
		if journal.TransferFrom != nil || journal.Conflict != nil {
			return ErrEvsJournalInvalid
		}
		for _, pending := range slices.Clone(journal.Updates) {
			if pending.Queue != nil && pending.State != EvsJournalSent {
				if err := self.recoverGit(ctx, refId, journal, pending); err != nil {
					return err
				}
			}
		}
		if err := self.admitLegacy(ctx, refId, journal); err != nil {
			return err
		}
		if source != nil {
			for _, pending := range journal.Updates {
				if pending.Queue == nil {
					// A pre-slot attempt or hold has no position yet. Do not put a later edit ahead of it.
					answer = ng("remote outcome pending")
					return nil
				}
			}
		}
		self.client.setJournalStore(ctx, journal, source)
		journal.RefName = refName
		update := journal.add(command.old, command.new, EvsJournalReceived, EvsJournalKindReceive, self.clock.Now())
		update.Tainted = command.runTainted
		if err := self.reserveGit(ctx, refId, journal, update, command, nil); err != nil {
			return err
		}
		testHookBarrier(evsLocalBarrierReceiveLocal, self.engine.barrierKey(refId))
		if err := evsLocalKilled(evsLocalReceiveKillHook, "receive.local"); err != nil {
			return err
		}
		if err := self.moveGit(ctx, command.gitRef, command.new, command.old, update); err != nil {
			journal.deleteUpdate(update.Seq)
			answer = ng("non-fast-forward")
			return self.engine.state.writeJournal(refId, journal)
		}
		answer = "ok " + command.gitRef
		err = self.acceptGit(refId, journal, update)
		command.queued = err == nil && update.Queue != nil
		return err
	})
	if self.leftStore(ctx, command, err) {
		return ng(evsGitStorageMovingRefusal)
	}
	if err != nil {
		return ng("the ref's state cannot be written")
	}
	if strings.HasPrefix(answer, "ok ") {
		self.queue(refId, self.settings.QueueFirstDelay)
	}
	return answer
}

// Whether err leaves update to the queue: the holder of the store it was made for is away. One that is there and refuses this
// device would refuse it later too, so git hears that now, and not `ok` for a push that no store takes. Where the device
// has gone over to another store since, which may be ours and keep no queue, the update is taken there instead (receive).
func (self *EvsGitReceiver) queuesAway(ctx context.Context, update *EvsJournalUpdate, err error) bool {
	_, away := EvsHolderOfflineOf(err)
	return away && !evsHolderRefuses(err) && update.Queue != nil && !self.client.http.queueEndpointLeft(ctx)
}

// A shared ref's update the store's holder was away for, nothing of it sent, or that a store changing hands refused (the
// file header's away row; §11.11's queue row): accepted as an owned ref's is, its RECEIVED update LOCAL once git update-ref new old moved the local ref, `ok`,
// and the queue publishes it once the holder answers, trying again every QueueRetryInterval meanwhile; a tip another
// device moved meanwhile answers 412 TIP and settle moves the commits to a conflict branch (the write queue's settle).
// A holder that went silent while the push went up can be this device's own removal, learned by the time the push fails:
// it is refused then.
func (self *EvsGitReceiver) receiveAway(ctx context.Context, refId Id, update *EvsJournalUpdate, command *evsGitReceiveCommand) string {
	ng := func(reason string) string {
		return "ng " + command.gitRef + " " + reason
	}
	answer := ""
	err := self.withApply(ctx, refId, func() error {
		journal, err := self.engine.state.journal(refId)
		if err != nil {
			return err
		}
		held := journal.update(update.Seq)
		if held == nil || held.State != EvsJournalReceived {
			answer = ng("remote outcome pending")
			return nil
		}
		if held.Queue == nil || update.Queue == nil || *held.Queue != *update.Queue {
			return ErrEvsJournalInvalid
		}
		if self.client.checkPushNotOut() != nil {
			journal.deleteUpdate(update.Seq)
			answer = ng(evsGitOutRefusal)
			return self.engine.state.writeJournal(refId, journal)
		}
		if err := self.moveGit(ctx, command.gitRef, command.new, command.old, held); err != nil {
			journal.deleteUpdate(update.Seq)
			answer = ng("non-fast-forward")
			return self.engine.state.writeJournal(refId, journal)
		}
		answer = "ok " + command.gitRef
		err = self.acceptGit(refId, journal, held)
		command.queued = err == nil && held.Queue != nil
		return err
	})
	if err != nil {
		return ng("the ref's state cannot be written")
	}
	if strings.HasPrefix(answer, "ok ") {
		self.queue(refId, self.client.settings.QueueRetryInterval)
	}
	return answer
}

// Count only LOCAL updates without a common queue slot. QueueStatus already counts every linked update.
// A journal that cannot be read counts nothing.
func (self *EvsMounts) queuedUpdates() int {
	count := 0
	for _, mount := range self.List() {
		if mount.receiver == nil {
			continue
		}
		state := mount.receiver.engine.state
		ids, err := state.journalRefIds()
		if err != nil {
			continue
		}
		for _, id := range ids {
			journal, err := state.journal(id)
			if err != nil {
				continue
			}
			for _, update := range journal.Updates {
				if update.State == EvsJournalLocal && update.Queue == nil {
					count++
				}
			}
		}
	}
	return count
}

// Asks the queue to push refId after delay, at most once per QueueInterval.
func (self *EvsGitReceiver) queue(refId Id, delay time.Duration) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		due := self.clock.Now().Add(delay)
		if last, ok := self.queuedAt[refId]; ok && due.Before(last.Add(self.settings.QueueInterval)) {
			due = last.Add(self.settings.QueueInterval)
		}
		if held, ok := self.queueDue[refId]; !ok || due.Before(held) {
			self.queueDue[refId] = due
		}
	}()
	select {
	case self.queueWakeup <- struct{}{}:
	default:
	}
}

// The refs due now, and the time the next is due (zero for none).
func (self *EvsGitReceiver) dueQueue() ([]Id, time.Time) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	now := self.clock.Now()
	due := []Id{}
	next := time.Time{}
	for refId, at := range self.queueDue {
		if !at.After(now) {
			due = append(due, refId)
			delete(self.queueDue, refId)
			self.queuedAt[refId] = now
			continue
		}
		if next.IsZero() || at.Before(next) {
			next = at
		}
	}
	slices.SortFunc(due, func(a Id, b Id) int { return bytes.Compare(a[:], b[:]) })
	return due, next
}

// The queue's loop until ctx ends: a round at each wake and each push due (queueRound), and every SENT attempt asked
// again each JournalResolveInterval. No round or resolve starts once ctx has ended, a wake or a timer taken as it
// ended included, so no due push is taken off the queue or held, and no attempt resolved, on the dead context, and an
// ended ctx asks the clock for nothing.
func (self *EvsGitReceiver) runQueue(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	resolveAt := self.clock.After(self.settings.JournalResolveInterval)
	// select takes any of its ready cases at random: a case taken as ctx ended reads as the end
	for ctx.Err() == nil {
		next := self.queueRound(ctx)
		if err := ctx.Err(); err != nil {
			// a queue that ended as the round ran asks the clock for nothing
			return err
		}
		var timer <-chan time.Time
		if !next.IsZero() {
			timer = ClockAfterAt(self.clock, next)
		}
		select {
		case <-ctx.Done():
		case <-self.queueWakeup:
		case <-timer:
		case <-resolveAt:
			// a resolve's timer taken as ctx ended resolves nothing
			if ctx.Err() == nil {
				resolveAt = self.clock.After(self.settings.JournalResolveInterval)
				self.resolveAll(ctx)
			}
		}
	}
	return ctx.Err()
}

// One round of the queue: where a client generation began since the last round (reconnected), the holds offline left
// released and queued, the refs whose restart steps did not end tried again where that is due (recoverOwed), then each due owned ref pushed, one that failed tried again at the interval and one held not
// (publishQueued). It answers when the next push is due, zero for none. Rounds run one at a time on the queue's loop,
// which alone writes an offline hold, so no reconnect's release misses a hold written as the generation began: that
// hold's round ended before the round the reconnect's wake begins, which releases it.
func (self *EvsGitReceiver) queueRound(ctx context.Context) time.Time {
	reconnected := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		reconnected := self.reconnectDue
		self.reconnectDue = false
		return reconnected
	}()
	if reconnected {
		if _, err := self.release(ctx, evsLocalOfflineHeld); err != nil && ctx.Err() == nil {
			self.client.log.Warningf("[evs]the queue of repo %s at a reconnect: %v", self.mount.RepoId, err)
			// asked again at the next round, the resolve's minute at the latest
			func() {
				self.stateLock.Lock()
				defer self.stateLock.Unlock()
				self.reconnectDue = true
			}()
		}
	}
	if due, _ := self.recoverDue(); due {
		if err := self.recoverOwed(ctx, false); err != nil && ctx.Err() == nil && self.recoverSaidNew(err) {
			self.client.log.Warningf("[evs]the restart of repo %s, trying again every %s: %v", self.mount.RepoId, self.settings.QueueRetryInterval, err)
		}
	}
	due, next := self.dueQueue()
	if _, recoverAt := self.recoverDue(); !recoverAt.IsZero() && (next.IsZero() || recoverAt.Before(next)) {
		next = recoverAt
	}
	for _, refId := range due {
		if err := self.publishQueued(ctx, refId); err != nil && ctx.Err() == nil {
			self.client.log.Warningf("[evs]the queue of repo %s ref %s: %v", self.mount.RepoId, refId, err)
			// tried again at the interval; a final refusal, and no enrolled client, hold instead (publishQueued)
			delay := self.settings.QueueInterval
			if refusal, ok := EvsErrorOf(err); ok && (evsLocalNoRoom(refusal) || refusal.Code == protocol.EvsRefusalCode_EVS_REFUSAL_REPO_DELETED ||
				refusal.Code == protocol.EvsRefusalCode_EVS_REFUSAL_SHREDDING || evsQueueStoreCutover(err)) {
				// each try seals and sends the whole push, and somebody has to make room or restore the repo first, or the
				// store's move has to end
				delay = self.settings.QueueRetryInterval
			}
			self.queue(refId, delay)
		}
	}
	return next
}

// A client generation began, as each attaches the evs component (EvsComponent.Attach): DESIGN-DETAILS 8.2.8's offline
// row has the queue build on the generation then current, so the queue's next round, which this wakes, releases each
// owned ref held for want of an enrolled client and pushes it. Never blocks.
func (self *EvsGitReceiver) reconnected() {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.reconnectDue = true
	}()
	select {
	case self.queueWakeup <- struct{}{}:
	default:
	}
}

// A client generation began: every mount's queue releases its offline holds at its next round (EvsGitReceiver's
// reconnected). Never blocks.
func (self *EvsMounts) reconnected() {
	for _, mount := range self.List() {
		if mount.receiver != nil {
			mount.receiver.reconnected()
		}
	}
}

// The hold of an owned ref's queue whose push, or the resolve of what it sent, found no enrolled client
// (ErrSidecarServiceTokenNoClient): this sidecar runs no client generation, Unenrolled or Revoked, so no service token
// can be had and no request goes, offline in 8.2.8's queue rows. `ur status` shows it, and the queue waits for the
// connection rather than redo its local git work every QueueInterval to fail at its first token: the next client
// generation's start releases it (reconnected), as the local ref's move and `ur evs retry` do, and the queue then builds
// on that generation. What was sent is resolved from the history after, as for every hold.
const evsLocalOfflineHoldCode = "no enrolled client"

// Whether journal is held offline (evsLocalOfflineHoldCode).
func evsLocalOfflineHeld(journal *EvsJournalRef) bool {
	return journal.HoldCode == evsLocalOfflineHoldCode
}

// The final refusals that hold an owned ref's queue until its local ref moves or `ur evs retry` (8.2.8's queue rows): a
// limit of the network's plan among them, which no wait of this device's lifts, and a repo that is shredded.
var evsLocalQueueHoldCodes = []protocol.EvsRefusalCode{
	protocol.EvsRefusalCode_EVS_REFUSAL_REF_MODE, protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE,
	protocol.EvsRefusalCode_EVS_REFUSAL_VERSIONING, protocol.EvsRefusalCode_EVS_REFUSAL_FORMAT_UNSUPPORTED,
	protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_LIMIT, protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_PAYMENT,
	// a shredded repo, which nothing brings back
	protocol.EvsRefusalCode_EVS_REFUSAL_SHREDDING,
}

// What `ur status` shows of a hold on evs's final refusal: its code, and the limit it met in words.
func evsLocalRefusalHoldCode(refusal *EvsError) string {
	code := strings.TrimPrefix(refusal.Code.String(), "EVS_REFUSAL_")
	if sentence := LimitSentence(refusal.quotaRefusal()); sentence != "" {
		code += ": " + strings.TrimSuffix(sentence, ".")
	}
	return code
}

// Whether refusal is for want of room where the repo is kept, its device's or the service's own, which somebody else
// makes: the same push lands once it is there.
func evsLocalNoRoom(refusal *EvsError) bool {
	return refusal.storeFull() || refusal.Code == protocol.EvsRefusalCode_EVS_REFUSAL_CLUSTER_FULL && !refusal.OutcomeUnknown
}

// The hold of an owned ref's queue whose push the token exchange refused for good (sidecarServiceTokenRefusalOf's final
// refusals of the exchange's), as 8.2.8's queue row holds it on evs's SCOPE: "token exchange" and the exchange's code,
// its status where it named none, as `ur status` shows it, nothing of api's text. It holds whichever client asked, evs's
// for the push (errEvsNoServiceToken) or gkm's for its key (errGkmNoServiceToken), which EnsureWritable ends at since
// gkm-ladder-token-refusal, as the same exchange refuses the same device for good whatever the audience (QD-1231).
// invalid_scope arrives here only once retryRefusingNothing, or GkmApi, has ridden out its ExchangeScopeWaitTimeout. No
// enrolled client is the sidecar's own state, not the exchange's answer: it holds as offline (evsLocalOfflineHoldCode),
// which a reconnect releases, and every failure that may change goes again at QueueInterval, as gkm's own 401, no
// exchange's answer, does. false for those, and for any error of another kind.
func evsLocalExchangeHoldCode(err error) (string, bool) {
	if !errors.Is(err, errEvsNoServiceToken) && !errors.Is(err, errGkmNoServiceToken) {
		return "", false
	}
	refusal := sidecarServiceTokenRefusalOf(err)
	if !refusal.final || !refusal.exchange {
		return "", false
	}
	var apiErr *SidecarApiError
	switch {
	case errors.As(err, &apiErr) && apiErr.Code != "":
		return "token exchange " + apiErr.Code, true
	case apiErr != nil:
		return fmt.Sprintf("token exchange %d", apiErr.Status), true
	case errors.Is(err, ErrSidecarApiArgs):
		return "token exchange: invalid arguments", true
	}
	return "token exchange: malformed reply", true
}

// One push of the eligible prefix (8.2.8's queue row). A hosted owned ref can publish the whole local tip.
// No enrolled client, at the resolve of what was sent, the tip check or the push, holds
// the queue offline (evsLocalOfflineHoldCode).
func (self *EvsGitReceiver) publishPrefix(ctx context.Context, refId Id, first *evsQueueRecord) error {
	releaseUpkeep, err := self.mount.locks.LockUpkeepShared(ctx)
	if err != nil {
		return err
	}
	defer releaseUpkeep()
	releasePublish, err := self.mount.locks.LockPublish(ctx, refId)
	if err != nil {
		return err
	}
	defer releasePublish()
	ctx, _ = self.client.http.withQueueEndpoint(ctx)
	source, err := self.client.gitJournalSource(ctx)
	if err != nil {
		return err
	}
	if err := self.resolve(ctx, refId); err != nil {
		if errors.Is(err, ErrSidecarServiceTokenNoClient) {
			// what was sent cannot be read back with no client generation: offline, as a push finding none is
			return self.holdOfflineAtLocal(ctx, refId)
		}
		if _, offline := EvsHolderOfflineOf(err); source != nil && offline {
			self.queue(refId, self.settings.QueueRetryInterval)
			return nil
		}
		return err
	}
	var record *EvsGitRef
	var local *EvsGitOid
	var refName []byte
	var heldTip *EvsGitOid
	var last *EvsJournalUpdate
	var agentId *Id
	var tainted bool
	skip := false
	err = self.withApply(ctx, refId, func() error {
		ref, err := self.engine.state.gitRef(refId)
		if err != nil {
			return err
		}
		journal, err := self.engine.state.journal(refId)
		if err != nil {
			return err
		}
		if err := journal.checkSource(source); err != nil {
			return err
		}
		if journal.Remade {
			// an attempt was open when mend looked, or the bare repository was made again since: mend goes first
			self.queue(refId, self.settings.QueueInterval)
			skip = true
			return nil
		}
		if source != nil && len(journal.Updates) == 0 {
			skip = true
			return nil
		}
		if first != nil {
			// Resolve can already have covered this prefix, leaving later edits on the same ref.
			update := journal.update(first.Git.LocalSeq)
			if update == nil || update.Queue == nil || update.Queue.Id != first.QueueId {
				skip = true
				return nil
			}
		} else if source != nil {
			// Another receive can have reserved a slot since the worker took its queue snapshot.
			for _, update := range journal.Updates {
				if update.Queue != nil {
					self.client.writeQueue().wakeDelivery()
					skip = true
					return nil
				}
			}
		}
		if source != nil && len(journal.Attempts) != 0 {
			// resolve left the shared push pending. Its signed attempt can still land at this holder.
			self.queue(refId, self.settings.JournalResolveInterval)
			skip = true
			return nil
		}
		refName = journal.RefName
		if len(refName) == 0 {
			refName = ref.Name
		}
		if len(refName) == 0 {
			skip = true
			return nil
		}
		if local, err = self.mount.localRef(ctx, EvsGitRefOfName(refName)); err != nil {
			return err
		}
		heldTip = local
		if journal.HoldCode != "" {
			if journal.HoldLocal == evsOidText(local) {
				skip = true
				return nil
			}
			// the local ref moved: the hold goes, and the objects a git-lfs hold named with it
			journal.HoldCode, journal.HoldMs, journal.HoldLocal, journal.HoldLfsOids = "", 0, "", nil
			if err := self.engine.state.writeJournal(refId, journal); err != nil {
				return err
			}
		}
		if source != nil && first == nil {
			// Resolve or releasing a hold can have made a legacy update eligible since selection.
			// Reserve it at the source's current tail and reselect before dispatching any bytes.
			if err := self.admitLegacy(ctx, refId, journal); err != nil {
				return err
			}
			skip = true
			self.client.writeQueue().wakeDelivery()
			self.queue(refId, self.settings.QueueInterval)
			return nil
		}
		if first == nil {
			// one push takes all of them, and is untrusted where one is
			tainted = journal.tainted()
		} else {
			if !journal.queued(local) || journal.Conflict != nil {
				return ErrEvsJournalInvalid
			}
			last, err = self.client.writeQueue().gitPrefix(first, journal)
			if err != nil {
				return err
			}
			if last.Seq != first.Git.LocalSeq {
				// A force update or deletion must keep its own position, even in a run of this ref.
				for _, update := range journal.Updates {
					if update.Seq < first.Git.LocalSeq || update.Seq > last.Seq {
						continue
					}
					old, err := evsOidOfText(update.Old)
					if err != nil {
						return err
					}
					next, err := evsOidOfText(update.New)
					if err != nil {
						return err
					}
					advance, err := self.mount.baseReaches(ctx, old, next)
					if err != nil {
						return err
					}
					if !advance || old == nil && update.Seq != first.Git.LocalSeq || next == nil || ref.tag() {
						last = journal.update(first.Git.LocalSeq)
						break
					}
				}
			}
			local, err = evsOidOfText(last.New)
			if err != nil {
				return err
			}
			agentId, tainted = first.AgentId, first.Tainted
			// Never turn an intervening remote advance into an implicit FORCE. A replay that
			// already includes this first edit can retire only that edit, preserving any later slots.
			if evsOidText(ref.Tip) != first.Git.Old {
				firstTip, err := evsOidOfText(first.Git.New)
				if err != nil {
					return err
				}
				covered := evsOidEqual(firstTip, ref.Tip)
				if !covered && firstTip != nil && ref.Tip != nil && !ref.tag() {
					original, err := evsOidOfText(first.Git.Old)
					if err != nil {
						return err
					}
					forward, err := self.mount.baseReaches(ctx, original, firstTip)
					if err != nil {
						return err
					}
					if forward {
						covered, err = self.mount.ancestorOf(ctx, firstTip, ref.Tip)
						if err != nil {
							return err
						}
					}
				}
				if covered {
					update := journal.update(first.Git.LocalSeq)
					if err := self.engine.coverGit(ref, journal, update, nil); err != nil {
						return err
					}
					journal.deleteUpdate(update.Seq)
					skip = true
					return self.engine.state.writeJournal(refId, journal)
				}
				record = ref
				if local == nil || ref.Tip == nil || ref.tag() {
					return ErrEvsGitTipMoved
				}
				advances, err := self.mount.ancestorOf(ctx, ref.Tip, local)
				if err != nil {
					return err
				}
				if !advances {
					return ErrEvsGitTipMoved
				}
			}
		}
		if evsOidEqual(local, ref.Tip) {
			skip = true
			if last != nil {
				// A verified read already covers the eligible tip. Later slots still keep their place.
				for _, update := range slices.Clone(journal.Updates) {
					if update.Seq > last.Seq {
						break
					}
					if err := self.engine.coverGit(ref, journal, update, nil); err != nil {
						return err
					}
					journal.deleteUpdate(update.Seq)
				}
				return self.engine.state.writeJournal(refId, journal)
			}
			return self.engine.dropCoveredWithLock(ctx, ref, journal)
		}
		if first == nil && local == nil && !journal.queued(nil) {
			// a local ref that is only missing deletes nothing: a DELETE goes where the newest update asks for one
			skip = true
			return nil
		}
		if _, err := journal.legacySharedQueue(local); err != nil {
			return err
		}
		record = ref
		return nil
	})
	if errors.Is(err, ErrEvsGitTipMoved) && first != nil && record != nil {
		return self.settleGitTip(ctx, first, record, source)
	}
	if err != nil || skip {
		return err
	}
	if err := self.client.checkQueuedSend(ctx); err != nil {
		return err
	}
	// the git-lfs tip check before the first POST: a missing object holds the entry, ur status naming it
	checked, err := self.lfsTipCheck(ctx, record.Tip, local)
	if err != nil {
		if errors.Is(err, ErrSidecarServiceTokenNoClient) {
			return self.hold(ctx, refId, evsLocalOfflineHoldCode, heldTip)
		}
		if _, offline := EvsHolderOfflineOf(err); offline {
			self.queue(refId, self.client.settings.QueueRetryInterval)
			return nil
		}
		return err
	}
	if checked != nil && 0 < len(checked.Missing) {
		return self.holdLfs(ctx, refId, heldTip, checked.Missing)
	}
	testHookBarrier(evsLocalBarrierQueueSend, self.engine.barrierKey(refId))
	if err := evsLocalKilled(evsLocalReceiveKillHook, "queue.send"); err != nil {
		return err
	}
	if err := self.client.checkQueuedSend(ctx); err != nil {
		return err
	}
	var missingAgain []*EvsLfsMissingObject
	result, err := EvsLocalPublish(ctx, &EvsLocalPublishArgs{
		Mount: self.mount, Repo: self.repo, RefName: refName, Old: record.Tip, New: local, BaseVersion: record.Version,
		BaseChain: record.Chain, Deleted: record.Deleted, LastTip: record.LastTip, Tainted: record.Tainted, Base: record.Base,
		State: self.engine, OwnClient: self.ownClient(), RunTainted: tainted, AgentId: agentId,
		OnAttempt: func(attempt *EvsGitPublishAttempt) error {
			// as a shared ref's push does
			again, err := self.lfsTipCheckAgain(ctx, checked, record.Tip, local)
			if again != nil {
				missingAgain = again.Missing
			}
			if err != nil {
				return err
			}
			checked = again
			if err := self.journalPrefix(ctx, refId, attempt, last); err != nil {
				return err
			}
			if first != nil {
				return self.client.checkQueuedSend(ctx)
			}
			return nil
		},
	})
	if err == nil {
		_ = result
		if first != nil {
			return self.resolve(ctx, refId)
		}
		return self.engine.Replay(ctx, refId)
	}
	if errors.Is(err, ErrEvsLfsObjectsMissing) && 0 < len(missingAgain) {
		return self.holdLfs(ctx, refId, heldTip, missingAgain)
	}
	if errors.Is(err, ErrEvsGitTipMoved) {
		// replay and settle: the rule keeps, follows or conflicts; then again
		if replayErr := self.engine.Replay(ctx, refId); replayErr != nil {
			return replayErr
		}
		self.queue(refId, self.settings.QueueInterval)
		return nil
	}
	if evsError, ok := EvsErrorOf(err); ok {
		switch {
		case first != nil && (evsError.RefusesNothing() && !evsError.storeFull() || evsQueueStoreCutover(err)):
			return errors.Join(err, self.takeBack(ctx, refId, last, EvsJournalLocal))
		case evsLocalNoRoom(evsError):
			if first != nil {
				// the device's own write queue waits on it, and sends what makes room meanwhile (evs_queue_deliver.go)
				return errors.Join(err, self.takeBack(ctx, refId, last, EvsJournalLocal))
			}
			// asked again by itself, but not every QueueInterval: each time seals and sends the whole push again
			self.client.log.Warningf("[evs]the queue of repo %s ref %s waits for room: %v", self.mount.RepoId, refId, err)
			self.queue(refId, self.client.settings.QueueRetryInterval)
			return nil
		case slices.Contains(evsLocalQueueHoldCodes, evsError.Code):
			return self.hold(ctx, refId, evsLocalRefusalHoldCode(evsError), heldTip)
		}
	}
	if code, ok := evsLocalExchangeHoldCode(err); ok {
		// the token exchange refused the push's scope for good, as evs's 403 SCOPE refuses its right: held the same way
		return self.hold(ctx, refId, code, heldTip)
	}
	if errors.Is(err, ErrSidecarServiceTokenNoClient) {
		// no client generation, so no token for any request of the push's: held until the connection returns, a
		// reconnect releasing it, rather than built and sealed again every QueueInterval to fail at its first token
		return self.hold(ctx, refId, evsLocalOfflineHoldCode, heldTip)
	}
	if _, offline := EvsHolderOfflineOf(err); offline {
		// the store's holder away (the file header's away row): the queue waits for it, its updates LOCAL
		self.queue(refId, self.client.settings.QueueRetryInterval)
		return nil
	}
	if errors.Is(err, ErrEvsDirectoryFull) || errors.Is(err, ErrEvsGitUpdateInvalid) || errors.Is(err, ErrEvsGitTaintedPath) {
		// refused for good on these inputs: held until the local ref moves or `ur evs retry`
		return self.hold(ctx, refId, evsOneLine(err.Error()), heldTip)
	}
	return err
}

// Takes back the linked push that carried the updates through last and that evs refused for now: each send of it was
// answered (EvsErrorOf), so it lands nowhere (I-EVS-3), and its updates are in state again, LOCAL for the queue's. Left
// SENT they would be asked of the history until the statement's bound and JournalResolveMargin have passed, and the push
// would not go though the store takes it, nor would the write queue hear that it waits for room.
func (self *EvsGitReceiver) takeBack(ctx context.Context, refId Id, last *EvsJournalUpdate, state EvsJournalState) error {
	return self.withApply(ctx, refId, func() error {
		journal, err := self.engine.state.journal(refId)
		if err != nil {
			return err
		}
		for _, update := range journal.Updates {
			if update.State == EvsJournalSent && update.Seq <= last.Seq {
				update.State = state
			}
		}
		journal.Attempts = slices.DeleteFunc(journal.Attempts, func(attempt *EvsJournalAttempt) bool {
			return attempt.Through == last.Seq
		})
		return self.engine.state.writeJournal(refId, journal)
	})
}

// Holds an owned ref's queue on a final refusal: `ur status` shows the code, and the queue waits for the local ref to
// move or `ur evs retry`; the commits stay on the local ref.
func (self *EvsGitReceiver) hold(ctx context.Context, refId Id, code string, local *EvsGitOid) error {
	return self.holdNaming(ctx, refId, code, local, nil)
}

// A hold, and the objects a git-lfs hold waits for, nil for any other hold, in one journal write: a hold never shows
// the objects of one before it, and the barrier after the write finds the hold whole.
func (self *EvsGitReceiver) holdNaming(ctx context.Context, refId Id, code string, local *EvsGitOid, lfsOids []string) error {
	defer testHookBarrier(evsLocalBarrierQueueHeld, self.engine.barrierKey(refId))
	return self.withApply(ctx, refId, func() error {
		journal, err := self.engine.state.journal(refId)
		if err != nil {
			return err
		}
		journal.HoldCode, journal.HoldMs, journal.HoldLocal = code, self.clock.Now().UnixMilli(), evsOidText(local)
		journal.HoldLfsOids = lfsOids
		if code == evsLocalOfflineHoldCode && journal.pendingQueuedAttempt() {
			// Losing the client at GKM during replay leaves the signed push unresolved until reconnect.
			source, err := self.client.gitJournalSource(ctx)
			if err != nil {
				return err
			}
			if err := journal.checkSource(source); err != nil {
				return err
			}
			return self.engine.state.writeJournal(refId, journal)
		}
		// what was sent is resolved from the history; the updates wait as LOCAL
		for _, update := range journal.Updates {
			update.State = EvsJournalLocal
		}
		journal.Attempts = nil
		return self.engine.state.writeJournal(refId, journal)
	})
}

// Holds an owned ref's queue offline (evsLocalOfflineHoldCode) at its local ref as it stands: where the resolve of what
// was sent found no enrolled client, before the push read its local ref. Nothing where no journal or record names the
// ref.
func (self *EvsGitReceiver) holdOfflineAtLocal(ctx context.Context, refId Id) error {
	var local *EvsGitOid
	named := false
	err := self.withApply(ctx, refId, func() error {
		ref, err := self.engine.state.gitRef(refId)
		if err != nil {
			return err
		}
		journal, err := self.engine.state.journal(refId)
		if err != nil {
			return err
		}
		refName := journal.RefName
		if len(refName) == 0 {
			refName = ref.Name
		}
		if len(refName) == 0 {
			return nil
		}
		named = true
		local, err = self.mount.localRef(ctx, EvsGitRefOfName(refName))
		return err
	})
	if err != nil || !named {
		return err
	}
	return self.hold(ctx, refId, evsLocalOfflineHoldCode, local)
}

// Holds an owned ref's queue on objects the tip check found missing: `ur status` names them and the upload command,
// and the queue waits for the local ref to move or `ur evs retry` once they are uploaded.
func (self *EvsGitReceiver) holdLfs(ctx context.Context, refId Id, local *EvsGitOid, missing []*EvsLfsMissingObject) error {
	oids := make([]string, 0, len(missing))
	for _, object := range missing {
		oids = append(oids, object.Requirement.Oid.String())
	}
	return self.holdNaming(ctx, refId, evsLfsTipCheckRefusal, local, oids)
}

// Drops a shared update the receive journaled and then refused before any evs write.
func (self *EvsGitReceiver) dropReceived(ctx context.Context, refId Id, update *EvsJournalUpdate) {
	if update == nil {
		return
	}
	self.withApply(ctx, refId, func() error {
		journal, err := self.engine.state.journal(refId)
		if err != nil {
			return err
		}
		journal.deleteUpdate(update.Seq)
		return self.engine.state.writeJournal(refId, journal)
	})
}

// `ur evs retry` (DESIGN-DETAILS 8.7): every held queue of the mount released and pushed again; refName nil retries
// every one. It answers the refs it released.
func (self *EvsGitReceiver) Retry(ctx context.Context, refName []byte) ([][]byte, error) {
	return self.release(ctx, func(journal *EvsJournalRef) bool {
		return refName == nil || bytes.Equal(journal.RefName, refName)
	})
}

// Every held queue of the mount whose journal held answers true for released and pushed again: `ur evs retry`'s, and a
// reconnect's of the holds offline left (queueRound). It answers the refs it released, and stops at the first journal
// it cannot read or write.
func (self *EvsGitReceiver) release(ctx context.Context, held func(journal *EvsJournalRef) bool) ([][]byte, error) {
	refIds, err := self.engine.state.journalRefIds()
	if err != nil {
		return nil, err
	}
	released := [][]byte{}
	for _, refId := range refIds {
		name := []byte(nil)
		err := self.withApply(ctx, refId, func() error {
			journal, err := self.engine.state.journal(refId)
			if err != nil {
				return err
			}
			if journal.HoldCode == "" || !held(journal) {
				return nil
			}
			journal.HoldCode, journal.HoldMs, journal.HoldLocal, journal.HoldLfsOids = "", 0, "", nil
			name = journal.RefName
			return self.engine.state.writeJournal(refId, journal)
		})
		if err != nil {
			return nil, err
		}
		if name != nil {
			released = append(released, name)
			self.queue(refId, 0)
		}
	}
	return released, nil
}

// What a restart found in one ref's journal, on which alone its steps act: a later update is a live receive's.
type evsGitRestart struct {
	// when each update came, by its seq, for a journal emptied meanwhile numbers its updates from the first again; nil
	// where the journal did not read
	receivedMs map[uint64]int64
	// when the restart began
	startedMs int64
}

// Whether update stood in the journal at the restart.
func (self *evsGitRestart) found(update *EvsJournalUpdate) bool {
	if self.receivedMs == nil {
		return update.ReceivedMs < self.startedMs
	}
	receivedMs, ok := self.receivedMs[update.Seq]
	return ok && receivedMs == update.ReceivedMs
}

// The restart's receive steps (see the file header's restart row), the sync engine's own having run. A ref whose steps
// fail holds back no other: the error joins those of each, and the queue's rounds try them again each
// QueueRetryInterval.
func (self *EvsGitReceiver) Start(ctx context.Context) error {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.restartMs = self.clock.Now().UnixMilli()
	}()
	return self.recoverOwed(ctx, true)
}

// Lists the refs with a journal for the restart that began at startedMs. Only as it starts is each journal what the
// restart left: later a live receive may have come first, and an update's time says which it is.
func (self *EvsGitReceiver) findRestart(startedMs int64, starting bool) error {
	refIds, err := self.engine.state.journalRefIds()
	if err != nil {
		return err
	}
	found, restartRefIds := map[Id]*evsGitRestart{}, map[Id]bool{}
	for _, refId := range refIds {
		restart := &evsGitRestart{startedMs: startedMs}
		found[refId], restartRefIds[refId] = restart, true
		if !starting {
			continue
		}
		// one that does not read is read again at each try of its steps, which say so
		if journal, err := self.engine.state.journal(refId); err == nil {
			restart.receivedMs = map[uint64]int64{}
			for _, update := range journal.Updates {
				restart.receivedMs[update.Seq] = update.ReceivedMs
			}
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.recoverRefs, self.restartRefIds, self.restartMs = found, restartRefIds, 0
	return nil
}

// Tries the restart's steps on each ref that still needs them, then on the conflict branches a crash left unqueued;
// starting for the restart's own try. What fails is tried again after QueueRetryInterval.
func (self *EvsGitReceiver) recoverOwed(ctx context.Context, starting bool) error {
	startedMs := func() int64 {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.recoverAt = self.clock.Now().Add(self.settings.QueueRetryInterval)
		return self.restartMs
	}()
	if startedMs != 0 {
		if err := self.findRestart(startedMs, starting); err != nil {
			return err
		}
	}
	restarts, restartRefIds := func() (map[Id]*evsGitRestart, map[Id]bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return maps.Clone(self.recoverRefs), self.restartRefIds
	}()
	ctx, _ = self.client.http.withQueueEndpoint(ctx)
	source, err := self.client.gitJournalSource(ctx)
	if err != nil {
		return err
	}
	failures := []error{}
	refIds := slices.Collect(maps.Keys(restarts))
	slices.SortFunc(refIds, func(a Id, b Id) int { return bytes.Compare(a[:], b[:]) })
	for _, refId := range refIds {
		if err := self.recoverRef(ctx, refId, source, restarts[refId]); err != nil {
			failures = append(failures, fmt.Errorf("ref %s: %w", refId, err))
			continue
		}
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			delete(self.recoverRefs, refId)
		}()
	}
	// with a source, a conflict branch without a journal has no authenticated remote origin after a restart
	if restartRefIds != nil && source == nil {
		if err := self.queueLeftConflicts(ctx, restartRefIds); err != nil {
			return errors.Join(append(failures, err)...)
		}
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.restartRefIds = nil
	}()
	return errors.Join(failures...)
}

// Whether a round is to call recoverOwed now, and when the next is, zero for none.
func (self *EvsGitReceiver) recoverDue() (bool, time.Time) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if len(self.recoverRefs) == 0 && self.restartRefIds == nil && self.restartMs == 0 {
		return false, time.Time{}
	}
	return !self.clock.Now().Before(self.recoverAt), self.recoverAt
}

// Whether err is another reason than the last try's, which it then is.
func (self *EvsGitReceiver) recoverSaidNew(err error) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	said := self.recoverSaid
	self.recoverSaid = err.Error()
	return self.recoverSaid != said
}

// One ref's steps of a restart, on the updates it found. A journal of another store than the one in use is left to
// the queue, which holds it.
func (self *EvsGitReceiver) recoverRef(ctx context.Context, refId Id, source *evsCacheStoreRef, restart *evsGitRestart) error {
	if err := self.recoverGitTransfer(ctx, refId, source); err != nil {
		if errors.Is(err, errEvsQueueStoreChanged) {
			self.queue(refId, 0)
			return nil
		}
		return err
	}
	if err := self.engine.recoverConflictHandoff(ctx, refId, source); err != nil {
		if errors.Is(err, errEvsQueueStoreChanged) {
			self.queue(refId, 0)
			return nil
		}
		return err
	}
	sent, settle := false, false
	err := self.withApply(ctx, refId, func() error {
		journal, err := self.engine.state.journal(refId)
		if err != nil {
			return err
		}
		if err := journal.checkSource(source); err != nil {
			return err
		}
		if journal.Remade {
			// mend's to judge, at the ref's first round
			return nil
		}
		_, owned := EvsOwnedRefOwner(journal.RefName)
		changed := false
		for _, update := range slices.Clone(journal.Updates) {
			if !restart.found(update) {
				// a live receive's, which its own steps end
				continue
			}
			if update.Queue != nil {
				if err := self.recoverGit(ctx, refId, journal, update); err != nil {
					return err
				}
				settle = settle || journal.update(update.Seq) == nil
				sent = sent || update.State == EvsJournalSent
				continue
			}
			switch update.State {
			case EvsJournalReceived:
				changed = true
				if !owned {
					journal.deleteUpdate(update.Seq)
					continue
				}
				gitRef := EvsGitRefOfName(journal.RefName)
				local, err := self.mount.localRef(ctx, gitRef)
				if err != nil {
					return err
				}
				old, _ := evsOidOfText(update.Old)
				new, _ := evsOidOfText(update.New)
				if evsOidEqual(local, old) {
					if err := self.mount.updateRefs(ctx, []string{evsUpdateRefLine(gitRef, new, old)}); err != nil {
						journal.deleteUpdate(update.Seq)
						continue
					}
					update.State = EvsJournalLocal
				} else if !evsOidEqual(local, new) {
					journal.deleteUpdate(update.Seq)
				} else {
					update.State = EvsJournalLocal
				}
			case EvsJournalSent:
				sent = true
			}
		}
		if changed {
			if err := self.engine.state.writeJournal(refId, journal); err != nil {
				return err
			}
		}
		return self.admitLegacy(ctx, refId, journal)
	})
	if errors.Is(err, errEvsQueueStoreChanged) {
		self.queue(refId, 0)
		return nil
	}
	if err != nil {
		return err
	}
	if settle {
		if err := self.engine.settle(ctx, refId); err != nil {
			return err
		}
	}
	if sent {
		if err := self.resolve(ctx, refId); err != nil && self.client.log.V(1).Enabled() {
			self.client.log.Infof("[evs]resolve of repo %s ref %s: %v", self.mount.RepoId, refId, err)
		}
	}
	self.queue(refId, 0)
	return nil
}

// Queues each conflict branch of this sidecar's that settle made before a crash took its queue entry: one with no
// journal, now or at the restart, whose refs restartRefIds are.
func (self *EvsGitReceiver) queueLeftConflicts(ctx context.Context, restartRefIds map[Id]bool) error {
	sidecarId, err := self.client.ownSidecarId()
	if err != nil {
		return err
	}
	refIds, err := self.engine.state.journalRefIds()
	if err != nil {
		return err
	}
	// a handoff still to end queues its own branch
	parked := map[string]bool{}
	for _, refId := range refIds {
		journal, err := self.engine.state.journal(refId)
		if err != nil {
			return err
		}
		if journal.Conflict != nil {
			parked[string(journal.Conflict.RefName)] = true
		}
	}
	branches, err := self.engine.ConflictBranches(ctx)
	if err != nil {
		return err
	}
	for _, branch := range branches {
		if parked[string(branch)] {
			continue
		}
		if owner, ok := EvsOwnedRefOwner(branch); !ok || owner != sidecarId {
			continue
		}
		refId, err := self.repo.resolveRefId(ctx, branch, nil)
		if err != nil {
			return err
		}
		if restartRefIds[refId] || slices.Contains(refIds, refId) {
			continue
		}
		record, err := self.engine.GitRef(ctx, refId)
		if err != nil {
			return err
		}
		local, err := self.mount.localRef(ctx, evsGitBranchPrefix+string(branch))
		if err != nil {
			return err
		}
		if local == nil || evsOidEqual(local, record.Tip) {
			continue
		}
		// whose updates the branch took went with the crash, so it reads untrusted
		if err := self.engine.queueConflict(ctx, &evsGitSettled{conflictRef: branch, conflictCommit: local, conflictTainted: true}); err != nil {
			return err
		}
	}
	return nil
}

// Runs the mount: the sync engine's restart and loop, and the receive path's restart and queue, until ctx ends.
func (self *EvsLocalRepo) Run(ctx context.Context) error {
	self.start(ctx)
	return self.run(ctx)
}

// Reconciles the durable ref and receive journals before the live loops start.
func (self *EvsLocalRepo) start(ctx context.Context) {
	if err := self.sync.Start(ctx); err != nil {
		self.sync.client.log.Warningf("[evs]the mount of repo %s did not start clean: %v", self.RepoId, err)
	}
	if err := self.receiver.Start(ctx); err != nil {
		self.sync.client.log.Warningf("[evs]the receive path of repo %s did not start clean: %v", self.RepoId, err)
	}
}

// Publishes queued pushes and follows remote refs until shutdown.
func (self *EvsLocalRepo) run(ctx context.Context) error {
	queued := make(chan error, 1)
	go func() {
		queued <- self.receiver.runQueue(ctx)
	}()
	err := self.sync.run(ctx)
	<-queued
	self.sync.unregisterIndexes()
	return err
}

// The receiver of the mount.
func (self *EvsLocalRepo) Receiver() *EvsGitReceiver {
	return self.receiver
}

// An import's attempt journaled before its first POST: an update of kind 3 SENT with it, so a restart resolves an
// import's push from the history as it does any other (DESIGN-DETAILS 8.2.8; a helper's DELETE included).
func (self *EvsGitReceiver) journalImportAttempt(ctx context.Context, refId Id, refName []byte, attempt *EvsGitPublishAttempt) error {
	return self.withApply(ctx, refId, func() error {
		journal, err := self.engine.state.journal(refId)
		if err != nil {
			return err
		}
		source, err := self.client.gitJournalSource(ctx)
		if err != nil {
			return err
		}
		if err := journal.checkSource(source); err != nil {
			return err
		}
		self.client.setJournalStore(ctx, journal, source)
		journal.RefName = refName
		open := false
		for _, update := range journal.Updates {
			open = open || (update.Kind == EvsJournalKindImport && update.New == evsOidText(attempt.New))
		}
		if !open {
			journal.add(attempt.Old, attempt.New, EvsJournalSent, EvsJournalKindImport, self.clock.Now())
		}
		journal.addAttempt(&EvsJournalAttempt{
			PushId: attempt.PushId, StatementSha256: evsStatementHashText(attempt.StatementSha256),
			BaseVersion: attempt.BaseVersion, BaseChain: hex.EncodeToString(attempt.BaseChain[:]), Old: evsOidText(attempt.Old),
			New: evsOidText(attempt.New), TimeMs: attempt.TimeMs, Parts: attempt.Parts,
		})
		return self.engine.state.writeJournal(refId, journal)
	})
}
