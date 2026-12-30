//go:build !ios_extension && !sidecar_http

// A Go app's runs on this device: starting a file, its state while it runs and after it, and what the person says to
// it (DESIGN-COMPUTE.md §58.4 to §58.7; DESIGN-UI T74 to T76).
//
// A file is hashed here before each start, from the bytes that then run, never taken from a name or a report. The
// bytes come from the network's storage, or from the copy that this device keeps in its local store, so a Go app
// starts while the storage is away. One run of a Go app is here at a time: starting it again ends the one before.

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
)

// Why a run's context ended, beside errGoAppEnded: the person ended it, or took back what it was allowed.
var errGoAppStopped = errors.New("go app: the person ended it")

// A Go app's run on this device, or its last one.
type goAppLive struct {
	run *goAppRun
	// what it runs
	file *GoAppFile
	// started because the person keeps it running here
	kept          *goAppKeep
	startedMillis int64
	// the log's last line before it
	logSeq uint64
	done   chan struct{}

	// Held from reading or changing what the file may do until the run has it: one that was read before another change and
	// given to the run after it would look like a permission taken back, which ends the run.
	grantsLock sync.Mutex

	// under the manager's state lock
	state     string
	errorText string
	endMillis int64
	names     []*GoAppName
	// the person's answer to whether it's still needed
	orderedAt map[string]bool
}

// The runs here that go on.
func (self *GoApps) lives() []*goAppLive {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	lives := []*goAppLive{}
	for _, live := range self.keyRuns {
		if live.endMillis == 0 {
			lives = append(lives, live)
		}
	}
	return lives
}

// The run of a Go app here that goes on, nil for none.
func (self *GoApps) live(key string) *goAppLive {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if live := self.keyRuns[key]; live != nil && live.endMillis == 0 {
		return live
	}
	return nil
}

// The id that a Go app's own runs name as who acts, the same for each run of it. No agent's registration has it.
func goAppAgentId(key string) Id {
	sum := sha256.Sum256([]byte("go app agent\x00" + key))
	id := Id{}
	copy(id[:], sum[:])
	return id
}

// The bytes of a file, whose hash is computed here: the copy this device kept, else the storage's, which is kept then.
func (self *GoApps) fileBytes(ctx context.Context, repoId Id, file *GoAppFile) ([]byte, error) {
	kept, keptErr := self.parts.localStore().Directory(goAppLocalDirectory, goAppLocalClass)
	if keptErr == nil {
		if content, err := readGoAppLocalFile(kept, "file-"+file.Sha256); err == nil && content != nil && goAppSha256(content) == file.Sha256 {
			return content, nil
		}
	}
	repo, err := self.builtRepo(repoId, file.InVault)
	if err != nil {
		return nil, err
	}
	content, _, err := readGoAppEvsFile(ctx, repo, file.Path, self.parts.settings.FileByteCount)
	if err != nil {
		return nil, err
	}
	if goAppSha256(content) != file.Sha256 {
		return nil, goAppRefusal(GoAppRefusedChanged, "the file isn't the one that was built", nil)
	}
	self.keepFile(file.Sha256, content)
	return content, nil
}

// The repo that a built file lies in.
func (self *GoApps) builtRepo(repoId Id, inVault bool) (goAppEvsRepo, error) {
	if inVault {
		return self.network().vaultRepo()
	}
	repo := self.network().evsRepo(repoId)
	if repo == nil {
		return nil, ErrGoAppUnavailable
	}
	return repo, nil
}

// Keeps a file on this device. One that can't be kept is read from the storage at the next start.
func (self *GoApps) keepFile(sha256 string, content []byte) {
	kept, err := self.parts.localStore().Directory(goAppLocalDirectory, goAppLocalClass)
	if err == nil {
		err = writeGoAppLocalFile(kept, "file-"+sha256, content)
	}
	if err != nil {
		self.parts.log.Warningf("[go-app]a file wasn't kept on this device: %v", err)
	}
}

// A file's hash as every place here names it.
func goAppSha256(content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])
}

// Starts file here, ending the run before it, but for an agent none that isn't its own. kept is nil where the person
// started it, and agent where no agent did.
func (self *GoApps) start(ctx context.Context, record *goAppRecord, file *GoAppFile, kept *goAppKeep, agent *GoAppAgentRun) (*goAppLive, error) {
	host := self.theHost()
	if host.Engine == nil {
		return nil, ErrGoAppNoEngine
	}
	content, err := self.fileBytes(ctx, record.RepoId, file)
	if err != nil {
		return nil, err
	}
	grants, err := self.grants(ctx, record.Key, file.Sha256)
	if err != nil {
		return nil, err
	}
	deviceId, deviceName, err := self.parts.thisDevice()
	if err != nil {
		return nil, err
	}
	log, err := self.logOf(record.Key)
	if err != nil {
		return nil, err
	}
	acts, err := newGoAppActs(self.parts.localStore(), self.parts.clock, record.Key)
	if err != nil {
		return nil, err
	}

	self.startLock.Lock()
	defer self.startLock.Unlock()
	before := self.live(record.Key)
	if agent != nil {
		if err := agent.stands(); err != nil {
			return nil, err
		}
		if before != nil && !before.isOf(agent) {
			return nil, goAppRefusal(GoAppRefusedNotAllowed, "the person runs this Go app, or another agent does", nil)
		}
	}
	if before != nil {
		before.run.cancel(errGoAppStopped)
		if !self.awaitEnd(before) {
			return nil, goAppRefusal(GoAppRefusedFailed, "the run before this one doesn't end", nil)
		}
	}
	runCtx, cancel := context.WithCancelCause(self.ctx)
	run := &goAppRun{
		network: self.network(), store: self.parts.store, settings: self.parts.settings, clock: self.parts.clock,
		appKey: record.Key, name: record.Name, repoId: record.RepoId, folder: record.Folder, sha256: file.Sha256,
		deviceId: deviceId, deviceName: deviceName, acts: acts, log: log, ctx: runCtx, cancel: cancel,
		grants: grants, deniedKeys: map[string]bool{}, keyQuestions: map[string]*goAppQuestion{}, keyApprovals: map[string]Id{},
		openNames: map[*goAppOpenName]bool{}, visitorSlots: make(chan struct{}, self.parts.settings.StreamMaxCount), lastActive: self.parts.clock.Now(),
		ownQueuedIds: map[Id]bool{},
	}
	run.changed = func() { self.runChanged(record.Key) }
	if agent != nil {
		run.harness, run.agent = agent.Run, agent
	} else if run.harness, err = self.parts.newRun(ctx, goAppAgentId(record.Key)); err != nil {
		cancel(errGoAppEnded)
		return nil, fmt.Errorf("the app couldn't note a run: %w", err)
	}
	live := &goAppLive{run: run, file: file, kept: kept, startedMillis: self.parts.clock.Now().UnixMilli(), logSeq: log.last(), done: make(chan struct{}),
		state: GoAppStateRunning, orderedAt: map[string]bool{}}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.keyRuns[record.Key] = live
	}()
	log.note("started")
	run.recordAct("app.start", "", GoAppActDone, "")
	go self.runFile(host.Engine, live, content)
	if agent != nil {
		go self.endWithAgent(agent, live.done, func() { run.cancel(errGoAppStopped) })
	}
	self.runChanged(record.Key)
	return live, nil
}

// Runs the file until it ends, on a goroutine of its own.
func (self *GoApps) runFile(engine GoAppEngine, live *goAppLive, content []byte) {
	defer close(live.done)
	run := live.run
	pipe := &goAppPipe{run: run}
	end, err := engine.RunGoApp(run.ctx, &GoAppEngineRun{
		File: content, Sha256: run.sha256, Args: []string{run.name}, Areas: GoAppAreas(), Pipe: pipe,
		MaxMemoryByteCount: self.parts.settings.MemoryByteCount, MaxFileByteCount: int64(self.parts.settings.FileByteCount),
		Output: func(isErr bool, content []byte, droppedByteCount int64) {
			run.active()
			run.log.write(content, droppedByteCount)
		},
		Slow: run.setSlow,
	})
	cause := context.Cause(run.ctx)
	names := run.names()
	run.close(pipe)
	state, errorText := goAppStateOf(end, err, cause)
	if state == GoAppStateFailed {
		// its own words say more than how the engine saw it end
		if words, panicked := run.log.lastWords(); panicked || errorText == "" {
			errorText = words
		}
	}
	note := state
	if errorText != "" {
		note += ": " + errorText
	}
	run.log.note(note)
	run.log.save()
	outcome := GoAppActDone
	if state == GoAppStateFailed {
		outcome = GoAppActFailed
	}
	run.recordAct("app.end", "", outcome, state)
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		live.state, live.errorText, live.endMillis, live.names = state, errorText, max(1, self.parts.clock.Now().UnixMilli()), names
	}()
	self.runChanged(run.appKey)
	self.leaveLogEnd(live)
}

// What an end is to the person, and the words for one that failed; "" where the program's own last line says it.
func goAppStateOf(end *GoAppEnd, err error, cause error) (string, string) {
	switch {
	case errors.Is(cause, errGoAppPipe):
		return GoAppStateFailed, "it sent what this app can't read"
	case cause != nil:
		// it was told to end, however it did
		return GoAppStateStopped, ""
	case err != nil:
		return GoAppStateFailed, "this app couldn't run it: " + err.Error()
	case end.Reason == GoAppEndExited && end.ExitCode == 0:
		return GoAppStateFinished, ""
	case end.Reason == GoAppEndExited:
		return GoAppStateFailed, ""
	case end.Reason == GoAppEndStopped:
		return GoAppStateStopped, ""
	case end.Reason == GoAppEndDeadlock:
		return GoAppStateFailed, "every goroutine waited, and nothing was left to wait for"
	case end.Reason == GoAppEndRefused && end.Code == GoAppEndUnknownImport:
		return GoAppStateFailed, "this file needs a newer app: " + end.Message
	}
	return GoAppStateFailed, end.Message
}

// Waits for a run that was told to end. False where it doesn't within StopTimeout.
func (self *GoApps) awaitEnd(live *goAppLive) bool {
	select {
	case <-live.done:
		return true
	case <-self.parts.clock.After(self.parts.settings.StopTimeout):
		return false
	}
}

// What the run publishes now.
func (self *goAppRun) names() []*GoAppName {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	names := []*GoAppName{}
	for open := range self.openNames {
		if open.published == nil {
			continue
		}
		name := &GoAppName{Url: open.published.Url, Audience: open.published.Audience, Name: open.name}
		name.Host, _ = goAppHostOf(open.published.Url)
		if !open.published.Expires.IsZero() {
			name.ExpiresMillis = open.published.Expires.UnixMilli()
		}
		names = append(names, name)
	}
	slices.SortFunc(names, func(a *GoAppName, b *GoAppName) int { return strings.Compare(a.Name, b.Name) })
	return names
}

// How a Go app runs, or last ran, here; nil where it hasn't since the app opened and nothing was kept of it.
func (self *GoApps) ownRun(ctx context.Context, key string) *GoAppRunView {
	deviceId, deviceName, err := self.parts.thisDevice()
	if err != nil {
		return nil
	}
	self.stateLock.Lock()
	live := self.keyRuns[key]
	self.stateLock.Unlock()
	if live == nil {
		// what this device wrote before it closed
		status := &GoAppRunView{}
		if version, err := loadGoAppFile(ctx, self.parts.store, goAppStatusPath(deviceId, key), status); err != nil || version == "" || status.DeviceId != deviceId {
			return nil
		}
		if status.EndedAtMillis == 0 {
			// it ended with the app that ran it, which last said so then
			status.State, status.EndedAtMillis, status.Names, status.Questions = GoAppStateStopped, status.SeenAtMillis, nil, nil
		}
		status.ThisDevice, status.Online, status.SeenAtMillis = true, true, 0
		return status
	}
	view := &GoAppRunView{DeviceId: deviceId, DeviceName: deviceName, ThisDevice: true, Online: true, RunId: live.run.harness.Id(),
		FileSha256: live.file.Sha256, StartedAtMillis: live.startedMillis, EndsWithApp: self.theHost().EndsWithApp}
	names, questions, waits, idle := live.run.names(), live.run.questions(), live.run.waits(), live.run.isIdle()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	view.State, view.ErrorText, view.EndedAtMillis = live.state, live.errorText, live.endMillis
	view.PublishRefused, view.Slow = live.run.wasPublishDenied(), live.run.isSlow()
	if live.endMillis == 0 {
		view.Names, view.Questions, view.Idle = names, questions, idle
		if waits {
			view.State = GoAppStateWaiting
		}
	}
	return view
}

// Whether the run waits for the person: a question, or an approval that stands open.
func (self *goAppRun) waits() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return 0 < len(self.keyQuestions)+len(self.keyApprovals)
}

// Notes that the engine interprets the file and that this took long.
func (self *goAppRun) setSlow() {
	self.stateLock.Lock()
	self.slow = true
	self.stateLock.Unlock()
	self.log.note("this device interprets Go apps, which makes this one slow")
	self.changed()
}

// Whether setSlow was called.
func (self *goAppRun) isSlow() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.slow
}

// Whether the person refused a name in this run.
func (self *goAppRun) wasPublishDenied() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.publishDenied
}

// Ends a Go app at once on one device, nil for all of them, an endless loop too. Another device ends it when it is
// there. It isn't kept running there any more.
func (self *GoApps) Stop(ctx context.Context, key string, deviceId *Id) error {
	if err := goAppPersonCalls(ctx); err != nil {
		return err
	}
	thisId, _, err := self.parts.thisDevice()
	if err != nil {
		return err
	}
	// here first: ending it doesn't wait for the vault
	if live := self.live(key); live != nil && (deviceId == nil || *deviceId == thisId) {
		live.run.cancel(errGoAppStopped)
		if !self.awaitEnd(live) {
			return goAppRefusal(GoAppRefusedFailed, "it doesn't end", nil)
		}
	}
	statuses, err := self.statuses(ctx)
	if err != nil {
		return err
	}
	record, err := self.record(ctx, key)
	if err != nil {
		return err
	}
	orders := []*goAppOrder{}
	for _, status := range statuses[goAppFileName(key)] {
		if status.EndedAtMillis == 0 && (deviceId == nil || *deviceId == status.DeviceId) {
			orders = append(orders, &goAppOrder{Kind: goAppOrderStop, RunId: status.RunId, AtMillis: self.parts.clock.Now().UnixMilli()})
		}
	}
	named := func(keep *goAppKeep) bool { return deviceId == nil || keep.DeviceId == *deviceId }
	if 0 < len(orders) || slices.ContainsFunc(record.Keep, named) {
		if _, err := self.changeRecord(ctx, key, func(record *goAppRecord) error {
			record.Keep = slices.DeleteFunc(record.Keep, named)
			for _, order := range orders {
				record.order(order)
			}
			return nil
		}); err != nil {
			return err
		}
	}
	self.notify(key, false)
	return nil
}

// Notes that a Go app that said nothing for long is still needed, on one device, nil for this one.
func (self *GoApps) Needed(ctx context.Context, key string, deviceId *Id) error {
	if err := goAppPersonCalls(ctx); err != nil {
		return err
	}
	thisId, _, err := self.parts.thisDevice()
	if err != nil {
		return err
	}
	if deviceId == nil || *deviceId == thisId {
		live := self.live(key)
		if live == nil {
			return goAppRefusal(GoAppRefusedGone, "it doesn't run any more", nil)
		}
		live.run.active()
		self.runChanged(key)
		return nil
	}
	return self.orderElsewhere(ctx, key, *deviceId, &goAppOrder{Kind: goAppOrderNeeded})
}

// Asks something of the run on another device.
func (self *GoApps) orderElsewhere(ctx context.Context, key string, deviceId Id, order *goAppOrder) error {
	status := &GoAppRunView{}
	if version, err := loadGoAppFile(ctx, self.parts.store, goAppStatusPath(deviceId, key), status); err != nil {
		return err
	} else if version == "" || status.EndedAtMillis != 0 {
		return goAppRefusal(GoAppRefusedGone, "it doesn't run there any more", nil)
	}
	order.RunId, order.AtMillis = status.RunId, self.parts.clock.Now().UnixMilli()
	_, err := self.changeRecord(ctx, key, func(record *goAppRecord) error {
		record.order(order)
		return nil
	})
	return err
}

// The person's answer to a question: an access of its Accesses, or for a publish allow, with an audience and a time,
// or deny.
type GoAppAnswer struct {
	Access         string `json:"access"`
	Audience       string `json:"audience,omitempty"`
	DurationMillis int64  `json:"duration_millis,omitempty"`
}

// Answers a question of a Go app, wherever it runs. digest is the one shown with it. After a yes to a publish the
// device where it runs files its own approval request, which is decided as any other is. In a browser that yes takes the
// person's presence key.
func (self *GoApps) Answer(ctx context.Context, key string, questionKey string, digest string, answer *GoAppAnswer) error {
	if err := goAppPersonCalls(ctx); err != nil {
		return err
	}
	record, err := self.record(ctx, key)
	if err != nil {
		return err
	}
	statuses, err := self.statuses(ctx)
	if err != nil {
		return err
	}
	app, err := self.appOf(ctx, record, statuses[goAppFileName(key)])
	if err != nil {
		return err
	}
	var run *GoAppRunView
	var question *GoAppQuestion
	changed := false
	for _, shown := range app.Runs {
		for _, asked := range shown.Questions {
			if asked.Key != questionKey {
				continue
			}
			if asked.Digest == digest {
				run, question = shown, asked
			} else {
				changed = true
			}
		}
	}
	if question == nil && changed {
		return goAppRefusal(GoAppRefusedChanged, "what it asks for isn't what was shown", nil)
	}
	if question == nil || question.ApprovalId != nil {
		return goAppRefusal(GoAppRefusedGone, "this question was answered, or the Go app ended", nil)
	}
	if answer.Access == GoAppAccessDeny {
		if !run.ThisDevice {
			return self.orderElsewhere(ctx, key, run.DeviceId, &goAppOrder{Kind: goAppOrderDeny, Question: questionKey})
		}
		if live := self.live(key); live != nil {
			live.run.deny(questionKey)
		}
		self.runChanged(key)
		return nil
	}
	now := self.parts.clock.Now()
	permission := &GoAppPermission{Key: question.Key, Area: question.Area, Thing: question.Target, Name: question.Thing, IsFile: question.IsFile, Access: answer.Access, AtMillis: now.UnixMilli()}
	if question.Kind == GoAppAskPublish {
		if answer.Access != GoAppAccessAllow || !slices.Contains(question.Audiences, answer.Audience) || answer.DurationMillis <= 0 || question.LongestMillis < answer.DurationMillis {
			return goAppRefusal(GoAppRefusedNotAllowed, "the network's rules don't let this device publish it so", nil)
		}
		deviceId := question.DeviceId
		permission.DeviceId, permission.Audience = &deviceId, answer.Audience
		permission.ExpiresMillis = now.Add(time.Duration(answer.DurationMillis) * time.Millisecond).UnixMilli()
		permission.Started = run.ThisDevice && personStartsKind(ctx, SidecarActionPublish)
	} else if !slices.Contains(question.Accesses, answer.Access) {
		return goAppRefusal(GoAppRefusedFailed, "that is no answer to this question", nil)
	}
	// asked before the run's grants are taken: nothing else of the run waits for the person
	confirm := self.confirmPublish(key, record.Name, run.FileSha256, []*GoAppPermission{permission})
	if err := confirm(ctx); err != nil {
		return err
	}
	var live *goAppLive
	if run.ThisDevice {
		live = self.liveOf(key, run.FileSha256)
	}
	if err := self.changeLiveGrants(ctx, key, run.FileSha256, live, func(grants *GoAppGrants) error {
		if err := confirm(ctx); err != nil {
			return err
		}
		grants.put(permission)
		return nil
	}); err != nil {
		return err
	}
	self.runChanged(key)
	return nil
}

// The run of that very file on this device, nil for none and for one of another build, which gets nothing of this one's.
func (self *GoApps) liveOf(key string, sha256 string) *goAppLive {
	if live := self.live(key); live != nil && live.file.Sha256 == sha256 {
		return live
	}
	return nil
}

// Changes what a file may do, and gives it to live, the file's run on this device, nil for none.
func (self *GoApps) changeLiveGrants(ctx context.Context, key string, sha256 string, live *goAppLive, edit func(grants *GoAppGrants) error) error {
	if live != nil {
		live.grantsLock.Lock()
		defer live.grantsLock.Unlock()
	}
	grants, err := self.changeGrants(ctx, key, sha256, edit)
	if err == nil && live != nil {
		self.applyGrants(ctx, live, grants)
	}
	return err
}

// Gives a run what the vault says that its file may do.
func (self *GoApps) readLiveGrants(ctx context.Context, key string, live *goAppLive) error {
	live.grantsLock.Lock()
	defer live.grantsLock.Unlock()
	grants, err := self.grants(ctx, key, live.file.Sha256)
	if err == nil {
		self.applyGrants(ctx, live, grants)
	}
	return err
}

// Refuses what a question asks until the run ends.
func (self *goAppRun) deny(key string) {
	self.answer(key, nil, true)
}

// Gives a run what its file may do now. What was taken back ends the run, and the grant that a name ran under. The caller
// holds the run's grantsLock.
func (self *GoApps) applyGrants(ctx context.Context, live *goAppLive, grants *GoAppGrants) {
	run := live.run
	now := self.parts.clock.Now()
	lost := run.setGrants(grants, now)
	for _, permission := range lost {
		if permission.DeviceId != nil && *permission.DeviceId == run.deviceId && 0 < len(permission.GrantId) {
			if err := self.parts.revokeGrant(ctx, permission.GrantId); err != nil {
				run.log.note("the app couldn't end the grant of " + permission.Name + " yet: it ends by itself")
			}
		}
	}
	if 0 < len(lost) {
		run.cancel(errGoAppStopped)
	}
}

// Takes what the file may do now, answers the questions it covers, and answers what was taken back.
func (self *goAppRun) setGrants(grants *GoAppGrants, now time.Time) []*GoAppPermission {
	self.stateLock.Lock()
	lost := []*GoAppPermission{}
	for _, held := range self.grants.standing(now) {
		if held.DeviceId != nil && *held.DeviceId != self.deviceId {
			continue
		}
		still := grants.permission(held.Key)
		if still != nil && still.AtMillis == held.AtMillis && len(still.GrantId) == 0 {
			// the run knows its name's grant before the vault does
			still.GrantId = held.GrantId
		}
		// its folder was put down to the file of that name
		isNarrower := still != nil && still.IsFile && !held.IsFile
		if still == nil || isNarrower || still.Access != held.Access || still.Audience != held.Audience {
			if still != nil && !isNarrower && (held.Access == GoAppAccessRead && still.Access == GoAppAccessReadWrite || still.Area == goAppAreaTls) {
				// it may do more, or the same name for others from its next start on
				continue
			}
			lost = append(lost, held)
		}
	}
	self.stateLock.Unlock()
	self.answer("", grants, false)
	return lost
}

// Takes a permission of the Go app's last file back. It ends the Go app wherever it runs, since it was built on it, and
// the next run asks again.
func (self *GoApps) Withdraw(ctx context.Context, key string, permissionKey string) error {
	if err := goAppPersonCalls(ctx); err != nil {
		return err
	}
	record, err := self.record(ctx, key)
	if err != nil {
		return err
	}
	if record.File == nil {
		return goAppRefusal(GoAppRefusedGone, "there is no file", nil)
	}
	live := self.liveOf(key, record.File.Sha256)
	var taken *GoAppPermission
	err = self.changeLiveGrants(ctx, key, record.File.Sha256, live, func(grants *GoAppGrants) error {
		if taken = grants.permission(permissionKey); taken == nil {
			return goAppRefusal(GoAppRefusedGone, "it was withdrawn already", nil)
		}
		grants.Permissions = slices.DeleteFunc(grants.Permissions, func(permission *GoAppPermission) bool { return permission.Key == permissionKey })
		return nil
	})
	if err != nil {
		return err
	}
	if next := self.liveOf(key, record.File.Sha256); next != nil && next != live && next.run.agent == nil {
		// started meanwhile, with what stood before
		if err := self.readLiveGrants(ctx, key, next); err != nil {
			next.run.cancel(errGoAppStopped)
		}
	}
	if thisId, _, err := self.parts.thisDevice(); live == nil && err == nil && taken.DeviceId != nil && *taken.DeviceId == thisId && 0 < len(taken.GrantId) {
		if err := self.parts.revokeGrant(ctx, taken.GrantId); err != nil {
			return fmt.Errorf("it may do nothing any more, and its publish ends later: %w", err)
		}
	}
	self.settle(ctx)
	self.runChanged(key)
	return nil
}
