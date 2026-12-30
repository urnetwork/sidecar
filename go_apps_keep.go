//go:build !ios_extension && !sidecar_http

// Keeping a Go app running on another device of the person's (DESIGN-UI T77; DESIGN-COMPUTE.md §58.7). No device calls
// another: what is chosen, how it goes and what is asked lie in the person's vault, so it works as soon as both are
// there.
//
//	choose     the person's yes names the device, the file by its hash and each name with its audience and end. It writes
//	           the permission to publish there and puts the device on the Go app's list
//	fetch      that device reads the file from the network's storage, hashes it, keeps it and runs it; from then on it
//	           needs the storage for the Go app's data alone, which waits or is read from what it kept (go_app_evs.go)
//	one yes    the request to publish that the other device then files is decided here with that same yes, if device,
//	           Go app, file, host, audience and end are exactly those the person saw. Any other request waits for them
//	restart    a device that starts again runs what it is listed for. A Go app that failed isn't started over and over:
//	           the person sees that it failed
//	stop       the device's place on the list goes, and it ends the run when it reads that

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A device where a Go app could run.
type GoAppPlace struct {
	DeviceId   Id     `json:"device_id"`
	DeviceName string `json:"device_name"`
	// it answers now
	Online bool `json:"online,omitempty"`
	// it runs this same file
	Running bool `json:"running,omitempty"`
}

// Where else a Go app can run.
type GoAppPlaces struct {
	// of the file, the devices and what would be published, for RunOn
	Digest string        `json:"digest"`
	Places []*GoAppPlace `json:"places"`
	// what each of them would publish, as the run here does
	Names []*GoAppName `json:"names,omitempty"`
	// the file has never run on any device: what the person sees before it does, whose yes RunOn's is too. Digest covers it
	Review *GoAppReview `json:"review,omitempty"`
}

// One request to publish that the person's yes to another device covers.
type goAppExpectedPublish struct {
	deviceId      Id
	agentId       Id
	name          string
	audience      string
	expiresMillis int64
	summary       string
}

// The words a Go app's request to publish carries, with its file.
func goAppPublishSummary(name string, sha256 string) string {
	return "The Go app " + strconv.Quote(name) + ", file " + sha256[:min(16, len(sha256))] + ", serves this name itself."
}

// Where else a Go app can run: the file that runs here, or the last one built where none does. From every app, a page in a
// browser too.
func (self *GoApps) Places(ctx context.Context, key string) (*GoAppPlaces, error) {
	if err := goAppPersonCalls(ctx); err != nil {
		return nil, err
	}
	record, err := self.record(ctx, key)
	if err != nil {
		return nil, err
	}
	places, _, err := self.placesOf(ctx, record)
	if err != nil {
		return nil, err
	}
	if places.Review != nil {
		// after the digest, which a device's new name doesn't change
		review := *places.Review
		review.Permissions = self.shownPermissions(ctx, &GoAppGrants{Permissions: review.Permissions})
		places.Review = &review
	}
	return places, nil
}

// The places of a Go app, with the file that would run there.
func (self *GoApps) placesOf(ctx context.Context, record *goAppRecord) (*GoAppPlaces, *GoAppFile, error) {
	key, places, file := record.Key, &GoAppPlaces{Places: []*GoAppPlace{}}, record.File
	if live := self.live(key); live != nil {
		file, places.Names = live.file, live.run.names()
	} else {
		review, err := self.review(ctx, record)
		if err != nil {
			return nil, nil, err
		}
		if !review.Seen {
			places.Review = review
		}
	}
	devices, err := self.parts.places(ctx)
	if err != nil {
		return nil, nil, err
	}
	statuses, err := self.statuses(ctx)
	if err != nil {
		return nil, nil, err
	}
	shown := []string{}
	for _, device := range devices {
		place := *device
		for _, status := range statuses[goAppFileName(key)] {
			place.Running = place.Running || status.DeviceId == place.DeviceId && status.EndedAtMillis == 0 && status.FileSha256 == file.Sha256
		}
		places.Places = append(places.Places, &place)
		shown = append(shown, place.DeviceId.String(), place.DeviceName)
	}
	places.Digest = goAppDigest(key, file.Sha256, shown, places.Names, places.Review)
	return places, file, nil
}

// Runs the file that Places showed on another device too, with the names it publishes here. Where it has never run, the
// yes is the one of Run as well, and keeps the permissions of permissionKeys that the file before had. It answers once
// that device runs it, or with why it doesn't; while the device takes long it stays on the list, and the run there is
// shown as waiting. In a browser it takes the person's presence key. check is the presence check that deciding its request
// may ask for.
func (self *GoApps) RunOn(ctx context.Context, key string, deviceId Id, digest string, permissionKeys []string, check SidecarPresenceCheck) error {
	if err := goAppPersonCalls(ctx); err != nil {
		return err
	}
	record, err := self.record(ctx, key)
	if err != nil {
		return err
	}
	places, runs, err := self.placesOf(ctx, record)
	if err != nil {
		return err
	}
	if places.Digest != digest {
		return goAppRefusal(GoAppRefusedChanged, "the Go app or the devices changed since they were shown", nil)
	}
	at := slices.IndexFunc(places.Places, func(place *GoAppPlace) bool { return place.DeviceId == deviceId })
	if at < 0 {
		return goAppRefusal(GoAppRefusedGone, "that device isn't there any more", nil)
	}
	if !places.Places[at].Online {
		return goAppRefusal(GoAppRefusedDeviceOffline, "that device is off", nil)
	}
	kept, err := places.keptPermissions(permissionKeys)
	if err != nil {
		return err
	}
	saving := goAppRunOnSaving(key, runs.Sha256, deviceId, kept)
	saving.facts = goAppRunOnFacts(record.Name, self.parts.names(), deviceId, kept)
	confirm := self.parts.confirmSave(saving)
	if places.Review != nil {
		if err := self.acceptFile(ctx, key, runs, kept, confirm); err != nil {
			return err
		}
	}
	now := self.parts.clock.Now()
	expected := []*goAppExpectedPublish{}
	for _, name := range places.Names {
		expected = append(expected, &goAppExpectedPublish{deviceId: deviceId, agentId: goAppAgentId(key), name: name.Name, audience: name.Audience,
			expiresMillis: name.ExpiresMillis, summary: goAppPublishSummary(record.Name, runs.Sha256)})
	}
	if 0 < len(expected) {
		if _, err := self.changeGrants(ctx, key, runs.Sha256, func(grants *GoAppGrants) error {
			if err := confirm(ctx); err != nil {
				return err
			}
			for _, publish := range expected {
				grants.put(&GoAppPermission{Key: goAppPermissionKey(goAppAreaTls, publish.name, &deviceId), Area: goAppAreaTls, Thing: publish.name, Name: publish.name,
					Access: GoAppAccessAllow, DeviceId: &deviceId, Audience: publish.audience, ExpiresMillis: publish.expiresMillis, AtMillis: now.UnixMilli()})
			}
			return nil
		}); err != nil {
			return err
		}
	}
	if _, err := self.changeRecord(ctx, key, func(record *goAppRecord) error {
		if err := confirm(ctx); err != nil {
			return err
		}
		if places.Review != nil {
			// the one that the next file is compared with
			record.Ran = runs
		}
		record.Keep = slices.DeleteFunc(record.Keep, func(keep *goAppKeep) bool { return keep.DeviceId == deviceId })
		file := *runs
		file.Source = nil
		record.Keep = append(record.Keep, &goAppKeep{DeviceId: deviceId, File: &file, AtMillis: now.UnixMilli()})
		return nil
	}); err != nil {
		return err
	}
	self.notify(key, false)
	return self.awaitPlace(ctx, key, deviceId, runs.Sha256, now, expected, check)
}

// Of the permissions that the file before had, those the person keeps.
func (self *GoAppPlaces) keptPermissions(permissionKeys []string) ([]*GoAppPermission, error) {
	if self.Review == nil {
		if 0 < len(permissionKeys) {
			return nil, goAppRefusal(GoAppRefusedChanged, "a permission to keep isn't there any more", nil)
		}
		return nil, nil
	}
	return self.Review.keptPermissions(permissionKeys)
}

// Waits for the other device to run the file under all its names, deciding its requests to publish on the way.
func (self *GoApps) awaitPlace(ctx context.Context, key string, deviceId Id, sha256 string, since time.Time, expected []*goAppExpectedPublish, check SidecarPresenceCheck) error {
	end := since.Add(self.parts.settings.PlaceTimeout)
	open := slices.Clone(expected)
	for {
		for _, publish := range slices.Clone(open) {
			decided, err := self.parts.approvePublish(ctx, publish, check)
			if err != nil {
				return goAppRefusal(GoAppRefusedFailed, "its request to publish couldn't be decided: it waits with your approvals", err)
			}
			if decided {
				open = slices.DeleteFunc(open, func(other *goAppExpectedPublish) bool { return other == publish })
			}
		}
		status := &GoAppRunView{}
		version, err := loadGoAppFile(ctx, self.parts.store, goAppStatusPath(deviceId, key), status)
		if err != nil {
			return err
		}
		if version != "" && status.FileSha256 == sha256 && since.UnixMilli() <= max(status.StartedAtMillis, status.EndedAtMillis) {
			if status.EndedAtMillis != 0 {
				return goAppRefusal(GoAppRefusedFailed, "it ended there: "+status.ErrorText, nil)
			}
			serves := func(publish *goAppExpectedPublish) bool {
				return slices.ContainsFunc(status.Names, func(name *GoAppName) bool { return name.Name == publish.name })
			}
			if !slices.ContainsFunc(expected, func(publish *goAppExpectedPublish) bool { return !serves(publish) }) {
				self.notify(key, false)
				return nil
			}
		}
		if !self.parts.clock.Now().Before(end) {
			return goAppRefusal(GoAppRefusedDeviceOffline, "it doesn't run there yet: it starts once that device takes it", nil)
		}
		select {
		case <-self.parts.clock.After(self.parts.settings.PlaceInterval):
		case <-ctx.Done():
			return ctx.Err()
		case <-self.ctx.Done():
			return self.ctx.Err()
		}
	}
}

// How this device's run of a Go app is, on its way into the vault.
type goAppStatusWrite struct {
	// a write is due
	due bool
	// held through a write, so that one which the vault kept waiting doesn't end up over a later one
	writeLock sync.Mutex
	// what stands there, without its time, by writeLock
	digest string
}

// Tells whoever watches, and the person's other devices a little later.
func (self *GoApps) runChanged(key string) {
	self.notify(key, false)
	due := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		status := self.keyStatus[key]
		if status == nil {
			status = &goAppStatusWrite{}
			self.keyStatus[key] = status
		}
		if status.due {
			return false
		}
		status.due = true
		return true
	}()
	if due {
		// off the clock's goroutine: a write that the storage has wait for a while needs the clock to go on
		self.parts.clock.AfterFunc(self.parts.settings.StatusInterval, func() { go self.writeStatus(self.ctx, key) })
	}
}

// Writes how the run is into this device's own place in the vault, where it isn't said there yet.
func (self *GoApps) writeStatus(ctx context.Context, key string) {
	self.stateLock.Lock()
	written := self.keyStatus[key]
	self.stateLock.Unlock()
	written.writeLock.Lock()
	defer written.writeLock.Unlock()
	self.stateLock.Lock()
	written.due = false
	self.stateLock.Unlock()
	view := self.ownRun(ctx, key)
	if view == nil {
		return
	}
	view.ThisDevice, view.Online = false, false
	digest := goAppDigest(view)
	if digest == written.digest {
		return
	}
	view.SeenAtMillis = self.parts.clock.Now().UnixMilli()
	if _, err := changeGoAppFile(ctx, self.parts.store, goAppStatusPath(view.DeviceId, key), func(status *GoAppRunView) (bool, error) {
		*status = *view
		return true, nil
	}); err != nil {
		if ctx.Err() == nil {
			self.parts.log.Warningf("[go-app]how a Go app runs wasn't written for the other devices yet: %v", err)
		}
		return
	}
	written.digest = digest
}

// Does what the vault says for this device, whenever it changes and now and then without word of a change, until the
// app closes.
func (self *GoApps) follow() {
	changed := make(chan struct{}, 1)
	wake := func(logOnly bool) {
		if logOnly {
			self.logsMoved()
			return
		}
		self.notify("", false)
		select {
		case changed <- struct{}{}:
		default:
		}
	}
	first, watched := true, func() {}
	defer func() { watched() }()
	wait := self.parts.settings.StatusInterval
	for self.ctx.Err() == nil {
		err := self.reconcile(self.ctx, first)
		self.wakeLogAnswers("")
		if err == nil && first {
			first = false
			watched = self.parts.watch(self.ctx, wake)
			wait = self.parts.settings.FollowInterval
		} else if err != nil {
			// before the vault is open, or while it can't be read
			wait = min(2*wait, self.parts.settings.FollowInterval)
		}
		select {
		case <-changed:
		case <-self.parts.clock.After(wait):
		case <-self.ctx.Done():
		}
	}
}

// Starts what this device is to keep running, ends what it isn't, and does what was asked of its runs. first is the
// app's first look, when nothing of before runs any more.
func (self *GoApps) reconcile(ctx context.Context, first bool) error {
	deviceId, _, err := self.parts.thisDevice()
	if err != nil {
		return err
	}
	names, err := self.parts.store.list(ctx, goAppVaultAppDirectory)
	if err != nil {
		return err
	}
	var failed error
	for _, name := range names {
		record := &goAppRecord{}
		version, err := loadGoAppFile(ctx, self.parts.store, goAppVaultAppDirectory+"/"+name, record)
		if err == nil && (version == "" || goAppFileName(record.Key) != name) {
			continue
		}
		if err == nil {
			err = self.reconcileApp(ctx, deviceId, record, first)
		}
		if err != nil {
			// the others go on
			failed = errors.Join(failed, err)
			self.parts.log.Warningf("[go-app]what this device keeps running couldn't be looked up: %v", err)
		}
	}
	self.settle(ctx)
	return failed
}

// Ends what this device's Go apps signed by, where the person took it back or the file isn't the Go app's any more.
// What can't be told to the log yet is told at a later look.
func (self *GoApps) settle(ctx context.Context) {
	if err := self.parts.settle(ctx, self.signAccess); err != nil && ctx.Err() == nil {
		self.parts.log.Infof("[go-app]a Go app's Delegation ends later: %v", err)
	}
}

// The repos that a Go app's file may sign for now, nothing for a file that is neither the Go app's last one nor one that
// runs or is kept running.
func (self *GoApps) signAccess(key string, sha256 string) (map[Id]bool, error) {
	record, err := self.record(self.ctx, key)
	if err != nil {
		return nil, err
	}
	its := func(file *GoAppFile) bool { return file != nil && file.Sha256 == sha256 }
	if self.liveOf(key, sha256) == nil && !its(record.File) && !slices.ContainsFunc(record.Keep, func(keep *goAppKeep) bool { return its(keep.File) }) {
		return nil, nil
	}
	grants, err := self.grants(self.ctx, key, sha256)
	if err != nil {
		return nil, err
	}
	return grants.evsAccess(self.parts.clock.Now()), nil
}

// Brings one Go app on this device to what the vault says: starts it, ends it, or takes the orders for its run.
func (self *GoApps) reconcileApp(ctx context.Context, deviceId Id, record *goAppRecord, first bool) error {
	keep := record.keepOf(deviceId)
	self.stateLock.Lock()
	last := self.keyRuns[record.Key]
	self.stateLock.Unlock()
	if last == nil && first && keep == nil {
		// what ran as the app closed runs no more, which the other devices are told
		if view := self.ownRun(ctx, record.Key); view != nil && view.State == GoAppStateStopped {
			self.runChanged(record.Key)
		}
	}
	if live := self.live(record.Key); live != nil {
		if live.kept != nil && keep == nil {
			live.run.cancel(errGoAppStopped)
			return nil
		}
		for _, order := range record.Orders {
			if order.RunId == live.run.harness.Id() && self.takeOrder(live, order) {
				switch order.Kind {
				case goAppOrderStop:
					live.run.cancel(errGoAppStopped)
				case goAppOrderDeny:
					live.run.deny(order.Question)
				case goAppOrderNeeded:
					live.run.active()
				}
				self.runChanged(record.Key)
			}
		}
		if live.run.agent == nil {
			if err := self.readLiveGrants(ctx, record.Key, live); err != nil {
				return err
			}
		}
	}
	if keep == nil || last != nil && last.kept != nil && last.kept.AtMillis == keep.AtMillis || last != nil && last.kept == nil && keep.AtMillis <= last.startedMillis {
		// nothing is to be kept, or this very wish was taken up already, whatever became of the run
		return nil
	}
	live, err := self.start(ctx, record, keep.File, keep, nil)
	if err != nil {
		log, logErr := self.logOf(record.Key)
		if logErr == nil {
			log.note("it couldn't be started yet: " + err.Error())
		}
		return fmt.Errorf("starting %s: %w", record.Name, err)
	}
	live.run.log.note("this device keeps it running")
	return nil
}

// Whether an order wasn't done yet by this run.
func (self *GoApps) takeOrder(live *goAppLive, order *goAppOrder) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	key := fmt.Sprintf("%s %s %d", order.Kind, order.Question, order.AtMillis)
	taken := live.orderedAt[key]
	live.orderedAt[key] = true
	return !taken
}

// The person's other devices that stay up and could run a Go app, and whether each answers now, as its own list of
// listeners tells.
func (self *Sidecar) goAppPlaces(ctx context.Context) ([]*GoAppPlace, error) {
	devices, err := self.Devices()
	if err != nil {
		return nil, err
	}
	online := map[Id]bool{}
	if listeners, err := self.Listeners(); err == nil {
		if viewer, err := listeners.Viewer(); err == nil {
			if view, err := viewer.ListSeen(ctx); err == nil {
				for _, device := range view.Devices {
					online[device.SidecarId] = device.Listed && !device.Suspended && device.Badge.Kind != ListenersBadgeOffline
				}
			}
		}
	}
	places := []*GoAppPlace{}
	for _, device := range devices {
		if !device.This && !device.ReadOnly && !device.Ephemeral && device.State == MemberDeviceLive {
			places = append(places, &GoAppPlace{DeviceId: device.SidecarId, DeviceName: device.Name, Online: online[device.SidecarId]})
		}
	}
	return places, nil
}

// Decides the one request that is exactly what the person said yes to. A request that differs in anything stays with
// their approvals.
func (self *Sidecar) approveGoAppPublish(ctx context.Context, expected *goAppExpectedPublish, check SidecarPresenceCheck) (bool, error) {
	if SidecarProgramCalls(ctx) {
		return false, ErrSidecarActMode
	}
	approver, err := self.ApprovalApprover()
	if err != nil {
		return false, err
	}
	waiting, err := approver.log.Pending(ctx)
	if err != nil {
		return false, err
	}
	for _, pending := range waiting {
		if pending.Refused == nil && pending.Request != nil && expected.is(pending.Request) {
			approvalId, err := IdFromBytes(pending.Request.Request.GetApprovalId())
			if err != nil {
				continue
			}
			return true, approver.Decide(ctx, approvalId, &SidecarRequestDecision{Decision: SidecarDecisionApprove, RequestSha256: pending.Request.Sha256Hex()}, SidecarActConfirmed, check)
		}
	}
	return false, nil
}

// Whether request is the publish that is expected, and nothing beside it: the action is built here anew from what the
// person saw, and has to be equal field by field.
func (self *goAppExpectedPublish) is(request *StoredApprovalRequest) bool {
	port, host, _ := strings.Cut(strings.TrimPrefix(self.name, "tls/"), "/")
	number, err := strconv.ParseUint(port, 10, 16)
	audience, ok := tlsPublishAudienceOf(self.audience)
	if err != nil || !ok || self.expiresMillis == 0 || request.Action == nil || request.Action.Action == nil {
		return false
	}
	action := request.Action.Action
	want := &protocol.CanonicalAction{
		Kind: uint32(SidecarActionPublish), Version: 1, Host: host, Port: uint32(number), Audience: uint32(audience), AppMode: uint32(protocol.AclAppMode_ACL_APP_MODE_HTTP),
		Subject: self.deviceId.Bytes(), GrantDst: []string{"dns:" + host, "sock:" + self.name}, GrantAllow: []string{"publish", "listen"},
		ExpiresMillis: self.expiresMillis,
		// the network's rule that lets the device ask, which the core of the asking device found and each check of the grant
		// looks up again, and the scope that every action of the network's carries
		RuleId: action.GetRuleId(), Scope: action.GetScope(),
	}
	return bytes.Equal(request.Request.GetRequesterSidecarId(), self.deviceId.Bytes()) && bytes.Equal(request.Request.GetAgentId(), self.agentId.Bytes()) &&
		request.Request.GetSummary() == self.summary && request.Request.GetUses() <= 1 && request.Request.GetLocalPort() == 0 &&
		proto.Equal(action, want)
}
