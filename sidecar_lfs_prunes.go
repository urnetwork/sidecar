//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The Sidecar's part of the daily git-lfs prune (§11.11's prune row; evs_lfs_prune_host.go): what the newest verified
// config state makes of this device's prunes, the reasons the device itself gives not to run one, and `ur status`'s
// lines. ur's daemon binds one host a network, beside its mirrors.
//
// A prune deletes files with nobody watching, so each of these refuses it, asked again before every push that removes:
//
//	state    no verified state stands, this device is not admitted by it, or may no longer write the repo
//	lock     the repo is locked: what is removed there is a version kept, and no room comes back
//	clock    api has not answered this process with a Date, or this device's clock is more than ClockMaxDistance from
//	         api's, at that answer or now, aged by this process's elapsed time. Both have to stand, unlike the measure
//	         `ur status` shows (daemon_device_clock.go), which takes the kinder one: a computer that slept waits for
//	         api's next answer

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

var (
	// What `ur status` answers where no host prunes this network's repos.
	errSidecarNoLfsPrunes = errors.New("this process prunes no git-lfs store for the network")
	// This device's clock is not known to be right, so what is older than a window is not known either.
	ErrEvsLfsPruneClock = errors.New("evs: a git-lfs prune on a device whose clock is not known to be right")
	// The repo's versions are locked, so a removal gives no room back.
	ErrEvsLfsPruneLocked = errors.New("evs: a git-lfs prune in a repo whose versions are locked")
	// No verified state lets this device write the repo.
	ErrEvsLfsPruneNoWriter = errors.New("evs: a git-lfs prune on a device that may not write the repo now")
)

// One network's prune host with what it reads. Safe for concurrent use.
type sidecarLfsPrunes struct {
	running *Sidecar
	host    *EvsLfsPruneHost
}

// Prunes the git-lfs store of each repo mounted on this device once a day, on the network's own evs client, until ctx
// ends. A device with no mount asks evs for nothing.
func (self *Sidecar) BindLfsPrunes(ctx context.Context, clients func() (*EvsClient, error)) error {
	prunes := &sidecarLfsPrunes{running: self}
	settings := self.settings.EvsLfsPrunes
	if settings == nil {
		settings = DefaultEvsLfsPruneHostSettings()
	}
	if settings.ClockMaxDistance <= 0 {
		return fmt.Errorf("%w: a git-lfs prune's largest clock distance is positive", errInvalidSettings)
	}
	host, err := NewEvsLfsPruneHost(ctx, &EvsLfsPruneHostArgs{
		Client: clients, Plan: prunes.plan,
		Refuse: func(repoId Id) error { return prunes.refuse(repoId, settings.ClockMaxDistance) },
		Clock:  self.clock, Log: self.log, Settings: settings,
	})
	if err != nil {
		return err
	}
	prunes.host = host
	self.lfsPrunes.Store(prunes)
	host.Start()
	context.AfterFunc(ctx, func() {
		host.Close()
		self.lfsPrunes.CompareAndSwap(prunes, (*sidecarLfsPrunes)(nil))
	})
	return nil
}

// The newest verified state of the enrolled network and this device's id in it; false while none stands or this device
// is not admitted by it.
func (self *sidecarLfsPrunes) stateNow() (*ConfigState, Id, bool) {
	identity := self.running.currentIdentity()
	if identity == nil || !self.running.Admitted() {
		return nil, Id{}, false
	}
	authority := newSearchRemoteHostAuthority(self.running, identity.NetworkId)
	state, err := authority.config()
	if err != nil {
		return nil, Id{}, false
	}
	selfId, ok := authority.selfId()
	return state, selfId, ok
}

// What the newest verified state makes of this device's prunes, nil while none stands.
func (self *sidecarLfsPrunes) plan() *EvsLfsPruneHostPlan {
	state, selfId, ok := self.stateNow()
	if !ok {
		return nil
	}
	return &EvsLfsPruneHostPlan{
		SidecarId: selfId,
		Indexer:   slices.ContainsFunc(state.Indexers(), func(indexer ConfigIndexer) bool { return indexer.SidecarId == selfId }),
		Writes:    func(repoId Id) bool { return evsLfsPruneWrites(state, selfId, repoId) },
		RepoIds:   evsLfsPruneRepoIds(state, selfId),
	}
}

// The general repos sidecarId may write at state: no other kind has a git-mode ref a person pushes to.
func evsLfsPruneRepoIds(state *ConfigState, sidecarId Id) []Id {
	acl, err := state.Acl()
	if err != nil {
		return nil
	}
	return slices.DeleteFunc(acl.RepoIds(), func(repoId Id) bool {
		return acl.Repo(repoId).GetKind() != protocol.RepoKind_REPO_KIND_GENERAL || !evsLfsPruneWrites(state, sidecarId, repoId)
	})
}

// Whether sidecarId may write the repo at state, itself standing and the repo not deleted.
func evsLfsPruneWrites(state *ConfigState, sidecarId Id, repoId Id) bool {
	acl, err := state.Acl()
	row := state.SidecarRow(sidecarId)
	if err != nil || row == nil || row.GetRevokedAt() != 0 || row.GetParkedAt() != 0 || acl.Suspended(sidecarId) {
		return false
	}
	repo := acl.Repo(repoId)
	return repo != nil && aclRepoRowStands(repo) && slices.Contains(state.RepoWriters(repoId), sidecarId)
}

// The state's part of the file header's rows, nil for nothing: sidecarId may not write the repo, or its versions are
// locked.
func evsLfsPruneStateRefuses(state *ConfigState, sidecarId Id, repoId Id) error {
	switch {
	case !evsLfsPruneWrites(state, sidecarId, repoId):
		return ErrEvsLfsPruneNoWriter
	case state.Repo(repoId).GetLock() == protocol.RepoVersioningLock_REPO_VERSIONING_LOCK_LOCKED:
		return ErrEvsLfsPruneLocked
	}
	return nil
}

// Why nothing of repo may be removed now, nil for nothing: the file header's rows.
func (self *sidecarLfsPrunes) refuse(repoId Id, clockMaxDistance time.Duration) error {
	state, selfId, ok := self.stateNow()
	if !ok {
		return ErrEvsLfsPruneNoWriter
	}
	if err := evsLfsPruneStateRefuses(state, selfId, repoId); err != nil {
		return err
	}
	api := self.running.sidecarApi
	if api == nil {
		return fmt.Errorf("%w: no api to tell it by", ErrEvsLfsPruneClock)
	}
	date, receivedAt := api.lastApiTime()
	now := api.now()
	return evsLfsPruneClock(date, receivedAt, now, now.Sub(receivedAt), clockMaxDistance)
}

// Whether a clock that read receivedAt as api's answer of date arrived, and reads now with elapsed counted since, is
// right within maxDistance: ErrEvsLfsPruneClock where it is not, or where no answer tells.
func evsLfsPruneClock(date time.Time, receivedAt time.Time, now time.Time, elapsed time.Duration, maxDistance time.Duration) error {
	if date.IsZero() || receivedAt.IsZero() {
		return fmt.Errorf("%w: the platform has not answered this device yet", ErrEvsLfsPruneClock)
	}
	// Round takes the elapsed reading off, so each is the wall clock's
	atReceipt := receivedAt.Round(0).Sub(date)
	atNow := now.Round(0).Sub(date.Add(elapsed))
	if distance := max(atReceipt.Abs(), atNow.Abs()); maxDistance < distance {
		return fmt.Errorf("%w: it is %s from the platform's", ErrEvsLfsPruneClock, distance.Round(time.Second))
	}
	return nil
}

// `ur status`'s git-lfs prune lines for the enrolled network: one for each repo mounted here that keeps git-lfs
// objects, and one for each that keeps some and has no mount here, whose room nothing on this device gives back. Ids,
// counts and reasons only (I-13).
func (self *Sidecar) LfsPruneStatusLines(ctx context.Context) ([]string, error) {
	prunes, _ := self.lfsPrunes.Load().(*sidecarLfsPrunes)
	if prunes == nil {
		return nil, errSidecarNoLfsPrunes
	}
	lines := []string{}
	for _, status := range prunes.host.Status() {
		lines = append(lines, evsLfsPruneStatusLines(status)...)
	}
	for _, repoId := range prunes.host.Unmounted(ctx) {
		lines = append(lines, evsLfsPruneUnmountedLine(repoId))
	}
	return lines, nil
}

// What a device says of a repo it does not mount: it cannot tell whether another device does.
func evsLfsPruneUnmountedLine(repoId Id) string {
	return fmt.Sprintf("git-lfs prune: repo %s: no mount on this device, so only a device with one gives back the room of files nothing needs (ur mount add)", repoId)
}

// One repo's lines: its last run, and the refusal since if there is one.
func evsLfsPruneStatusLines(status *EvsLfsPruneStatus) []string {
	const layout = "2006-01-02 15:04 UTC"
	head := fmt.Sprintf("git-lfs prune: repo %s: ", status.RepoId)
	next := ""
	if !status.NextAt.IsZero() {
		next = "; next " + status.NextAt.UTC().Format(layout)
	}
	lines := []string{}
	if !status.RanAt.IsZero() {
		line := fmt.Sprintf("%s%s: removed %d of %d objects (%s), %d needed, %d newer than %s", head,
			status.RanAt.UTC().Format(layout), status.RemovedCount, status.ObjectCount,
			ByteCountWords(status.RemovedByteCount, false), status.RequiredCount, status.YoungCount, evsLfsWindowWords(status.Window))
		if status.RefusedAt.IsZero() {
			line += next
		}
		lines = append(lines, line)
	}
	if !status.RefusedAt.IsZero() {
		removed := "nothing removed"
		if status.RefusedRemovedCount != 0 {
			removed = fmt.Sprintf("stopped after removing %d", status.RefusedRemovedCount)
		}
		lines = append(lines, fmt.Sprintf("%srefused %s, %s: %s%s", head, status.RefusedAt.UTC().Format(layout), removed, status.Reason, next))
	}
	if len(lines) == 0 {
		lines = append(lines, head+"not run yet"+next)
	}
	return lines
}

// A window in whole days where it is that, as a person set it.
func evsLfsWindowWords(window time.Duration) string {
	const day = 24 * time.Hour
	if window < day || window%day != 0 {
		return window.String()
	}
	if window == day {
		return "1 day"
	}
	return fmt.Sprintf("%d days", window/day)
}
