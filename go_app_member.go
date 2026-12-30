//go:build !ios_extension && !sidecar_http

// A person's run of a Go app as a device of its own in the network (DESIGN-COMPUTE.md §58.5, §58.6; CO-199 to CO-201,
// CO-210; WASM-15, WASM-17): its files go through a sidecar that belongs to the run alone, so what it writes is signed by
// the run, and what it can open is what its file was allowed.
//
//	joins    at the first call that reaches EVS (Q-WASM-12), once for all calls that wait for it. Offline that call
//	         answers offline, and the next one tries again
//	reaches  the repos of the file's standing permissions. In them every call is held to the folders here, on the run's
//	         side of the storage client, beside the check that let the call in: neither alone lets a file out of them
//	agent    a run in an agent's run writes as that agent does, through the device's client: an agent's own Delegation
//	         isn't the person's to give without being asked. Its own changes are told apart by its pushes (go_app_own.go)
//	leaves   with the run, or earlier where the network let go of it, as after a long sleep: the next call joins again.
//	         What any sidecar of the run wrote is the run's own

package sidecar

import (
	"context"
	"errors"
	"io"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// What a run joins the network with.
type goAppJoinArgs struct {
	appKey string
	// as the source names it
	name   string
	sha256 string
	// the repos that the file may read now, true for one that it may write too
	access func() map[Id]bool
	// whether the file may do this now at a path of a repo
	allows func(repoId Id, path string, isFile bool, write bool) bool
}

// A run in the network as itself. Safe for concurrent use.
type goAppMember interface {
	// the sidecar that signs what the run writes
	sidecarId() Id
	// a repo that the file may read now, the same value at each call. errGoAppLapsed once this can't act any more
	evsRepo(ctx context.Context, repoId Id) (goAppEvsRepo, error)
	// leaves the network. Nothing of it works afterwards
	close()
}

// The network let go of the run's sidecar, or its time is over: another one has to join.
var errGoAppLapsed = errors.New("go app: the run's sidecar isn't in the network any more")

// One try to join, for every call that waits for it.
type goAppJoin struct {
	done chan struct{}
	// set before done closes
	member goAppMember
	err    error
}

// The run's place in the network, joined at the first need. ctx bounds the caller's wait alone.
func (self *goAppRun) join(ctx context.Context) (goAppMember, error) {
	join := func() *goAppJoin {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.joined == nil {
			join := &goAppJoin{done: make(chan struct{})}
			self.joined = join
			self.joins.Go(func() { self.joinNetwork(join) })
		}
		return self.joined
	}()
	select {
	case <-join.done:
		return join.member, join.err
	case <-ctx.Done():
		return nil, newGoAppError(GoAppCodeClosed, "the call was given up", context.Cause(ctx))
	}
}

// Joins under the run's context: the statements are the person's yes to the file, which no call of the program signs.
func (self *goAppRun) joinNetwork(join *goAppJoin) {
	member, err := self.network.join(self.ctx, &goAppJoinArgs{appKey: self.appKey, name: self.name, sha256: self.sha256, access: self.evsAccess, allows: self.evsAllows})
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	defer close(join.done)
	if err != nil {
		join.err = err
		// the next call tries again
		self.joined = nil
		return
	}
	join.member = member
	// before anything is written as it
	self.joinedIds = append(self.joinedIds, member.sidecarId())
}

// Lets go of a member that can't act any more, so the next call joins again.
func (self *goAppRun) leave(member goAppMember) {
	dropped := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.joined == nil || self.joined.member != member {
			return false
		}
		self.joined = nil
		return true
	}()
	if dropped {
		self.joins.Go(member.close)
	}
}

// Leaves the network as the run ends. No call of the run is under way any more.
func (self *goAppRun) leaveNetwork() {
	self.joins.Wait()
	self.stateLock.Lock()
	join := self.joined
	self.joined = nil
	self.stateLock.Unlock()
	if join != nil && join.member != nil {
		join.member.close()
	}
}

// A repo as this run reaches it: a person's run through its own sidecar, an agent's as the agent does.
func (self *goAppRun) evsRepo(ctx context.Context, repoId Id) (goAppEvsRepo, error) {
	device := self.network.evsRepo(repoId)
	if device == nil {
		return nil, newGoAppError(GoAppCodeOffline, "this device has no storage client yet", nil)
	}
	if self.agent != nil {
		return device, nil
	}
	for again := false; ; again = true {
		member, err := self.join(ctx)
		if err != nil {
			return nil, err
		}
		repo, err := member.evsRepo(ctx, repoId)
		if !errors.Is(err, errGoAppLapsed) {
			return repo, err
		}
		self.leave(member)
		if again {
			return nil, newGoAppError(GoAppCodeOffline, "this Go app couldn't join the network", err)
		}
	}
}

// The repos that the file may read now, true where it may write too.
func (self *goAppRun) evsAccess() map[Id]bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.grants.evsAccess(self.clock.Now())
}

// Whether the Go app may do this now at a path of a repo: to the one file there, or to the folder.
func (self *goAppRun) evsAllows(repoId Id, path string, isFile bool, write bool) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	cover, _ := self.grants.covers(&goAppNeed{area: goAppAreaEvs, thing: repoId.String() + ":" + path, isFile: isFile, write: write}, self.clock.Now())
	return cover == goAppCoverWhole
}

// Whether the run joined with this sidecar, now or before: each that it joined with is its alone.
func (self *goAppRun) joinedAs(signerId Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Contains(self.joinedIds, signerId)
}

// The repos that the permissions let a file read now, true where one of them lets it write.
func (self *GoAppGrants) evsAccess(now time.Time) map[Id]bool {
	idWrites := map[Id]bool{}
	for _, permission := range self.standing(now) {
		if permission.Area != goAppAreaEvs || permission.Access != GoAppAccessRead && permission.Access != GoAppAccessReadWrite {
			continue
		}
		repoText, _, _ := strings.Cut(permission.Thing, ":")
		repoId, err := ParseId(repoText)
		if err != nil {
			continue
		}
		idWrites[repoId] = idWrites[repoId] || permission.Access == GoAppAccessReadWrite
	}
	return idWrites
}

// A repo that a run's own sidecar reaches, held to the file's folders at each call. The calls are written out, so a new
// one of goAppEvsRepo's isn't let through by itself.
type goAppHeldRepo struct {
	repo   goAppEvsRepo
	repoId Id
	allows func(repoId Id, path string, isFile bool, write bool) bool
}

var _ goAppEvsRepo = (*goAppHeldRepo)(nil)

var errGoAppOutside = newGoAppError(GoAppCodeRefused, "this lies outside the folders that the person allowed", nil)

// Whether the file may do this at a path of the main ref, written in the one way that it can be.
func (self *goAppHeldRepo) check(name string, isFile bool, write bool, refName []byte, refId *Id) error {
	if len(refName) != 0 || refId != nil || path.Clean("/"+name) != "/"+name || !self.allows(self.repoId, name, isFile, write) {
		return errGoAppOutside
	}
	return nil
}

// See goAppEvsRepo.
func (self *goAppHeldRepo) List(ctx context.Context, args *EvsReadArgs) (*EvsListing, error) {
	if err := self.check(args.Path, false, false, args.RefName, args.RefId); err != nil {
		return nil, err
	}
	return self.repo.List(ctx, args)
}

// See goAppEvsRepo.
func (self *goAppHeldRepo) ReadHead(ctx context.Context, args *EvsReadArgs, out io.Writer) (*EvsFileInfo, error) {
	if err := self.check(args.Path, true, false, args.RefName, args.RefId); err != nil {
		return nil, err
	}
	return self.repo.ReadHead(ctx, args, out)
}

// See goAppEvsRepo.
func (self *goAppHeldRepo) ReadQueued(ctx context.Context, args *EvsReadArgs, out io.Writer) (*EvsFileInfo, error) {
	if err := self.check(args.Path, true, false, args.RefName, args.RefId); err != nil {
		return nil, err
	}
	return self.repo.ReadQueued(ctx, args, out)
}

// See goAppEvsRepo.
func (self *goAppHeldRepo) ReadVersion(ctx context.Context, args *EvsReadArgs, out io.Writer) (*EvsFileInfo, error) {
	if err := self.check(args.Path, true, false, args.RefName, args.RefId); err != nil {
		return nil, err
	}
	return self.repo.ReadVersion(ctx, args, out)
}

// See goAppEvsRepo.
func (self *goAppHeldRepo) Write(ctx context.Context, args *EvsWriteArgs) (*EvsWriteResult, error) {
	if err := self.check(args.Path, true, true, args.RefName, nil); err != nil {
		return nil, err
	}
	return self.repo.Write(ctx, args)
}

// See goAppEvsRepo.
func (self *goAppHeldRepo) WriteAtTip(ctx context.Context, args *EvsWriteAtTipArgs) (*EvsWriteAtTipResult, error) {
	if err := self.check(args.Path, true, true, args.RefName, nil); err != nil {
		return nil, err
	}
	return self.repo.WriteAtTip(ctx, args)
}

// See goAppEvsRepo.
func (self *goAppHeldRepo) FollowFolder(ctx context.Context, args *EvsFollowArgs) (EvsFolderFollower, error) {
	if err := self.check(args.Folder, false, false, nil, nil); err != nil {
		return nil, err
	}
	return self.repo.FollowFolder(ctx, args)
}

// The role that a repo's access asks for.
func goAppGrantRole(write bool) protocol.RepoGrantRole {
	if write {
		return protocol.RepoGrantRole_REPO_GRANT_ROLE_WRITER
	}
	return protocol.RepoGrantRole_REPO_GRANT_ROLE_READER
}
