// What `ur status` reads through each hosted network's clients (daemon_clients.go), which fill the seams of
// status_coverage.go and status_versionless.go:
//
//	coverage     the network's designated indexers and that ur keeps no full copy yet (sidecar.EvsMirrorStatusLines),
//	             from the config state this device holds
//	path epochs  each ref whose names wait for new keys (sidecar.EvsClient.PathEpochStatusLines), from the heads this
//	             device verified
//	versionless  each repo's storage (sidecar.EvsRepo.StorageStatus) and, beside it, the search index's share
//	             (Sidecar.ReadIndexShare), which the status's own network line shows
//
// The last two walk a repo's whole history, so no command waits for them: ur status asks for the count, a background
// read makes it, and what it found stays for urStorageCountKeep. Where nobody asks, nothing is read.

package cli

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
)

// The control method `ur status` reads the path epoch lines by.
const urMethodStatusPathEpoch = "status.path_epoch"

const (
	// How long a count of a network's storage stands before ur status has it made again.
	urStorageCountKeep = 6 * time.Hour
	// How long one count may take over all of a network's repos.
	urStorageCountTimeout = 10 * time.Minute
	// How long ur status waits for a count it started, so a small network's shows at the first call.
	urStorageCountWait = 2 * time.Second
)

func init() {
	urDaemonCoverage = urNetworkCoverageLines
	urDaemonVersionless = urNetworkVersionlessLines
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urStatusPathEpochMethods)
	urStatusSections = append(urStatusSections, printUrStatusPathEpoch)
}

// urDaemonCoverage's. No program keeps a mirror yet, so the lines claim none, whatever is designated.
func urNetworkCoverageLines(ctx context.Context, running *sidecar.Sidecar) ([]string, error) {
	follower := running.ConfigFollower()
	identity := running.Identity()
	if follower == nil || identity == nil {
		return nil, errors.New("this device follows no config of the network yet")
	}
	state := follower.VerifiedState()
	if state == nil {
		return nil, errors.New("this device has not checked the network's log yet")
	}
	return sidecar.EvsMirrorStatusLines(ctx, &sidecar.EvsMirrorStatusArgs{
		State: state, SidecarId: identity.SidecarId, Services: sidecar.ConfigIndexerServicesOpener(follower.RepoKeyAt), NoMirrors: true,
	})
}

// One network's count of its storage, kept between two calls of ur status. Safe for concurrent use.
type urStorageCount struct {
	stateLock sync.Mutex
	// closed once the count under way ends, nil for none
	counting chan struct{}
	countAt  time.Time
	lines    []string
}

// The count's lines, and the channel of one under way, which count runs where the last is older than
// urStorageCountKeep at now. count answers its lines and whether it reached its end.
func (self *urStorageCount) read(now time.Time, count func() ([]string, bool)) ([]string, <-chan struct{}) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.counting == nil && (self.countAt.IsZero() || urStorageCountKeep <= now.Sub(self.countAt)) {
		done := make(chan struct{})
		self.counting = done
		go func() {
			defer close(done)
			lines, whole := count()
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.counting = nil
			if whole {
				self.lines, self.countAt = lines, now
			}
		}()
	}
	return self.lines, self.counting
}

// urDaemonVersionless's: the last count's lines, or that one is being made.
func urNetworkVersionlessLines(ctx context.Context, running *sidecar.Sidecar) ([]string, error) {
	client, err := urNetworkEvsClient(running)
	if err != nil {
		return nil, err
	}
	clients, err := urNetworkClientsOf(running)
	if err != nil {
		return nil, err
	}
	now := clients.now()
	count := func() ([]string, bool) {
		ctx, cancel := context.WithTimeout(clients.ctx, urStorageCountTimeout)
		defer cancel()
		return clients.countStorage(ctx, client, now)
	}
	lines, counting := clients.storageCount.read(now, count)
	if len(lines) != 0 || counting == nil {
		return lines, nil
	}
	waitCtx, cancel := context.WithTimeout(ctx, urStorageCountWait)
	defer cancel()
	select {
	case <-counting:
		if lines, _ := clients.storageCount.held(); len(lines) != 0 {
			return lines, nil
		}
		return nil, errors.New("the storage could not be counted now. Run ur status again later")
	case <-waitCtx.Done():
		return nil, errors.New("the storage is being counted. Run ur status again in a few minutes")
	}
}

// The last whole count's lines and its time.
func (self *urStorageCount) held() ([]string, time.Time) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.lines, self.countAt
}

// Counts the storage of each repo this device reads, and has the Sidecar keep the search index's share of it. False
// where ctx ended it before its end.
func (self *urNetworkClients) countStorage(ctx context.Context, client *sidecar.EvsClient, now time.Time) ([]string, bool) {
	repoIds := self.readerRepoIds()
	repos := make([]sidecar.SidecarIndexStatusReader, 0, len(repoIds))
	for _, repoId := range repoIds {
		repos = append(repos, client.Repo(repoId))
	}
	self.running.ReadIndexShare(ctx, repos)
	lines := []string{fmt.Sprintf("counted %s, in each repo's main ref", now.UTC().Format(time.RFC3339))}
	unread := 0
	for _, repoId := range repoIds {
		status, err := client.Repo(repoId).StorageStatus(ctx, nil)
		if ctx.Err() != nil {
			return nil, false
		}
		if err != nil {
			unread += 1
			continue
		}
		if status.VersionlessByteCount == 0 && status.IndexByteCount == 0 && status.UnnamedByteCount == 0 && len(status.Paths) == 0 {
			continue
		}
		lines = append(lines, sidecar.EvsStorageStatusLines(repoId, status)...)
	}
	if 0 < unread {
		lines = append(lines, fmt.Sprintf("%d repos could not be counted now", unread))
	}
	return lines, true
}

// The network's clock, which its clients judge by.
func (self *urNetworkClients) now() time.Time {
	self.stateLock.Lock()
	clock := self.clock
	self.stateLock.Unlock()
	if clock == nil {
		clock = sidecar.RealClock{}
	}
	return clock.Now()
}

// status.path_epoch's reply: a line for each ref whose names wait for new keys.
type urStatusPathEpochReply struct {
	Lines []string `json:"lines,omitempty"`
}

// The path epoch method over target, when it hosts Sidecars; a network whose evs client doesn't stand has no line.
func urStatusPathEpochMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	hosting, ok := target.(urStatusCoverageTarget)
	if !ok {
		return nil
	}
	return []*sidecar.DaemonMethod{{
		Name: urMethodStatusPathEpoch,
		Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			reply := &urStatusPathEpochReply{}
			if urDaemonEvsClient == nil {
				return reply, nil
			}
			for _, network := range hosting.hosted() {
				client, err := urDaemonEvsClient(network.Sidecar)
				if err != nil {
					continue
				}
				reply.Lines = append(reply.Lines, client.PathEpochStatusLines(ctx)...)
			}
			return reply, nil
		},
	}}
}

// The path epoch lines, after status's own; nothing for a daemon that doesn't answer.
func printUrStatusPathEpoch(ctx context.Context, cli *urCli) {
	reply := &urStatusPathEpochReply{}
	if err := cli.callDaemon(ctx, urMethodStatusPathEpoch, struct{}{}, false, reply); err != nil {
		return
	}
	for _, line := range reply.Lines {
		cli.printf("path epoch: %s\n", line)
	}
}
