package evsservice

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
)

const (
	localEvsLeaseSweepTaskName = "evs.lease_sweep"
	localDropRepoArgs          = "repo"
	localEpochRecoveryTaskName = EvsEpochCopyTaskName + ".recover"
)

// Intervals for maintenance chains that the holder starts itself.
type LocalEvsJobSettings struct {
	LeaseSweepInterval time.Duration
	ReconcileInterval  time.Duration
	// The wait before the walk runs again after one that left a repo as it was for an error: 1 min, doubling with each
	// such walk in a row to ReconcileInterval. The first walk comes as the store opens, before its authorization state
	// has loaded, and a day is longer than many a device runs.
	ReconcileRetryInterval time.Duration
	DropScanInterval       time.Duration
	DropHintCount          int
	DropHintRetry          time.Duration
	// The wait before a sweep's pass looks at the clock check again while it is unsure: 10 s. A store that has just
	// opened is sure a second later; after a step the check holds for an hour or more (storage_clock.go).
	SweepClockWait time.Duration
	// The wait before a dry run looks at the clock check again that has not measured yet: 500 ms. It measures a second
	// after the store opens, and a person waits for the answer.
	PreviewClockWait time.Duration
	// How long after the store's open a dry run waits so: 5 s. A clock that is still unknown then is one the OS says is
	// not synchronized, and a dry run fails on it as it does after a step, for its person to try again later.
	PreviewClockOpenTimeout time.Duration
	// The number of durable heads one startup copy recovery job checks.
	EpochRecoveryPageCount int
}

// Uses the same daily maintenance intervals as the hosted chains.
func DefaultLocalEvsJobSettings() *LocalEvsJobSettings {
	return &LocalEvsJobSettings{
		LeaseSweepInterval:      24 * time.Hour,
		ReconcileInterval:       24 * time.Hour,
		ReconcileRetryInterval:  1 * time.Minute,
		DropScanInterval:        24 * time.Hour,
		DropHintCount:           10000,
		DropHintRetry:           10 * time.Second,
		SweepClockWait:          10 * time.Second,
		PreviewClockWait:        500 * time.Millisecond,
		PreviewClockOpenTimeout: 5 * time.Second,
		EpochRecoveryPageCount:  128,
	}
}

type localEvsJob struct {
	name  string
	run   sidecar.TaskFunction
	first *sidecar.TaskRequest
}

// Starts the same job chains a hosted taskworker runs, within this store's task queue.
func (self *LocalEvs) registerJobs(ctx context.Context, host *sidecar.ServiceHost, settings *LocalEvsJobSettings, deps LocalEvsDeps, authState *AclEvsAuthState) error {
	if settings.LeaseSweepInterval <= 0 || settings.ReconcileInterval <= 0 || settings.ReconcileRetryInterval <= 0 || settings.DropScanInterval <= 0 || settings.DropHintCount <= 0 || settings.DropHintRetry <= 0 || settings.SweepClockWait <= 0 || settings.PreviewClockWait <= 0 || settings.PreviewClockOpenTimeout <= 0 || settings.EpochRecoveryPageCount <= 0 {
		return errors.New("local evs needs positive maintenance intervals, a drop hint queue, and an epoch recovery page size")
	}
	clock := host.ClockOrReal()
	now := clock.Now()
	segmentBusy := func(context.Context, string) bool { return false }
	evacuator := &EvacuatorDeps{
		EvsSettings: self.settings, Format2: self.format2, Newest: self.PurgeNewest(),
		Usage: self.usage.batcher, Drops: self.drops, Log: deps.Log,
	}
	// the store's cap recounts its files (storage_cap.go), so no night has a count to close
	nightly := &NightlyPassDeps{EvsSettings: self.settings, Holds: self.holds, SegmentClusterBusy: segmentBusy, NoStoredCounts: true, Log: deps.Log}
	collector := &MarkerCollectorDeps{EvsSettings: self.settings, Log: deps.Log}
	copyEpoch := &EvsEpochCopyDeps{Settings: self.settings, Log: deps.Log}
	shred := &EvsShredDeps{ShredGroup: deps.ShredGroup, Deletions: authState, Settings: self.settings, Log: deps.Log}
	reconcile := &EvsReconcileDeps{Deletions: authState, Settings: self.settings, Log: deps.Log}
	repeat := func(ctx context.Context, name string, interval time.Duration) error {
		return host.Tasks.Schedule(ctx, localEvsJobStart(name, clock.Now().Add(interval)))
	}
	// the walk's own, whose runs never overlap
	walkRetry := settings.ReconcileRetryInterval
	jobs := []localEvsJob{
		{name: EvsEvacuateTaskName, first: EvsEvacuateStartTaskRequest(now), run: func(ctx context.Context, args []byte) error {
			// the sample before the sweep's DELETEs is one a repo for each check, so each run has its own
			observe, err := NewPurgeObserveCheck(host, &PurgeObserveDeps{EvsSettings: self.settings, Log: deps.Log})
			if err != nil {
				return err
			}
			run := *evacuator
			run.Observe = observe
			_, err = RunEvacuation(ctx, host, &run, args)
			return err
		}},
		{name: EvsNightlyTaskName, first: EvsNightlyStartTaskRequest(now), run: func(ctx context.Context, args []byte) error {
			_, err := RunNightlyPass(ctx, host, nightly, args)
			return err
		}},
		{name: EvsCollectTaskName, run: func(ctx context.Context, args []byte) error {
			_, err := RunMarkerCollection(ctx, host, collector, args)
			return err
		}},
		{name: localEvsLeaseSweepTaskName, first: localEvsJobStart(localEvsLeaseSweepTaskName, now), run: func(ctx context.Context, args []byte) error {
			if err := repeat(ctx, localEvsLeaseSweepTaskName, settings.LeaseSweepInterval); err != nil {
				return err
			}
			_, err := SweepAllLeases(ctx, host, clock.Now())
			return err
		}},
		{name: EvsEpochCopyTaskName, run: func(ctx context.Context, args []byte) error {
			_, err := RunPathEpochCopy(ctx, host, copyEpoch, args)
			return err
		}},
		{name: localEpochRecoveryTaskName, first: localEpochRecoveryRequest("", now), run: func(ctx context.Context, args []byte) error {
			return self.recoverEpochCopies(ctx, host, string(args), settings.EpochRecoveryPageCount)
		}},
		{name: EvsShredTaskName, run: func(ctx context.Context, args []byte) error {
			_, err := RunShred(ctx, host, shred, args)
			return err
		}},
		{name: EvsReconcileTaskName, first: localEvsJobStart(EvsReconcileTaskName, now), run: func(ctx context.Context, args []byte) error {
			if err := repeat(ctx, EvsReconcileTaskName, settings.ReconcileInterval); err != nil {
				return err
			}
			counts, err := RunReconcile(ctx, host, reconcile)
			if err != nil {
				return err
			}
			if counts.Failed == 0 {
				walkRetry = settings.ReconcileRetryInterval
				return nil
			}
			wait := walkRetry
			walkRetry = min(2*walkRetry, settings.ReconcileInterval)
			// asked beside the daily one under the same once key, it takes the sooner time
			return repeat(ctx, EvsReconcileTaskName, wait)
		}},
		{name: EvsErasureFinishTaskName, run: func(ctx context.Context, args []byte) error {
			repoId, through, ok := ParseErasureFinishArgs(args)
			if !ok {
				return nil
			}
			return RunErasureFinish(ctx, host, repoId, through)
		}},
	}
	if self.settings.InstanceFormat == sidecar.EvsRepoFormat2 {
		drop, err := self.localDropTask(host, settings, deps, segmentBusy)
		if err != nil {
			return err
		}
		// Each open sweeps once what a lost queue left. A store whose gates observe, as a test's may, has none to run.
		var turnOn *sidecar.TaskRequest
		if self.format2.PurgeMode() == sidecar.Format2On {
			turnOn = EvsSweepTurnOnTaskRequest()
		}
		sweep := &SweepDeps{EvsSettings: self.settings, Format2: self.format2, Holds: self.holds, Newest: self.PurgeNewest(), Log: deps.Log}
		jobs = append(jobs,
			localEvsJob{name: EvsDropTaskName, first: localEvsJobStart(EvsDropTaskName, now), run: drop},
			localEvsJob{name: EvsSweepTaskName, first: turnOn, run: func(ctx context.Context, args []byte) error {
				_, err := RunSweepTask(ctx, host, sweep, args)
				if errors.Is(err, errSweepPurgeOff) {
					// a store whose gates observe: nothing to delete
					return nil
				}
				if !errors.Is(err, errSweepClockUnsure) {
					return err
				}
				// The clock check is unsure until it has measured, so this comes at every open of a store that purges.
				// The pass waits as planned: no run failed.
				parsed, err := parseEvsSweepArgs(args)
				if err != nil {
					return err
				}
				request := parsed.request()
				request.RunAt = clock.Now().Add(settings.SweepClockWait)
				return host.Tasks.Schedule(ctx, request)
			}},
		)
	}
	// Schedule before registering so a retry can reuse the once keys if a queue refuses part of the startup batch.
	for _, job := range jobs {
		if job.first != nil {
			if err := host.Tasks.Schedule(ctx, job.first); err != nil {
				return err
			}
		}
	}
	if self.settings.InstanceFormat == sidecar.EvsRepoFormat2 {
		stop, err := self.watchLocalDrops(host, settings)
		if err != nil {
			return err
		}
		self.stopDropWatch = stop
	}
	// The reconciler judges no repo before the network's state is loaded, and a store opens with none: its first run would
	// leave every shred that the last close cut off to the next day's, which an app that is never open that long has not.
	var firstLoad sync.Once
	self.gate.AddInstallCallback(func(networkId sidecar.Id, snapshot *sidecar.AclGateSnapshot) {
		firstLoad.Do(func() {
			if err := host.Tasks.Schedule(self.ctx, localEvsJobStart(EvsReconcileTaskName, clock.Now())); err != nil && deps.Log != nil {
				deps.Log.Infof("[evs]the reconciler runs again only in %v: %s", settings.ReconcileInterval, err)
			}
		})
	})
	for _, job := range jobs {
		host.Tasks.Register(job.name, func(ctx context.Context, args []byte) error {
			if self.ctx.Err() != nil {
				return nil
			}
			runCtx, cancel := context.WithCancel(ctx)
			defer cancel()
			stop := context.AfterFunc(self.ctx, cancel)
			defer stop()
			return job.run(runCtx, args)
		})
	}
	return nil
}

func localEvsJobStart(name string, runAt time.Time) *sidecar.TaskRequest {
	return &sidecar.TaskRequest{Name: name, OnceKey: name, RunAt: runAt}
}

func localEpochRecoveryRequest(after string, runAt time.Time) *sidecar.TaskRequest {
	return &sidecar.TaskRequest{Name: localEpochRecoveryTaskName, OnceKey: localEpochRecoveryTaskName, Args: []byte(after), RunAt: runAt}
}

// Re-derives path-epoch copies after the holder loses its task queue. Sources remain in durable heads until drained.
func (self *LocalEvs) recoverEpochCopies(ctx context.Context, host *sidecar.ServiceHost, after string, pageCount int) error {
	cluster, err := host.Blobs.FirstCluster()
	if err != nil {
		return err
	}
	objects, more, err := cluster.List(ctx, headKeyPrefix, after, pageCount)
	if err != nil {
		return err
	}
	now := self.clock.Now()
	for _, object := range objects {
		repoText, refText, ok := strings.Cut(strings.TrimPrefix(object.Key, headKeyPrefix), "/")
		if !ok {
			continue
		}
		repoId, err := parseEvsHexId(repoText)
		if err != nil {
			continue
		}
		refId, err := parseEvsHexId(refText)
		if err != nil {
			continue
		}
		head, err := self.heads.ReadCluster(ctx, cluster, repoId, refId)
		if err != nil {
			return err
		}
		if len(head.Head.GetPathEpoch().GetSources()) == 0 {
			continue
		}
		request := EvsEpochCopyTaskRequest(repoId, refId, EvsHeadCurrentEpoch(head.Head), now)
		if err := host.Tasks.Schedule(ctx, request); err != nil {
			return err
		}
	}
	if more && len(objects) != 0 {
		return host.Tasks.Schedule(ctx, localEpochRecoveryRequest(objects[len(objects)-1].Key, now))
	}
	return nil
}

// Builds one drop worker for this store, including its daily scan and each repo's preview and deletion work.
func (self *LocalEvs) localDropTask(host *sidecar.ServiceHost, settings *LocalEvsJobSettings, deps LocalEvsDeps, segmentBusy func(context.Context, string) bool) (sidecar.TaskFunction, error) {
	dropSettings := self.settings.Drop
	resolver, err := NewDropResolve(host, &DropResolveDeps{Settings: dropSettings, EvsSettings: self.settings, Log: deps.Log})
	if err != nil {
		return nil, err
	}
	marker, err := NewDropMark(host, &DropMarkDeps{Settings: dropSettings, EvsSettings: self.settings, Log: deps.Log})
	if err != nil {
		return nil, err
	}
	deleter, err := NewDropDelete(host, &DropDeleteDeps{Settings: dropSettings, EvsSettings: self.settings, Format2: self.format2, Log: deps.Log})
	if err != nil {
		return nil, err
	}
	jobDeps := &DropJobDeps{
		Resolver: resolver, Marker: marker, Verifier: deps.DropVerifier, Deleter: deleter,
		Locks: NewAclDropLocks(self.gate), Format2: self.format2, Holds: self.holds,
		SegmentClusterBusy: segmentBusy, OwnStore: true, Settings: dropSettings, EvsSettings: self.settings, Log: deps.Log,
	}
	clock := host.ClockOrReal()
	openedAt := clock.Now()
	// A store's clock check is unsure as it opens, until its second reading. A dry run asked for by then waits for that
	// one, and is not run before: a person who asks just after their device started has an answer a moment later. After a
	// step, which has a size, the check holds for an hour or more, and the dry run fails at once.
	previewWait := func() time.Time {
		if host.ClockCheck == nil || host.ClockCheck.Sure() {
			return time.Time{}
		}
		now := clock.Now()
		if _, known := host.ClockCheck.Offset(); known || settings.PreviewClockOpenTimeout <= now.Sub(openedAt) {
			return time.Time{}
		}
		return now.Add(settings.PreviewClockWait)
	}
	previews, err := NewDropPreviews(host, &DropPreviewDeps{Resolver: resolver, Marker: marker, WaitUntil: previewWait, EvsSettings: self.settings, Log: deps.Log})
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, args []byte) error {
		if len(args) == 0 {
			now := host.ClockOrReal().Now()
			if err := host.Tasks.Schedule(ctx, localEvsJobStart(EvsDropTaskName, now.Add(settings.DropScanInterval))); err != nil {
				return err
			}
			return queueLocalDropRepos(ctx, host, now, dropSettings.ListLimit)
		}
		parts := strings.Split(string(args), "\n")
		if len(parts) != 3 || parts[0] != localDropRepoArgs || parts[1] == "" {
			return nil
		}
		clusterId := parts[1]
		repoId, err := sidecar.ParseId(parts[2])
		if err != nil || sidecar.EvsKeyId(repoId) != parts[2] {
			return nil
		}
		job, err := NewDropJob(host, jobDeps)
		if err != nil {
			return err
		}
		result, err := job.Run(ctx, clusterId, repoId)
		if err != nil {
			return err
		}
		preview, err := previews.Run(ctx, clusterId, repoId)
		if err != nil {
			return err
		}
		next := result.Next
		if !preview.Next.IsZero() && (next.IsZero() || preview.Next.Before(next)) {
			next = preview.Next
		}
		if next.IsZero() {
			return nil
		}
		return host.Tasks.Schedule(ctx, localDropRepoRequest(clusterId, repoId, next))
	}, nil
}

func localDropRepoRequest(clusterId string, repoId sidecar.Id, runAt time.Time) *sidecar.TaskRequest {
	id := sidecar.EvsKeyId(repoId)
	args := strings.Join([]string{localDropRepoArgs, clusterId, id}, "\n")
	return &sidecar.TaskRequest{Name: EvsDropTaskName, OnceKey: EvsDropTaskName + ":" + id, Args: []byte(args), RunAt: runAt}
}

// Queues the store's drop tables a page at a time.
func queueLocalDropRepos(ctx context.Context, host *sidecar.ServiceHost, runAt time.Time, pageCount int) error {
	for _, clusterId := range host.Blobs.MetadataClusterIds() {
		cluster, err := host.Blobs.Cluster(clusterId)
		if err != nil {
			return err
		}
		for after := ""; ; {
			objects, more, err := cluster.List(ctx, "drops/", after, pageCount)
			if err != nil {
				return err
			}
			for _, object := range objects {
				repoText, ok := strings.CutSuffix(strings.TrimPrefix(object.Key, "drops/"), "/_")
				if !ok {
					continue
				}
				repoId, err := sidecar.ParseId(repoText)
				if err != nil || DropsKey(repoId) != object.Key {
					continue
				}
				if err := host.Tasks.Schedule(ctx, localDropRepoRequest(clusterId, repoId, runAt)); err != nil {
					return err
				}
			}
			if !more || len(objects) == 0 {
				break
			}
			after = objects[len(objects)-1].Key
		}
	}
	return nil
}

// Queues newly committed drops and requested previews. The daily scan recovers missed hints.
func (self *LocalEvs) watchLocalDrops(host *sidecar.ServiceHost, settings *LocalEvsJobSettings) (func(), error) {
	keys := make(chan string, settings.DropHintCount)
	remove, err := host.Redis.AddKeyEventCallback("{evsd_*}", func(event sidecar.RedisKeyEvent) {
		if event.Resync || event.Key == "" {
			return
		}
		select {
		case keys <- event.Key:
		default:
		}
	})
	if err != nil {
		return nil, err
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for self.ctx.Err() == nil {
			select {
			case <-self.ctx.Done():
				return
			case key := <-keys:
				if err := self.queueLocalDropHint(host, key); err != nil && self.ctx.Err() == nil {
					self.log.Errorf("[evs]local drop hint could not be queued: %v", err)
					select {
					case <-self.ctx.Done():
						return
					case <-self.clock.After(settings.DropHintRetry):
					}
				}
			}
		}
	}()
	return func() {
		remove()
		<-done
	}, nil
}

func (self *LocalEvs) queueLocalDropHint(host *sidecar.ServiceHost, key string) error {
	repoId, ok := DropHintRepoId(key)
	if !ok {
		return nil
	}
	clusterId, found, err := host.Redis.Get(self.ctx, key)
	if err != nil || !found || len(clusterId) == 0 {
		return err
	}
	if err := host.Tasks.Schedule(self.ctx, localDropRepoRequest(string(clusterId), repoId, self.clock.Now())); err != nil {
		return err
	}
	_, err = host.Redis.CompareAndDelete(self.ctx, key, clusterId)
	return err
}
