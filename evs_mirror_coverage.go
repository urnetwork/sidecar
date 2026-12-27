//go:build !ios_extension

// A mirror's coverage, which mirrors this device keeps, and `ur status`'s coverage lines (§11.13's status row,
// D-EVS-17, R-EVS-17, owner decision 150; EVSB-M2-19).
//
//	full      every ref evs lists is mirrored: the mirror holds its head, or lacks only versions younger than
//	          HeadLag (1 h); no object or slot a mirrored push names is missing, whichever push introduced it
//	          (evs_mirror_cited.go), and none is content a drop took before the mirror read it; every ERASE the mirror holds is
//	          applied, with no slot copy waiting to be read again; and a hash check found nothing within CheckMaxAge
//	          (7 days)
//	partial   anything else, each reason named: the refs behind and since when, the missing objects by family, a
//	          head evs answered below the mirror, ERASEs held but not applied, the generations gkm gave no key for,
//	          no hash check or a stale or failed one
//	dropped   content a drop took at evs before the mirror held it, or that the mirror lost after, is named apart
//	          (DroppedReasons): its owner deleted it and no sync brings it back, so where nothing else is wrong the
//	          mirror reads as complete except for deleted history, and nobody is asked to try again. It is still not
//	          full, since a re-seed from it stops at that version
//
// Who mirrors (§11.13's durability row, §3.6): indexers designated for `mirror` first, an IndexerSet whose sealed
// services name INDEXER_SERVICE_MIRROR. A member-scope indexer mirrors its member's owner-bound record-class repos
// (vault, mailbox, secret) that it reads; a network-scope one, designated by an Owner's or Admin's device, mirrors the
// config and every other record-class repo it reads (team records, ledgers, the directory, mailcfg), and on a personal
// network, whose one member is the owner, that member's owner-bound repos too (§7.9: a personal network's designations
// are network scope and also cover its owner's repos; owner decision 391). A device with no such designation mirrors
// nothing unasked, and neither does the device that holds the network's store on Community, which reads its own
// (§11.11's cache row; D-CORE-24). A phone-only user has no indexer (owner decisions 12, 197): its app's
// `mailcfg`, `vault/` and `i/` mirroring are §15.7's and §18's, not this file's.
//
// `ur status` names each repo this device mirrors with its coverage, each record-class repo and config no
// designated mirror indexer covers as unmirrored, a network no indexer mirrors, and each indexer with its services
// and the newest sign of it this device holds. A deleted repo is no one's to mirror, so it is not named. Lines carry
// ids and counts, never a name or a path (I-13).
//
// A cache-only object counts for no coverage (§11.11's cache row; D-EVS-76): the cache a device whose store another
// holds keeps (evs_mirror_cache.go) sits under the mirror's cache/, which no family's key names, and coverage reads
// the families, the refs and the mirror's state alone, so what the cache holds, and what it evicts, moves nothing
// here. A segment a sync takes from the cache is the family's from then on.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// One ref's coverage.
type EvsMirrorRefCoverage struct {
	RefId Id
	// What evs answers as the head, and what the mirror holds of it.
	HeadVersion     uint64
	MirroredVersion uint64
	MirroredAt      time.Time
	// The oldest version the mirror lacks, zero when it holds the head.
	FirstMissingAt time.Time
	// The mirror holds the head, or lacks only versions under HeadLag old, and holds the content of each version it
	// holds.
	Mirrored bool
	// Segments held versions of the ref name that the mirror lacks, at least.
	MissingContentCount int
	// The lowest version whose dropped content the mirror never held, 0 for none.
	DroppedLackingVersion uint64
	// evs answered a head below the mirror, or forking from it.
	Lower bool
}

// A repo's coverage as §11.13's status row reads it.
type EvsMirrorCoverage struct {
	RepoId Id
	Full   bool
	Refs   []*EvsMirrorRefCoverage
	// Objects a mirrored push names that the mirror does not hold, all told, and the first of them by name.
	MissingCount int
	Missing      []*EvsMirrorMissing
	// Slots an ERASE named that the mirror didn't hold and no sync has read from evs since.
	StaleSlotCount int
	// ERASEs that wait: nothing says an admin signed them, so the copies keep the keys they name. The coverage is full
	// all the same.
	WaitingErasureCount int
	// Generations a mirrored push names whose key gkm did not give.
	KeyGenerationsMissing []uint64
	// DROPs whose window passed by this device's clock and whose content the mirror still holds, each waiting for what
	// it lacks to prove, and executed ones, whose content a full mirror holds back until evs can take a version without
	// it (evs_mirror_format2.go). No reason of coverage's: it holds more than it should, not less.
	WaitingDropCount  int
	HeldBackDropCount int
	// The newest hash check, zero for none, and what it found wrong.
	CheckedAt     time.Time
	CheckFailures []string
	SyncedAt      time.Time
	// The refs this device knows that evs lists no more and the mirror lacks versions of. While there is one no drop is
	// proved, and unless evs lists it again none ever is: evs lost it, or leaves it out. A deleted branch stays listed.
	UnlistedRefIds []Id
	// Each reason the coverage is partial that a sync, a check or a key may still end, as a person reads it: ids and
	// counts only.
	Reasons []string
	// Each one that nothing ends: content the owner deleted and the mirror does not hold. With no Reasons beside them the
	// mirror is complete except for deleted history.
	DroppedReasons []string
}

// The mirror's coverage now: evs's heads read fresh against what the mirror holds and its last sync and check found.
// A ref evs lists that the mirror holds nothing of is behind from its first version.
func (self *EvsMirror) Coverage(ctx context.Context) (*EvsMirrorCoverage, error) {
	// not under runLock, which a first sync may hold for hours: a sync replaces the state whole as it ends
	state, err := self.loadState()
	if err != nil {
		return nil, err
	}
	heads, err := self.listHeads(ctx)
	if err != nil {
		return nil, err
	}
	now := self.client.clock.Now()
	coverage := &EvsMirrorCoverage{
		RepoId:                self.repoId,
		MissingCount:          state.MissingCount,
		Missing:               state.Missing,
		StaleSlotCount:        len(state.StaleSlotIds),
		WaitingErasureCount:   len(state.WaitingErasures),
		KeyGenerationsMissing: state.KeyGenerationsMissing,
		CheckFailures:         state.CheckFailures,
		UnlistedRefIds:        state.UnlistedRefIds,
	}
	if state.CheckedMs != 0 {
		coverage.CheckedAt = time.UnixMilli(state.CheckedMs).UTC()
	}
	if state.SyncedMs != 0 {
		coverage.SyncedAt = time.UnixMilli(state.SyncedMs).UTC()
	}
	for _, drop := range state.PendingDrops {
		switch {
		case drop.Executed:
			coverage.HeldBackDropCount += 1
		case !now.Before(evsTime(drop.NotBeforeMs)):
			coverage.WaitingDropCount += 1
		}
	}
	refStates := map[Id]*EvsMirrorRefState{}
	for _, refState := range state.Refs {
		refStates[refState.RefId] = refState
	}
	missingContentCounts := map[Id]int{}
	for _, cited := range state.Cited {
		missingContentCounts[cited.RefId] += 1
	}
	droppedLackingVersions := map[Id]uint64{}
	for _, lacking := range state.DroppedLacking {
		droppedLackingVersions[lacking.RefId] = lacking.Version
	}
	reasons, droppedReasons := []string{}, []string{}
	for _, head := range heads {
		refId, _ := IdFromBytes(head.GetRefId())
		refCoverage := &EvsMirrorRefCoverage{
			RefId: refId, HeadVersion: head.GetVersion(),
			MissingContentCount: missingContentCounts[refId], DroppedLackingVersion: droppedLackingVersions[refId],
		}
		held, ok, err := self.store.Ref(refId)
		if err != nil {
			return nil, err
		}
		if ok {
			refCoverage.MirroredVersion = held.Version
			refCoverage.MirroredAt = held.MirroredAt
		}
		refState := refStates[refId]
		if refState != nil && refState.Lower {
			refCoverage.Lower = true
		}
		headChain, _ := EvsChainFromBytes(head.GetChain())
		switch {
		case refCoverage.Lower || head.GetVersion() < refCoverage.MirroredVersion || (ok && head.GetVersion() == held.Version && headChain != held.Chain):
			refCoverage.Lower = true
			reason := "ref %s: evs answers a head below the mirror's version %d"
			if refCoverage.MirroredVersion < head.GetVersion() {
				// an import took the versions held, and the store in use went on (evs_mirror.go)
				reason = "ref %s: evs answers another history than the mirror's version %d"
			}
			reasons = append(reasons, fmt.Sprintf(reason, refId, refCoverage.MirroredVersion))
		case head.GetVersion() == refCoverage.MirroredVersion:
			refCoverage.Mirrored = true
		default:
			// behind: how long, by the oldest version the mirror lacks
			firstMissing, known, err := self.firstMissingTime(ctx, refId, refCoverage.MirroredVersion+1, refState)
			if err != nil {
				return nil, err
			}
			if known {
				refCoverage.FirstMissingAt = firstMissing
				refCoverage.Mirrored = now.Sub(firstMissing) < self.settings.HeadLag
			}
			if !refCoverage.Mirrored {
				since := "an unknown time"
				if known {
					since = firstMissing.Format(time.RFC3339)
				}
				reasons = append(reasons, fmt.Sprintf("ref %s: %d versions behind its head, the oldest from %s", refId, head.GetVersion()-refCoverage.MirroredVersion, since))
			}
		}
		if 0 < refCoverage.MissingContentCount {
			refCoverage.Mirrored = false
			reasons = append(reasons, fmt.Sprintf("ref %s: %d segments its versions name are not held", refId, refCoverage.MissingContentCount))
		}
		if 0 < refCoverage.DroppedLackingVersion {
			refCoverage.Mirrored = false
			droppedReasons = append(droppedReasons, fmt.Sprintf("ref %s: deleted content from version %d is not held", refId, refCoverage.DroppedLackingVersion))
		}
		coverage.Refs = append(coverage.Refs, refCoverage)
	}
	// what a check found since the last sync counts too
	if state.MissingCount == 0 && 0 < state.CitedCount {
		reasons = append(reasons, fmt.Sprintf("%d segments a version names are not held", state.CitedCount))
	}
	if 0 < state.MissingCount {
		families := map[EvsMirrorFamily]int{}
		for _, missing := range state.Missing {
			families[missing.Family] += 1
		}
		named := []string{}
		for _, family := range []EvsMirrorFamily{EvsMirrorRecords, EvsMirrorSegments, EvsMirrorSlots, EvsMirrorMapParts} {
			if 0 < families[family] {
				named = append(named, fmt.Sprintf("%d %s", families[family], family))
			}
		}
		reasons = append(reasons, fmt.Sprintf("%d objects missing (%s)", state.MissingCount, strings.Join(named, ", ")))
	}
	if 0 < len(state.StaleSlotIds) {
		reasons = append(reasons, fmt.Sprintf("%d slots an ERASE named not yet read", len(state.StaleSlotIds)))
	}
	if 0 < len(state.KeyGenerationsMissing) {
		reasons = append(reasons, fmt.Sprintf("no key held for %d generations", len(state.KeyGenerationsMissing)))
	}
	switch {
	case state.CheckedMs == 0:
		reasons = append(reasons, "no hash check yet")
	case self.settings.CheckMaxAge < now.Sub(coverage.CheckedAt):
		reasons = append(reasons, "no hash check since "+coverage.CheckedAt.Format(time.RFC3339))
	}
	if 0 < len(state.CheckFailures) {
		reasons = append(reasons, fmt.Sprintf("the last hash check found %d objects wrong", len(state.CheckFailures)))
	}
	coverage.Reasons, coverage.DroppedReasons = reasons, droppedReasons
	coverage.Full = len(reasons) == 0 && len(droppedReasons) == 0
	return coverage, nil
}

// A mirror's coverage in a status line, by its reasons and those nothing ends.
func evsMirrorCoverageText(reasons []string, droppedReasons []string) string {
	switch {
	case len(reasons) == 0 && len(droppedReasons) == 0:
		return "full"
	case len(reasons) == 0:
		return "complete, except for deleted history: " + strings.Join(droppedReasons, "; ")
	}
	return "partial: " + strings.Join(append(slices.Clone(reasons), droppedReasons...), "; ")
}

// What `ur status` says of the drops whose content the mirror still holds, and why.
func (self *EvsMirrorCoverage) dropLines() []string {
	lines := []string{}
	if 0 < self.WaitingDropCount {
		line := fmt.Sprintf("drops:      repo %s: %d past their window, their content still held here", self.RepoId, self.WaitingDropCount)
		if 0 < len(self.UnlistedRefIds) {
			line += fmt.Sprintf(", for good unless evs lists ref %s again: this device knows it, and what it names cannot be checked", self.UnlistedRefIds[0])
			if 1 < len(self.UnlistedRefIds) {
				line += fmt.Sprintf(", nor what %d more name", len(self.UnlistedRefIds)-1)
			}
		}
		lines = append(lines, line)
	}
	if 0 < self.HeldBackDropCount {
		lines = append(lines, fmt.Sprintf("drops:      repo %s: %d done, their content kept in this full mirror: evs cannot take a version back without it yet", self.RepoId, self.HeldBackDropCount))
	}
	return lines
}

// The time of version, the oldest the mirror lacks of refId: its statement's time_ms, from the state's last sync when
// it saw it, else read from evs's log. False when evs serves no such statement.
func (self *EvsMirror) firstMissingTime(ctx context.Context, refId Id, version uint64, refState *EvsMirrorRefState) (time.Time, bool, error) {
	if refState != nil && refState.FirstMissingMs != 0 {
		return time.UnixMilli(refState.FirstMissingMs).UTC(), true, nil
	}
	statements, err := self.client.readLog(ctx, self.repoId, refId, version, version)
	if err != nil {
		return time.Time{}, false, err
	}
	for _, read := range statements {
		if read.GetVersion() != version {
			continue
		}
		statement, err := self.client.verifier.verifyAlone(ctx, read.GetStatement(), self.repoId, refId, version)
		if err != nil {
			return time.Time{}, false, nil
		}
		return evsTime(statement.Push.GetTimeMs()), true, nil
	}
	return time.Time{}, false, nil
}

// A config indexer's services, opened with the config's generation key; false when the caller cannot open them.
type EvsMirrorServicesFunction func(indexer ConfigIndexer) ([]protocol.IndexerService, bool)

// Whether an indexer's services name the mirror.
func evsMirrorDesignated(indexer ConfigIndexer, services EvsMirrorServicesFunction) bool {
	if services == nil {
		return false
	}
	named, ok := services(indexer)
	return ok && slices.Contains(named, protocol.IndexerService_INDEXER_SERVICE_MIRROR)
}

// The repos the projection holds at state, by id: the acl part's, which has the config repo no row names (QD-719).
func evsMirrorProjectedRepos(state *ConfigState) []*protocol.AclRepo {
	if state == nil {
		return nil
	}
	acl, err := state.Acl()
	if err != nil {
		return nil
	}
	repos := []*protocol.AclRepo{}
	for _, repoId := range acl.RepoIds() {
		repos = append(repos, acl.Repo(repoId))
	}
	return repos
}

// Whether a repo of kind is one full mirrors keep: a record-class repo, or the config (§11.13's durability row).
func EvsMirrorKeptKind(kind protocol.RepoKind) bool {
	return kind == protocol.RepoKind_REPO_KIND_CONFIG || EvsRepoKindRecordClass(kind)
}

// The repos the indexer, designated for mirror at state, keeps full mirrors of: at member scope its member's
// owner-bound record-class repos it reads, at network scope the config and every other record-class repo it reads, and
// where the network has one member, that member's owner-bound ones that its own consented device reads.
func evsMirrorIndexerRepos(state *ConfigState, indexer ConfigIndexer) []Id {
	row := state.SidecarRow(indexer.SidecarId)
	acl, err := state.Acl()
	if row == nil || err != nil {
		return nil
	}
	oneMember := len(state.members) == 1
	memberId, memberErr := IdFromBytes(row.GetMemberId())
	repoIds := []Id{}
	for _, repo := range evsMirrorProjectedRepos(state) {
		repoId, err := IdFromBytes(repo.GetRepoId())
		if err != nil || !EvsMirrorKeptKind(repo.GetKind()) {
			continue
		}
		if !slices.Contains(state.RepoReaders(repoId), indexer.SidecarId) {
			continue
		}
		ownerBound := aclRepoKindOwnerBound(repo.GetKind())
		switch indexer.Scope {
		case protocol.IndexerScope_INDEXER_SCOPE_MEMBER:
			ownerId, err := IdFromBytes(repo.GetOwnerMemberId())
			if !ownerBound || err != nil || memberErr != nil || ownerId != memberId {
				continue
			}
		case protocol.IndexerScope_INDEXER_SCOPE_NETWORK:
			if ownerBound {
				ownerId, err := IdFromBytes(repo.GetOwnerMemberId())
				if err != nil || !oneMember || !acl.ConsentedFor(indexer.SidecarId, ownerId) {
					continue
				}
			}
		default:
			continue
		}
		repoIds = append(repoIds, repoId)
	}
	return repoIds
}

// The repos this device keeps full mirrors of at state, by the designations naming it for mirror; empty for a device
// with none, which mirrors nothing unasked.
func EvsMirrorPlan(state *ConfigState, sidecarId Id, services EvsMirrorServicesFunction) []Id {
	if state == nil {
		return nil
	}
	repoIdSet := map[Id]bool{}
	for _, indexer := range state.Indexers() {
		if indexer.SidecarId != sidecarId || !evsMirrorDesignated(indexer, services) {
			continue
		}
		for _, repoId := range evsMirrorIndexerRepos(state, indexer) {
			repoIdSet[repoId] = true
		}
	}
	repoIds := make([]Id, 0, len(repoIdSet))
	for repoId := range repoIdSet {
		repoIds = append(repoIds, repoId)
	}
	slices.SortFunc(repoIds, func(a Id, b Id) int { return a.Cmp(b) })
	return repoIds
}

// What `ur status`'s coverage lines are built from.
type EvsMirrorStatusArgs struct {
	// The newest verified config state.
	State *ConfigState
	// This device.
	SidecarId Id
	// The device whose disk holds the network's store, nil on the hosted service: it keeps no mirror of its own store,
	// so its designations cover nothing.
	StoreHolderId *Id
	// Opens an indexer's sealed services.
	Services EvsMirrorServicesFunction
	// The newest statement or witness of the sidecar this device holds; false for none.
	NewestSign func(sidecarId Id) (time.Time, bool)
	// The mirror this device keeps of a repo, nil for one it keeps none of.
	Mirror func(repoId Id) *EvsMirror
}

// Whether the network's store is on sidecarId's disk.
func (self *EvsMirrorStatusArgs) holdsStore(sidecarId Id) bool {
	return self.StoreHolderId != nil && *self.StoreHolderId == sidecarId
}

// `ur status`'s coverage lines for one network, in a fixed order: each repo this device mirrors with its coverage,
// each kept-kind repo no designated mirror indexer covers, a network no indexer mirrors, then each indexer, with the
// newest sign of it where NewestSign reads one. A coverage read that fails is named as such, never shown full.
func EvsMirrorStatusLines(ctx context.Context, args *EvsMirrorStatusArgs) ([]string, error) {
	if args == nil || args.State == nil {
		return nil, errors.New("evs: no verified config state for coverage")
	}
	state := args.State
	lines := []string{}
	planned := []Id{}
	if !args.holdsStore(args.SidecarId) {
		planned = EvsMirrorPlan(state, args.SidecarId, args.Services)
	}
	for _, repoId := range planned {
		var mirror *EvsMirror
		if args.Mirror != nil {
			mirror = args.Mirror(repoId)
		}
		if mirror == nil {
			lines = append(lines, fmt.Sprintf("coverage:   repo %s none: this device is designated to mirror it and holds no mirror", repoId))
			continue
		}
		coverage, err := mirror.Coverage(ctx)
		if err != nil {
			lines = append(lines, fmt.Sprintf("coverage:   repo %s unknown: %s", repoId, err))
			continue
		}
		lines = append(lines, fmt.Sprintf("coverage:   repo %s %s", repoId, evsMirrorCoverageText(coverage.Reasons, coverage.DroppedReasons)))
		lines = append(lines, coverage.dropLines()...)
	}
	mirrorIndexers := []ConfigIndexer{}
	covered := map[Id]bool{}
	for _, indexer := range state.Indexers() {
		if !evsMirrorDesignated(indexer, args.Services) || args.holdsStore(indexer.SidecarId) {
			continue
		}
		mirrorIndexers = append(mirrorIndexers, indexer)
		for _, repoId := range evsMirrorIndexerRepos(state, indexer) {
			covered[repoId] = true
		}
	}
	for _, repo := range evsMirrorProjectedRepos(state) {
		repoId, err := IdFromBytes(repo.GetRepoId())
		if err != nil || !EvsMirrorKeptKind(repo.GetKind()) || covered[repoId] || !aclRepoRowStands(repo) {
			continue
		}
		lines = append(lines, fmt.Sprintf("unmirrored: repo %s (%s): no indexer designated for mirror keeps it", repoId, evsMirrorKindName(repo.GetKind())))
	}
	if len(mirrorIndexers) == 0 {
		lines = append(lines, fmt.Sprintf("unmirrored: network %s: no indexer is designated for mirror, so a site loss loses what no device holds", state.NetworkId()))
	}
	return append(lines, evsMirrorIndexerLines(args)...), nil
}

// A line for each indexer: its scope, its services and the newest sign of it, the last only where args reads signs.
func evsMirrorIndexerLines(args *EvsMirrorStatusArgs) []string {
	lines := []string{}
	for _, indexer := range args.State.Indexers() {
		services := "services unreadable"
		if args.Services != nil {
			if named, ok := args.Services(indexer); ok {
				names := []string{}
				for _, service := range named {
					names = append(names, evsMirrorServiceName(service))
				}
				services = "services " + strings.Join(names, ", ")
				if len(names) == 0 {
					services = "no services"
				}
			}
		}
		if args.holdsStore(indexer.SidecarId) {
			services += ", but it holds the network's store and keeps no mirror of it"
		}
		line := fmt.Sprintf("indexer:    %s (%s scope): %s", indexer.SidecarId, evsMirrorScopeName(indexer.Scope), services)
		if args.NewestSign != nil {
			sign := "no sign of it held"
			if at, ok := args.NewestSign(indexer.SidecarId); ok {
				sign = "newest sign " + at.UTC().Format(time.RFC3339)
			}
			line += "; " + sign
		}
		lines = append(lines, line)
	}
	return lines
}

// A repo kind as status lines name it: "team_record".
func evsMirrorKindName(kind protocol.RepoKind) string {
	return strings.ToLower(strings.TrimPrefix(kind.String(), "REPO_KIND_"))
}

// An indexer service as status lines name it: "mirror".
func evsMirrorServiceName(service protocol.IndexerService) string {
	return strings.ToLower(strings.TrimPrefix(service.String(), "INDEXER_SERVICE_"))
}

// An indexer scope as status lines name it: "network".
func evsMirrorScopeName(scope protocol.IndexerScope) string {
	return strings.ToLower(strings.TrimPrefix(scope.String(), "INDEXER_SCOPE_"))
}
