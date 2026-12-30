//go:build !ios_extension && !sidecar_http

// Programs on Community (STORAGE-814 T81; D-PROG-11; DESIGN-COMPUTE §29.10, §29.11, §29.13; owner decision 816). On
// Community a member's programs, schedules and shares are records of their vault in the network's current store, so
// what runs a schedule and what serves a share is what reads that store:
//
//	host     a share's host label is programs-<h>, <h> the first ProgramSettings.HostHashCharCount characters of the
//	         lowercase, unpadded RFC 4648 base32 of a SHA-256 (QD-1514): over the member_id's 16 bytes on hosted and on
//	         a network store, over those bytes followed by the island's Genesis's SHA-256 on an island, so two islands'
//	         devices never answer for each other's shares, and there IslandHostHashCharCount characters
//	         (program_share_claim.go says why). It is made once, when a share is made (PROG-M13-15); a share
//	         keeps the host its record names for its life, through every migration, so nothing here derives a host
//	         for a share that has one
//	readers  the devices that may run the member's schedules and serve their shares: the member's devices running
//	         `ur daemon` and their agents' enclaves; with a network store (and on hosted) any of them, from the store
//	         or, while its holder is away, from their caches; on an island only the island's own device, where it runs
//	         `ur daemon`, and the enclaves it admitted. Never a phone or ur.io's page (neither runs in the background),
//	         a tagged sidecar (§29.12), a paired device of another island (reach alone, never storage), or a revoked
//	         or parked one
//	sheet    the share sheet's serving devices, enclaves first since they are always on, and its warning: none always
//	         on, so the link answers only while one is online, or none at all, which on an island lasts until a store
//	         indexer gathers it
//	runner   the active schedules naming this device, read from the store or, while its holder is away
//	         (ErrEvsHolderOffline), from what this device last verified of the vault, its cache, and marked so. A
//	         device that has read nothing of the vault has nothing cached and is refused, never told it has no
//	         schedule. A schedule whose history does not read as one line of versions refuses the whole read
//	hosts    every host the vault's active shares name, read the same way, so each serving device registers them all,
//	         an island's among them once a store indexer has gathered it. A share whose versions do not read as one
//	         unbroken, unrevoked line naming one host is left out: it registers nothing. A version whose body does not
//	         read could be any share's revocation, so it refuses the read
//	audience the same line says whom a share is for: any URnetwork account only while each of its versions says so and
//	         the first was written under an approval, else the network's members, for good. Two devices that narrow a
//	         share apart fork its line, which stays the members' share
//
// ProgramShareServer (program_share_serve.go, PROG-M13-16) registers the hosts and serves the shares CommunityShares
// reads. What this does not do yet, since what it sits on is not built: arm a schedule's timer and start its run
// (ProgramScheduler, PROG-M13-11's rest, and ProgramScheduledStart, PROG-M13-13), make a share and its host
// (PROG-M13-15), and run these in the agents' enclave's daemon (PROG-M14-01). Which of the member's other devices run
// `ur daemon` is the caller's (ProgramCommunityDevices.Daemon): the config's rows do not say, so a device it does not
// name is no reader.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"fmt"
	"slices"
	"strings"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	// An island's share host before this device has read the island's Genesis: no host is made from a guess.
	ErrProgramCommunityGenesisUnread = errors.New("the island's genesis is not read yet")
	// The store's holder is away and this device has read nothing of the vault, so it has no cache to read from.
	ErrProgramCommunityNothingCached = errors.New("the store's holder is away and nothing of the vault is cached")
	// A device that may not run a schedule or serve a share of this member in this store.
	ErrProgramCommunityNotReader = errors.New("this device does not read the program's store")
)

// What kind of reader a device is.
type ProgramCommunityReaderKind int

const (
	// One of the member's devices running `ur daemon`, a desktop or a server.
	ProgramCommunityReaderDaemon ProgramCommunityReaderKind = 1
	// The member's agents' enclave, from its daemon outside the agents' container (§11.10).
	ProgramCommunityReaderEnclave ProgramCommunityReaderKind = 2
)

// One device that may run the member's schedules and serve their shares.
type ProgramCommunityReader struct {
	SidecarId Id
	Kind      ProgramCommunityReaderKind
	// The device holds the store and reads it in process. Any other reads it over evs/store and, while the holder is
	// away, from its cache.
	Holder bool
	// An agents' enclave, which is always on (§29.10).
	AlwaysOn bool
}

// What decides who reads a member's programs in the current store.
type ProgramCommunityDevices struct {
	// The current store: hosted, a network store or an island, its holder and Genesis.
	Ref StorageStoreRef
	// The member whose programs these are.
	MemberId Id
	// The network's sidecar rows, from the config of the current store.
	Rows []*bridge.SidecarRow
	// Whether a device runs `ur daemon`. The config's rows do not say, so the caller does: a device's own leg for
	// itself, the roster of its daemons for the others. Nil names none, so no device but an enclave reads.
	Daemon func(sidecarId Id) bool
	// Prove the active incarnation's sponsor consent and read and write
	// rights to this vault. No proof admits no enclave.
	EnclaveVault func(sidecarId Id, memberId Id) bool
}

// The share host label for memberId's shares made in the store ref names: programs-<h> (see the file's comment). An
// island whose Genesis this device has not read is refused.
func ProgramCommunityShareHost(memberId Id, ref StorageStoreRef, settings *ProgramSettings) (string, error) {
	if settings == nil {
		settings = DefaultProgramSettings()
	}
	if memberId == (Id{}) {
		return "", fmt.Errorf("%w: no member", ErrProgramActionInvalid)
	}
	hashed, charCount := memberId.Bytes(), settings.HostHashCharCount
	if ref.Mode == StorageModeIsland {
		charCount = settings.IslandHostHashCharCount
		if len(ref.GenesisSha256) != sha256.Size {
			return "", ErrProgramCommunityGenesisUnread
		}
		hashed = append(hashed, ref.GenesisSha256...)
	}
	digest := sha256.Sum256(hashed)
	encoded := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(digest[:]))
	if charCount <= 0 || len(encoded) < charCount {
		return "", fmt.Errorf("%w: a host hash of %d characters", ErrProgramActionInvalid, charCount)
	}
	return programCommunityHostPrefix + encoded[:charCount], nil
}

// The devices that may run the member's schedules and serve their shares in the current store (see the file's
// comment), in sidecar_id order.
func ProgramCommunityReaders(devices *ProgramCommunityDevices) []*ProgramCommunityReader {
	readers := []*ProgramCommunityReader{}
	if devices == nil || devices.MemberId == (Id{}) {
		return readers
	}
	ref := devices.Ref
	island := ref.Mode == StorageModeIsland
	if island && ref.HolderId == nil {
		// an island no device holds yet has no reader
		return readers
	}
	for _, row := range devices.Rows {
		sidecarId, err := IdFromBytes(row.GetSidecarId())
		if err != nil || sidecarId == (Id{}) || !programCommunityRowStands(row) {
			continue
		}
		memberId, err := IdFromBytes(row.GetMemberId())
		if err != nil || memberId != devices.MemberId {
			continue
		}
		holder := ref.HolderId != nil && *ref.HolderId == sidecarId
		reader := &ProgramCommunityReader{SidecarId: sidecarId, Holder: holder}
		if configRowEnclave(row) {
			admission, ok := ConfigRowEnclaveAdmission(row)
			if !ok || !admission.Agents || admission.MemberId != memberId || !configRowAgentsShape(row) ||
				!bytes.Equal(row.GetSponsor(), memberId[:]) || devices.EnclaveVault == nil || !devices.EnclaveVault(sidecarId, memberId) {
				continue
			}
			// an agents' enclave reads where its sponsor's devices do; on an island, only one the island's device
			// admitted
			if island && !slices.ContainsFunc(row.GetAdmissionSigners(), func(signer []byte) bool {
				return bytes.Equal(signer, ref.HolderId.Bytes())
			}) {
				continue
			}
			reader.Kind, reader.AlwaysOn = ProgramCommunityReaderEnclave, true
		} else {
			if island && !holder || devices.Daemon == nil || !devices.Daemon(sidecarId) {
				continue
			}
			reader.Kind = ProgramCommunityReaderDaemon
		}
		readers = append(readers, reader)
	}
	slices.SortFunc(readers, func(a *ProgramCommunityReader, b *ProgramCommunityReader) int {
		return a.SidecarId.Cmp(b.SidecarId)
	})
	return slices.CompactFunc(readers, func(a *ProgramCommunityReader, b *ProgramCommunityReader) bool {
		return a.SidecarId == b.SidecarId
	})
}

// A standing, untagged device or a candidate agents' enclave. Pages
// and paired devices are never eligible.
func programCommunityRowStands(row *bridge.SidecarRow) bool {
	capabilities := row.GetCapabilities()
	switch {
	case row.GetRevokedAt() != 0 || row.GetParkedAt() != 0:
		return false
	case len(row.GetTagIds()) != 0 && !configRowEnclave(row):
		return false
	case capabilities&uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY) != 0:
		return false
	case capabilities&uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_PAIRED) != 0:
		return false
	}
	return true
}

// Nil where runnerId may run the member's schedules in the current store, else ErrProgramCommunityNotReader: a
// schedule naming another device is never armed here, and a revoked or removed runner reads as none.
func ProgramCommunityMayRun(devices *ProgramCommunityDevices, runnerId Id) error {
	for _, reader := range ProgramCommunityReaders(devices) {
		if reader.SidecarId == runnerId {
			return nil
		}
	}
	return ErrProgramCommunityNotReader
}

// Why the share sheet warns, if it does.
type ProgramCommunityServingWarning string

const (
	// Some device serves the share and none of them is always on: the link answers only while one is online.
	ProgramCommunityServingNoneAlwaysOn ProgramCommunityServingWarning = "none_always_on"
	// No device serves it: on an island with no `ur daemon` device and no enclave, such as a phone's, until a store
	// indexer gathers it; elsewhere until one of the member's daemons or enclaves reads the store.
	ProgramCommunityServingNone ProgramCommunityServingWarning = "none"
	// The share stays in the vault. Its host is no host of this member's, or
	// our servers did not take this device's word for it (QD-1984).
	ProgramCommunityServingProofRequired ProgramCommunityServingWarning = "host_verification_required"
)

// The share sheet's serving devices and its warning (§29.11's On Community paragraph; PROG-M13-15's sheet warning).
type ProgramCommunityServing struct {
	// The devices that will serve it, enclaves first.
	Readers []*ProgramCommunityReader
	// "" where an always-on device serves it.
	Warning ProgramCommunityServingWarning
	// The warning names a store indexer: the store is an island.
	UntilIndexer bool
}

// The share sheet's serving devices for a share the member makes in the current store.
func ProgramCommunityServingDevices(devices *ProgramCommunityDevices) *ProgramCommunityServing {
	readers := ProgramCommunityReaders(devices)
	slices.SortStableFunc(readers, func(a *ProgramCommunityReader, b *ProgramCommunityReader) int {
		switch {
		case a.AlwaysOn == b.AlwaysOn:
			return 0
		case a.AlwaysOn:
			return -1
		default:
			return 1
		}
	})
	serving := &ProgramCommunityServing{Readers: readers}
	switch {
	case len(readers) == 0:
		serving.Warning = ProgramCommunityServingNone
		serving.UntilIndexer = devices != nil && devices.Ref.Mode == StorageModeIsland
	case !readers[0].AlwaysOn:
		serving.Warning = ProgramCommunityServingNoneAlwaysOn
	}
	return serving
}

// One active schedule a runner reads.
type ProgramCommunitySchedule struct {
	ScheduleId Id
	ProgramId  Id
	// The kind-59 version it was read at.
	EntryId Id
	// A copy of the version's body.
	Body *protocol.ProgramScheduleBody
}

// What a runner reads of the vault's schedules.
type ProgramCommunityRunnerRead struct {
	// The active schedules naming the runner, in schedule id order.
	Schedules []*ProgramCommunitySchedule
	// The store's holder was away and these are what this device last verified of the vault.
	FromCache bool
}

// The active schedules of the member's vault that name runnerId, read from the store or, while its holder is away,
// from this device's cache (see the file's comment). The caller checks the runner with ProgramCommunityMayRun.
func (self *ProgramStore) CommunityRunnerSchedules(ctx context.Context, runnerId Id) (*ProgramCommunityRunnerRead, error) {
	vaultId, err := self.readableVault()
	if err != nil {
		return nil, err
	}
	catalog, err := programScheduleVersionsAway(ctx, self.record, vaultId, true)
	if err != nil {
		return nil, err
	}
	if err := self.checkReadVault(ctx, vaultId); err != nil {
		return nil, err
	}
	heads, err := catalog.heads()
	if err != nil {
		return nil, err
	}
	read := &ProgramCommunityRunnerRead{Schedules: []*ProgramCommunitySchedule{}, FromCache: catalog.cached}
	for scheduleId, version := range heads {
		body := version.body
		if body.GetState() != programScheduleStateActive || !bytes.Equal(body.GetRunnerSidecarId(), runnerId.Bytes()) {
			continue
		}
		read.Schedules = append(read.Schedules, &ProgramCommunitySchedule{
			ScheduleId: scheduleId, ProgramId: recordIdOf(body.GetProgramId()), EntryId: version.entryId,
			Body: proto.Clone(body).(*protocol.ProgramScheduleBody),
		})
	}
	slices.SortFunc(read.Schedules, func(a *ProgramCommunitySchedule, b *ProgramCommunitySchedule) int {
		return a.ScheduleId.Cmp(b.ScheduleId)
	})
	return read, nil
}

// What a serving device reads of the vault's shares.
type ProgramCommunityShareHosts struct {
	// Every host the vault's active shares name, sorted, each once.
	Hosts []string
	// The store's holder was away and these are what this device last verified of the vault.
	FromCache bool
}

// Every host the member's active shares name, read from the store or, while its holder is away, from this device's
// cache: what a serving device registers (see the file's comment).
func (self *ProgramStore) CommunityShareHosts(ctx context.Context) (*ProgramCommunityShareHosts, error) {
	shares, err := self.CommunityShares(ctx)
	if err != nil {
		return nil, err
	}
	hosts := []string{}
	for _, share := range shares.Shares {
		hosts = append(hosts, share.Body.GetHost())
	}
	slices.Sort(hosts)
	return &ProgramCommunityShareHosts{Hosts: slices.Compact(hosts), FromCache: shares.FromCache}, nil
}

// One active share as a serving device reads it: the newest version of its line.
type ProgramCommunityShare struct {
	// The version's entry.
	EntryId Id
	// The version's body, unrevoked, its host a share host's.
	Body *protocol.ProgramShareBody
	// Whom its whole line shares the graph and the file with (programCommunityShareLine), which no single version says:
	// ProgramShareAudienceAnyone or ProgramShareAudienceTeam.
	Audience uint32
}

// What a serving device reads of the vault's active shares (PROG-M13-16's server).
type ProgramCommunityShares struct {
	// Whose they are, for the statement of a host (program_share_claim.go).
	MemberId Id
	// Each active share once, by share id.
	Shares []*ProgramCommunityShare
	// The store's holder was away and these are what this device last verified of the vault.
	FromCache bool
}

// The member's active shares, read as CommunityShareHosts reads their hosts: from the store or, while its holder is
// away, from this device's cache, a share whose line is not one unbroken, unrevoked line naming one host left out and
// a version whose body does not read refusing the read. Each body is a copy.
func (self *ProgramStore) CommunityShares(ctx context.Context) (*ProgramCommunityShares, error) {
	vaultId, err := self.readableVault()
	if err != nil {
		return nil, err
	}
	reader := self.record.Reader()
	cached, err := programCommunitySync(ctx, reader, vaultId)
	if err != nil {
		return nil, err
	}
	catalog := &programShareCatalog{}
	err = reader.viewSynced(ctx, vaultId, nil, func(log *recordReadLog) {
		if log == nil {
			return
		}
		for _, entry := range log.shownWithLock() {
			if entry.Kind() != RecordKindProgramShare || entry.State == RecordEntryForked || entry.State == RecordEntryLost {
				continue
			}
			version := &programShareVersion{
				entryId: entry.EntryId, actionId: bytes.Clone(entry.Header.Header.GetActionId()),
				pushTimeMillis: entry.PushTimeMillis, unchecked: entry.Right != RecordEntryRightJudged,
			}
			if entry.State == RecordEntryLive && !entry.BodyInvalid && len(entry.Body) != 0 {
				body := &protocol.ProgramShareBody{}
				if proto.Unmarshal(entry.Body, body) == nil {
					version.body = body
				}
			}
			catalog.versions = append(catalog.versions, version)
		}
	})
	if err != nil {
		return nil, err
	}
	if err := self.checkReadVault(ctx, vaultId); err != nil {
		return nil, err
	}
	line, _ := catalog.lines()
	heads, err := programCommunityActiveShares(line)
	if err != nil {
		return nil, err
	}
	stops := catalog.stops()
	shares := &ProgramCommunityShares{Shares: []*ProgramCommunityShare{}, FromCache: cached}
	for _, head := range heads {
		if stops[string(head.version.body.GetShareId())] != nil {
			// a version not judged, a withdrawal it may be, is newer: served to nobody until the program is shared again
			continue
		}
		shares.Shares = append(shares.Shares, &ProgramCommunityShare{
			EntryId: head.version.entryId, Body: proto.Clone(head.version.body).(*protocol.ProgramShareBody), Audience: head.audience,
		})
	}
	return shares, nil
}

// One active share as its versions read together: the version its page serves, and whom the share is for.
type programCommunityShareHead struct {
	version  *programShareVersion
	audience uint32
}

// The newest versions of the shares whose versions read as one unbroken line naming one host, none revoked, by share
// id, each with the audience its line gives. A version whose body does not read could be any share's revocation, so it
// refuses the whole read (ErrProgramStandingHistoryUnproved), as a schedule's does; a share whose line breaks, loops or
// changes host is left out, and so is one that forks into anything but narrowings (programCommunityShareHeadOf).
func programCommunityActiveShares(versions []*programShareVersion) ([]*programCommunityShareHead, error) {
	entries := map[Id]*programShareVersion{}
	replaced := map[Id]int{}
	broken := map[string]bool{}
	for _, version := range versions {
		body := version.body
		if version.entryId == (Id{}) || body == nil || len(body.GetShareId()) == 0 {
			return nil, ErrProgramStandingHistoryUnproved
		}
		if entries[version.entryId] != nil {
			continue
		}
		entries[version.entryId] = version
		if prior := body.GetReplaces(); len(prior) != 0 {
			if len(prior) != len(Id{}) {
				broken[programCommunityShareKey(body.GetShareId())] = true
				continue
			}
			replaced[recordIdOf(prior)]++
		}
	}
	// a version another share's replaces is no line's
	for _, version := range entries {
		if prior := entries[recordIdOf(version.body.GetReplaces())]; prior != nil && !bytes.Equal(prior.body.GetShareId(), version.body.GetShareId()) {
			broken[programCommunityShareKey(prior.body.GetShareId())] = true
		}
	}
	heads := map[string][]*programShareVersion{}
	for id, version := range entries {
		if replaced[id] == 0 {
			key := programCommunityShareKey(version.body.GetShareId())
			heads[key] = append(heads[key], version)
		}
	}
	active := []*programCommunityShareHead{}
	for key, shareHeads := range heads {
		if broken[key] {
			continue
		}
		if head := programCommunityShareHeadOf(entries, shareHeads); head != nil {
			active = append(active, head)
		}
	}
	slices.SortFunc(active, func(a *programCommunityShareHead, b *programCommunityShareHead) int {
		return bytes.Compare(a.version.body.GetShareId(), b.version.body.GetShareId())
	})
	return active, nil
}

// A share as heads, its versions that none replaces, read together; nil where it is served to no one. One head is its
// line's. Several are the acts of devices that did not see each other's: where each line comes from the same first
// version and says the same share apart from its audience, those acts narrowed it, each to the members, so it is the
// members'. Any other branch could hide a revocation, and serves no one.
func programCommunityShareHeadOf(entries map[Id]*programShareVersion, heads []*programShareVersion) *programCommunityShareHead {
	var share *programCommunityShareHead
	var first *programShareVersion
	for _, head := range heads {
		lineFirst, audience, ok := programCommunityShareLine(entries, head, len(entries))
		switch {
		case !ok:
			return nil
		case share == nil:
			share, first = &programCommunityShareHead{version: head, audience: audience}, lineFirst
			continue
		case lineFirst != first || !programCommunityShareSame(head.body, share.version.body):
			return nil
		}
		share.audience = ProgramShareAudienceTeam
		// the same one on every device, whatever order the versions came in
		if bytes.Compare(head.entryId[:], share.version.entryId[:]) < 0 {
			share.version = head
		}
	}
	return share
}

// Whether two versions say the same share apart from which version each replaces and its audience.
func programCommunityShareSame(a *protocol.ProgramShareBody, b *protocol.ProgramShareBody) bool {
	plain := func(body *protocol.ProgramShareBody) *protocol.ProgramShareBody {
		copied := proto.Clone(body).(*protocol.ProgramShareBody)
		copied.Replaces, copied.Audience = nil, 0
		return copied
	}
	return proto.Equal(plain(a), plain(b))
}

// A share's line from its head back to its first version, and the audience it gives, false where the line breaks, turns
// to another share or host, or holds a revocation. The audience is any URnetwork account only while every version says
// so and the first names the approval it was written under: a version that says anything else, or nothing, as one
// written before the field or by a device that does not know it, makes the share the members' for good, so no later
// version widens it.
func programCommunityShareLine(entries map[Id]*programShareVersion, head *programShareVersion, limit int) (*programShareVersion, uint32, bool) {
	host := head.body.GetHost()
	if !strings.HasPrefix(host, programCommunityHostPrefix) {
		return nil, 0, false
	}
	audience := ProgramShareAudienceAnyone
	version := head
	for range limit {
		body := version.body
		if body.GetRevokedMillis() != 0 || body.GetHost() != host || !bytes.Equal(body.GetShareId(), head.body.GetShareId()) {
			return nil, 0, false
		}
		if body.GetAudience() != ProgramShareAudienceAnyone {
			audience = ProgramShareAudienceTeam
		}
		prior := body.GetReplaces()
		if len(prior) == 0 {
			if len(version.actionId) == 0 {
				audience = ProgramShareAudienceTeam
			}
			return version, audience, true
		}
		version = entries[recordIdOf(prior)]
		if version == nil {
			return nil, 0, false
		}
	}
	// a cycle has no first version
	return nil, 0, false
}

// A share id as a map key.
func programCommunityShareKey(shareId []byte) string {
	return string(shareId)
}

// Syncs the vault's log, or, where the store's holder is away, keeps what this device last verified of it: true for
// that. A log this reader never read has nothing cached and is refused.
func programCommunitySync(ctx context.Context, reader *RecordReader, vaultId Id) (bool, error) {
	err := reader.Sync(ctx, vaultId)
	switch {
	case err == nil:
		return false, nil
	case !errors.Is(err, ErrEvsHolderOffline):
		return false, err
	}
	read := false
	viewErr := reader.viewSynced(ctx, vaultId, nil, func(log *recordReadLog) {
		// a sync that read every stream once, or some of them
		read = log != nil && (log.complete || len(log.streamVersions) != 0)
	})
	if viewErr != nil {
		return false, viewErr
	}
	if !read {
		return false, errors.Join(ErrProgramCommunityNothingCached, err)
	}
	return true, nil
}
