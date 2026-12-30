//go:build !ios_extension

// How a reader takes mailcfg (MAIL-M7-04; I-4, D-ACL-12, reading 15 of plan-MAIL-small-readings, QD-106): the
// store seam, the replay that judges each version of a record, the Sync that keeps the table, and Resolve.
//
//	replay    each life of one path, oldest first: its creation, the versions after it, and its removal if it ends
//	          in one. The creation counts only when it decodes as its path's record and, for an address, names its
//	          push's signer as creator; a burner's creator is that signer. Each later version counts only from a
//	          signer that may change the record (a consented device of the member who owns its mailbox, a group
//	          repo's admin) and only when it keeps the kind, the mailbox, the creator and the effect key; a burned
//	          label never changes again. An owner's removal ends an address and burns a label for good; another
//	          signer's removal is passed over and the record stands as it was. The network's own admin@ is its
//	          Owners' and Admins' to give, whoever made it (§15.8): an Owner's removal at its path ends the record,
//	          an Admin's where its maker is neither Owner nor Admin now, and whoever may end it that way may also
//	          make it anew where somebody took its file. A versionless version counts for nothing. Every version
//	          passed over raises one alarm. A writer whose versions can't count is never read:
//	          its name on them is enough, and past ReplayVersionMaxCount of them one alarm stands for a whole run
//	          (mail_config_versions.go)
//	lives     History walks every life of the path, below each creation into the removal that ended the life
//	          before it (owner decision 380; QD-888), so each creation is judged against the record the lives before
//	          it left standing: a later life counts only when its creator may change the record it replaces, and is
//	          otherwise passed over with an alarm, and a label kept forever or burned is never made again (reading
//	          15, QD-106; §15.7). A reader that starts fresh so judges a re-created record as a running one does. A
//	          record this reader honored from a life evs no longer shows stands against the lives shown, as a running
//	          reader holds it. Where evs could not read below a creation or a removal (History's BelowUnknown), the
//	          replay is unread, as one past its bound: the record is unknown until the path moves (question
//	          evs-read-earlier-lives-scan-bound). A path with more versions than one read walks is read on at each
//	          Sync, and until its first version is reached mail for it is a temporary failure, no unknown recipient
//	sync      one fresh read of the ref, then addr/ and burner/ listed, each record's head read and the paths whose
//	          version moved replayed, then the paths that no longer stand; a name that is no address or label of
//	          this zone is passed over
//	resolve   a recipient of another network, another scope or a released label is unknown (I-14); an address,
//	          admin's aliases included, is known while its record stands and policy grants its creator the alias's
//	          listen; a burner while its label is live; a reverse alias never, until MAIL-M9-04 lands forwarding
//
// On every leg but the extension's.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// What MailConfig needs of the mailcfg's main ref beyond mailStore. Implementations are safe for concurrent use.
type mailConfigStore interface {
	mailStore
	// The mailcfg repo.
	RepoId() Id
	// Brings this device's view of the ref up to its newest committed head, so the reads after it are no older.
	Refresh(ctx context.Context) error
	// The versions of every life of path, newest first, each creation marked and each removal that ended a life
	// between them, runs standing for those of a writer with more than maxCount of them; ErrEvsPathAbsent where the
	// path never stood, ErrMailConfigReplayUnfinished where there are more than one read walks, and
	// ErrMailConfigReplayBound where evs could not read below a creation or a removal (History's BelowUnknown).
	Versions(ctx context.Context, path string, maxCount int) ([]*mailConfigVersion, error)
	// The content of one written version of path, refusing with ErrMailStoreTooLarge past maxByteCount bytes.
	ReadVersion(ctx context.Context, path string, version uint64, maxByteCount int) ([]byte, error)
	// Removes path, held to the version it stands at: a *MailStoreConflictError where it stands at another,
	// ErrEvsPathAbsent where it stands no more.
	Remove(ctx context.Context, path string, ifVersion uint64) error
	// Whether this device holds a key of the repo, so it may write: ErrMailConfigUnseated where it holds none.
	Writable(ctx context.Context) error
	// Calls changed, which must not block, at each change of addr/ or burner/ until stop.
	Follow(ctx context.Context, changed func()) (stop func(), err error)
}

// mailConfigStore over the mailcfg's EvsRepo: mailEvsStore's verified reads and path CAS writes, History for a
// path's versions and their signers, and the repo's subscription for changes.
type mailConfigEvsStore struct {
	*mailEvsStore
	walks *mailConfigWalks
}

// The mailcfg store of repo, no path walked yet.
func newMailConfigEvsStore(repo *EvsRepo) *mailConfigEvsStore {
	return &mailConfigEvsStore{mailEvsStore: newMailEvsStore(repo, nil, nil), walks: newMailConfigWalks()}
}

// The repo's id.
func (self *mailConfigEvsStore) RepoId() Id {
	return self.repo.RepoId()
}

// One fresh read of the root, which reads the cluster's head past evs's cache and pins it (§11.9's fresh): a read
// that asks for no freshness may be answered as of the head this device last pinned, so a Sync with no hint behind
// it would otherwise list the repo as it stood at the Sync before.
func (self *mailConfigEvsStore) Refresh(ctx context.Context) error {
	_, err := self.repo.List(ctx, &EvsReadArgs{RefName: self.refName, Fresh: true})
	return err
}

// ReadHead of that version, held to maxByteCount.
func (self *mailConfigEvsStore) ReadVersion(ctx context.Context, path string, version uint64, maxByteCount int) ([]byte, error) {
	out := &mailBoundedBuffer{maxByteCount: maxByteCount}
	if _, err := self.repo.ReadHead(ctx, &EvsReadArgs{RefName: self.refName, Path: path, Version: version}, out); err != nil {
		if errors.Is(err, ErrMailStoreTooLarge) {
			return nil, ErrMailStoreTooLarge
		}
		return nil, err
	}
	return out.buffer.Bytes(), nil
}

// A removal through evs, held to ifVersion.
func (self *mailConfigEvsStore) Remove(ctx context.Context, path string, ifVersion uint64) error {
	_, err := self.repo.WritePaths(ctx, &EvsWritePathsArgs{RefName: self.refName, Writes: []*EvsPathWrite{{Path: path, Remove: true, IfVersion: &ifVersion}}, insists: true})
	if errors.Is(err, ErrEvsPathMoved) || evsCreationConflict(err) {
		return &MailStoreConflictError{Paths: []string{path}}
	}
	return err
}

// Whether gkm gives this device the repo's newest key: a device with no leaf and no wrap holds none (§8.12).
func (self *mailConfigEvsStore) Writable(ctx context.Context) error {
	gkm := self.repo.client.args.Gkm
	if gkm == nil {
		return ErrMailConfigUnseated
	}
	key, err := gkm.CurrentRepoKey(ctx, self.repo.RepoId())
	switch {
	case errors.Is(err, ErrGkmKeyMissing), errors.Is(err, ErrGkmUnavailable):
		return fmt.Errorf("%w: %w", ErrMailConfigUnseated, err)
	case err != nil:
		return err
	case key == nil:
		return ErrMailConfigUnseated
	}
	return nil
}

// A subscription to the two families on main.
func (self *mailConfigEvsStore) Follow(ctx context.Context, changed func()) (func(), error) {
	subscription, err := self.repo.Subscribe(ctx, &EvsSubscribeArgs{
		RefName: self.refName,
		Paths:   []string{mailAddressFamily, mailBurnerFamily},
		Changes: func(change *EvsRepoChange) { changed() },
	})
	if err != nil {
		return nil, err
	}
	return subscription.Close, nil
}

// What a table key and its family say of a path: the address or label it names, and the alias policy grants.
type mailConfigName struct {
	burner bool
	// admin@ in the network's own zone, never a scope's, which its member holds
	networkAdmin bool
	// the address or the label
	key   string
	alias string
	path  string
}

// The name of an addr/ record: address must be one of zone's own, spelled as MailRecipient.Address spells it, an
// admin's only as admin@, or, in a network's own mailcfg and never a scope's, a custom domain's bounce, which strict
// mode's envelope stands at (ParseMailCustomBounceRecipient; QD-1129). False for anything else.
func mailConfigAddressName(zone MailZone, address string) (*mailConfigName, bool) {
	recipient, err := ParseMailRecipient(zone.Root, address)
	if err != nil {
		custom, customErr := ParseMailCustomBounceRecipient(zone.Root, address)
		if customErr != nil || zone.Scope != "" || custom.Address() != address {
			return nil, false
		}
		path, err := MailAddressPath(address)
		if err != nil {
			return nil, false
		}
		return &mailConfigName{key: address, alias: custom.LocalPart, path: path}, true
	}
	if recipient.Zone != zone || recipient.Address() != address {
		return nil, false
	}
	switch recipient.Kind {
	case MailAddressKindAdmin:
		if recipient.LocalPart != mailAdminLocalParts[0] {
			return nil, false
		}
	case MailAddressKindName, MailAddressKindBounce:
	default:
		return nil, false
	}
	path, err := MailAddressPath(address)
	if err != nil {
		return nil, false
	}
	networkAdmin := recipient.Kind == MailAddressKindAdmin && zone.Scope == ""
	return &mailConfigName{networkAdmin: networkAdmin, key: address, alias: recipient.LocalPart, path: path}, true
}

// The name of a burner/ record: label must be a word-number label. False for anything else.
func mailConfigBurnerName(label string) (*mailConfigName, bool) {
	path, err := MailBurnerPath(label)
	if err != nil {
		return nil, false
	}
	return &mailConfigName{burner: true, key: label, alias: label, path: path}, true
}

// A record decoded from one version's bytes and held to its path, nil where it is not that path's record.
func (self *MailConfig) decodeRecord(name *mailConfigName, content []byte) *mailConfigRecord {
	if max(self.settings.RecordMaxByteCount, 1) < len(content) {
		return nil
	}
	idOf := func(value []byte) (Id, bool) {
		id, err := IdFromBytes(value)
		return id, err == nil && id != (Id{})
	}
	if name.burner {
		burner := &protocol.MailBurner{}
		if err := proto.Unmarshal(content, burner); err != nil || len(burner.ProtoReflect().GetUnknown()) != 0 {
			return nil
		}
		mailboxRepoId, ok := idOf(burner.GetMailbox())
		switch burner.GetState() {
		case protocol.MailBurnerState_MAIL_BURNER_LIVE, protocol.MailBurnerState_MAIL_BURNER_PAUSED, protocol.MailBurnerState_MAIL_BURNER_BURNED:
		default:
			ok = false
		}
		if !ok || (len(burner.GetEffectKey()) != 0 && len(burner.GetEffectKey()) != mailEffectKeyByteCount) ||
			!mailBurnerRotationValid(name.key, burner) {
			return nil
		}
		return &mailConfigRecord{burner: burner, mailboxRepoId: mailboxRepoId, alias: name.alias}
	}
	address := &protocol.MailAddress{}
	if err := proto.Unmarshal(content, address); err != nil || len(address.ProtoReflect().GetUnknown()) != 0 {
		return nil
	}
	mailboxRepoId, ok := idOf(address.GetMailbox())
	if _, creatorOk := idOf(address.GetCreator()); !ok || !creatorOk {
		return nil
	}
	if len(address.GetEffectKey()) != 0 && len(address.GetEffectKey()) != mailEffectKeyByteCount {
		return nil
	}
	admin := name.alias == mailAdminLocalParts[0]
	bounce := strings.HasPrefix(name.alias, mailBouncePrefix)
	switch address.GetKind() {
	case protocol.MailAddressKind_MAIL_ADDRESS_ADMIN:
		ok = admin
	case protocol.MailAddressKind_MAIL_ADDRESS_BOUNCE:
		ok = bounce
	case protocol.MailAddressKind_MAIL_ADDRESS_ID, protocol.MailAddressKind_MAIL_ADDRESS_GROUP, protocol.MailAddressKind_MAIL_ADDRESS_AGENT:
		ok = !admin && !bounce
	default:
		ok = false
	}
	if !ok {
		return nil
	}
	if address.GetKind() != protocol.MailAddressKind_MAIL_ADDRESS_GROUP && address.GetKind() != protocol.MailAddressKind_MAIL_ADDRESS_ADMIN && 0 < len(address.GetMembers()) {
		return nil
	}
	seen := map[Id]bool{}
	for _, member := range address.GetMembers() {
		memberId, memberOk := idOf(member)
		if !memberOk || seen[memberId] {
			return nil
		}
		seen[memberId] = true
	}
	return &mailConfigRecord{address: address, mailboxRepoId: mailboxRepoId, alias: name.alias}
}

// Whether a later version may follow record: it keeps what no version changes, and a burned label stays burned.
func mailConfigChangeAllowed(record *mailConfigRecord, next *mailConfigRecord) bool {
	if record.mailboxRepoId != next.mailboxRepoId {
		return false
	}
	if record.burner != nil {
		if next.burner == nil || record.burner.GetCreated() != next.burner.GetCreated() ||
			!bytes.Equal(record.burner.GetEffectKey(), next.burner.GetEffectKey()) ||
			!mailBurnerRotationChangeAllowed(record.burner, next.burner) {
			return false
		}
		return record.burner.GetState() != protocol.MailBurnerState_MAIL_BURNER_BURNED ||
			next.burner.GetState() == protocol.MailBurnerState_MAIL_BURNER_BURNED
	}
	return next.address != nil && record.address.GetKind() == next.address.GetKind() &&
		bytes.Equal(record.address.GetCreator(), next.address.GetCreator()) &&
		bytes.Equal(record.address.GetEffectKey(), next.address.GetEffectKey())
}

// What a replay of one path found: evs's view of it, and the record a reader honors there.
type mailConfigReplay struct {
	// Whether the path ever stood, whether a file stands now, and its newest version, a removal's included.
	everStood   bool
	standing    bool
	headVersion uint64
	// The newest life, the one standing or the one the newest removal ended: its creating version, that version's
	// signer and content.
	lifeVersion  uint64
	lifeSignerId Id
	lifeContent  []byte
	// The honored record, nil for none.
	record *mailConfigRecord
}

// Whether the newest life was created by sidecarId under effectKey: what a creation's retry and a restart's Lookup
// look for. An empty key matches only content equal to want, a standing grant's creation having no key to tell it
// by.
func (self *mailConfigReplay) createdBy(sidecarId Id, effectKey []byte, want []byte, decode func(content []byte) *mailConfigRecord) bool {
	if !self.everStood || self.lifeSignerId != sidecarId || self.lifeContent == nil {
		return false
	}
	if len(effectKey) == 0 {
		return want != nil && bytes.Equal(self.lifeContent, want)
	}
	record := decode(self.lifeContent)
	if record == nil {
		return false
	}
	if record.burner != nil {
		return bytes.Equal(record.burner.GetEffectKey(), effectKey)
	}
	return bytes.Equal(record.address.GetEffectKey(), effectKey)
}

// Reads and judges each life of one path: see the file header. held is the record this reader honored there before,
// nil for none: where evs shows none of the life it came from, it stands against the oldest life shown, which must be
// allowed to change it.
func (self *MailConfig) replay(ctx context.Context, name *mailConfigName, held *mailConfigRecord) (*mailConfigReplay, error) {
	versions, err := self.store.Versions(ctx, name.path, max(self.settings.ReplayVersionMaxCount, 1))
	if errors.Is(err, ErrEvsPathAbsent) {
		return &mailConfigReplay{record: held}, nil
	}
	if err != nil {
		return nil, err
	}
	slices.Reverse(versions)
	replay := &mailConfigReplay{everStood: 0 < len(versions)}
	if len(versions) == 0 {
		replay.record = held
		return replay, nil
	}
	alarm := func(version *mailConfigVersion, reason MailConfigAlarmReason) {
		self.alarm(name.path, &MailConfigAlarm{Reason: reason, SidecarId: version.SignerSidecarId, Version: version.Version, Burner: name.burner})
	}
	mayChange := func(version *mailConfigVersion, record *mailConfigRecord) bool {
		return self.authority != nil && self.authority.ChangedRecord(version.SignerSidecarId, record.mailboxRepoId, version.AuthPosition)
	}
	mayEnd := func(signerSidecarId Id, record *mailConfigRecord) bool {
		return self.mayEndAdmin(name, signerSidecarId, record.creatorSidecarId)
	}
	read := func(version *mailConfigVersion) (*mailConfigRecord, []byte, error) {
		content, err := self.store.ReadVersion(ctx, name.path, version.Version, max(self.settings.RecordMaxByteCount, 1))
		if errors.Is(err, ErrMailStoreTooLarge) {
			return nil, nil, nil
		}
		if err != nil {
			return nil, nil, err
		}
		return self.decodeRecord(name, content), content, nil
	}

	// a life starts at the oldest version shown and at each creation after it; the newest life is the one standing,
	// or the one the newest removal ended
	starts := func(index int) bool {
		return index == 0 || versions[index].Created
	}
	newestLife := versions[0]
	for index, version := range versions {
		switch {
		case version.run != nil && version.run.created != nil:
			newestLife = version.run.created
		case version.run != nil && index == 0:
			newestLife = version.run.oldest
		case version.run == nil && starts(index) && !version.Removed:
			newestLife = version
		}
	}
	replay.headVersion = versions[len(versions)-1].Version
	replay.standing = !versions[len(versions)-1].Removed
	replay.lifeVersion = newestLife.Version
	replay.lifeSignerId = newestLife.SignerSidecarId

	// the record that stands as the replay goes, and whether the life being read is its own: none before the oldest
	// life shown, unless this reader honored a record from a life evs shows none of
	record := held
	for index, version := range versions {
		if held == nil {
			break
		}
		isShown := starts(index) && version.Version == held.createdVersion && version.SignerSidecarId == held.creatorSidecarId
		if run := version.run; run != nil {
			isShown = run.oldest.Version <= held.createdVersion && held.createdVersion <= version.Version && run.signerVersions[held.creatorSidecarId] != nil
		}
		if isShown {
			// the life this reader honored is shown: every life is judged again from the oldest
			record = nil
		}
	}
	lifeHonored := false
	for index, version := range versions {
		if run := version.run; run != nil {
			newest := slices.Collect(maps.Values(run.signerVersions))
			slices.SortFunc(newest, func(a *mailConfigVersion, b *mailConfigVersion) int { return cmp.Compare(a.Version, b.Version) })
			for _, written := range newest {
				if record == nil || mayChange(written, record) || mayEnd(written.SignerSidecarId, record) {
					return nil, fmt.Errorf("%w: a writer that may change the record", ErrMailConfigReplayBound)
				}
				alarm(written, MailConfigAlarmSigner)
			}
			if run.isRemoved {
				// the life read ended, and the record stands as it was
				lifeHonored = false
			}
			if !newestLife.Removed && (run.created == newestLife || run.oldest == newestLife) {
				if _, replay.lifeContent, err = read(newestLife); err != nil {
					return nil, err
				}
			}
			continue
		}
		if version.Removed {
			// a removal ends the life read; it ends the record only when that life is the record's own
			honored := lifeHonored
			lifeHonored = false
			switch {
			case record == nil:
			case mayEnd(version.SignerSidecarId, record):
				// whatever stood at the path when it was removed, one no reader honors too
				record = nil
			case !honored:
			case !mayChange(version, record):
				alarm(version, MailConfigAlarmSigner)
			case record.burner != nil:
				// an owner's removal of a label: burned for good, never reissued (§15.9)
				burned := proto.Clone(record.burner).(*protocol.MailBurner)
				burned.State = protocol.MailBurnerState_MAIL_BURNER_BURNED
				record = &mailConfigRecord{
					burner: burned, creatorSidecarId: record.creatorSidecarId, createdVersion: record.createdVersion,
					mailboxRepoId: record.mailboxRepoId, alias: record.alias, removedForever: true,
				}
			default:
				record = nil
			}
			continue
		}
		if starts(index) {
			// a life's creation: the life before it, if any, ended at a removal or is passed over
			lifeHonored = false
		}
		if version.Versioning != 0 {
			alarm(version, MailConfigAlarmVersioning)
			continue
		}
		if !starts(index) {
			if !lifeHonored {
				// a change to a life no reader honors
				continue
			}
			if !mayChange(version, record) {
				alarm(version, MailConfigAlarmSigner)
				continue
			}
		} else if version != newestLife && record != nil &&
			(record.removedForever || !mayChange(version, record) && !mayEnd(version.SignerSidecarId, record)) {
			// whatever it holds, it replaces no record
			alarm(version, MailConfigAlarmRecreated)
			continue
		}
		next, content, err := read(version)
		if err != nil {
			return nil, err
		}
		if starts(index) {
			if version == newestLife {
				replay.lifeContent = content
			}
			if next == nil {
				alarm(version, MailConfigAlarmInvalid)
				continue
			}
			if next.address != nil {
				if creatorId, _ := IdFromBytes(next.address.GetCreator()); creatorId != version.SignerSidecarId {
					alarm(version, MailConfigAlarmCreator)
					continue
				}
			}
			if record != nil && mayEnd(version.SignerSidecarId, record) {
				// somebody took the file: its creation again is the removal and the new address in one
				record = nil
			}
			if record != nil {
				// a life over a record the lives before it left standing, or one this reader holds from a life evs
				// no longer shows: only a device that may change that record replaces it, with what a later version
				// of it could hold, and a label kept forever or burned is never made again
				replaces := !record.removedForever && mayChange(version, record) &&
					record.mailboxRepoId == next.mailboxRepoId && (record.address != nil) == (next.address != nil)
				if replaces && record.burner != nil {
					replaces = record.burner.GetState() != protocol.MailBurnerState_MAIL_BURNER_BURNED
				}
				if !replaces {
					alarm(version, MailConfigAlarmRecreated)
					continue
				}
			}
			next.creatorSidecarId = version.SignerSidecarId
			next.createdVersion = version.Version
			record = next
			lifeHonored = true
			continue
		}
		if next == nil {
			alarm(version, MailConfigAlarmInvalid)
			continue
		}
		if !mailConfigChangeAllowed(record, next) {
			alarm(version, MailConfigAlarmChange)
			continue
		}
		next.creatorSidecarId = record.creatorSidecarId
		next.createdVersion = record.createdVersion
		record = next
	}
	if record != nil {
		kept := *record
		kept.lifeHonored = lifeHonored && replay.standing
		record = &kept
	}
	replay.record = record
	return replay, nil
}

// The table entry a replay comes to, nil where nothing is worth keeping: a path that does not stand and holds no
// record.
func mailConfigEntryOf(name *mailConfigName, replay *mailConfigReplay) *mailConfigEntry {
	if !replay.standing && replay.record == nil {
		return nil
	}
	return &mailConfigEntry{path: name.path, headVersion: replay.headVersion, standing: replay.standing, record: replay.record}
}

// Reads the repo and brings the table up to it: see the file header. One Sync runs at a time, and a second waits
// for the first. A read that fails fails the Sync, leaving the table as it was; a path that is read and does not open
// leaves its own entry as it was.
//
// One that passes while the follower has no subscription yet wakes it: on a device just admitted the follower's first
// Sync comes before the repo's key and waits out FollowRetryInterval, and callers read the table a Sync filled as it
// is, so without the wake they would miss for that long what other devices make.
func (self *MailConfig) Sync(ctx context.Context) error {
	if err := self.syncOnce(ctx); err != nil {
		return err
	}
	subscribed := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.subscribed
	}()
	if !subscribed {
		self.wakeFollower()
	}
	return nil
}

// Sync for the follower itself, which it does not wake.
func (self *MailConfig) syncOnce(ctx context.Context) error {
	select {
	case self.syncToken <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-self.syncToken }()
	defer self.syncEnds.Update(func(count uint64) uint64 { return count + 1 })
	begin := func() uint64 {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.syncBeginCount += 1
		return self.syncBeginCount
	}()

	zone, _, err := self.zone()
	if err != nil {
		return err
	}
	// copies, since a write of this device's own changes the tables while the Sync reads
	addressEntries, burnerEntries, syncedZone := func() (map[string]*mailConfigEntry, map[string]*mailConfigEntry, MailZone) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return maps.Clone(self.addressEntries), maps.Clone(self.burnerEntries), self.syncedZone
	}()
	if syncedZone != zone {
		// the network's label moved: no record read under the old spelling is this zone's
		addressEntries = map[string]*mailConfigEntry{}
	}
	if err := self.store.Refresh(ctx); err != nil {
		return err
	}
	nextAddressEntries, err := self.syncFamily(ctx, mailAddressFamily, addressEntries, func(name string) (*mailConfigName, bool) {
		return mailConfigAddressName(zone, name)
	})
	if err != nil {
		return err
	}
	nextBurnerEntries, err := self.syncFamily(ctx, mailBurnerFamily, burnerEntries, mailConfigBurnerName)
	if err != nil {
		return err
	}
	now := self.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	// a write of this device's own that landed while the Sync read is kept: its entry is at least as new
	keepNewer := func(next map[string]*mailConfigEntry, read map[string]*mailConfigEntry, current map[string]*mailConfigEntry) {
		for key, entry := range current {
			if read[key] != entry && (next[key] == nil || next[key].headVersion < entry.headVersion) {
				next[key] = entry
			}
		}
	}
	if syncedZone == zone {
		keepNewer(nextAddressEntries, addressEntries, self.addressEntries)
	}
	keepNewer(nextBurnerEntries, burnerEntries, self.burnerEntries)
	self.addressEntries = nextAddressEntries
	self.burnerEntries = nextBurnerEntries
	self.syncedZone = zone
	self.syncedTime = now
	self.syncedBegin = begin
	self.synced = true
	self.missErr = nil
	return nil
}

// One family's table brought up to the repo, from the entries held: each listed path whose head moved is replayed,
// then each held path that no longer stands.
func (self *MailConfig) syncFamily(ctx context.Context, family string, held map[string]*mailConfigEntry, nameOf func(name string) (*mailConfigName, bool)) (map[string]*mailConfigEntry, error) {
	next := map[string]*mailConfigEntry{}
	shards, err := self.store.List(ctx, family)
	if err != nil && !errors.Is(err, ErrEvsPathAbsent) {
		return nil, err
	}
	for _, shard := range shards {
		children, err := self.store.List(ctx, family+"/"+shard)
		if errors.Is(err, ErrEvsPathAbsent) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, child := range children {
			name, ok := nameOf(child)
			if !ok || name.path != family+"/"+shard+"/"+child {
				// no address or label of this zone, or one in another's shard: counted once, by its place alone
				self.alarm(family+"/"+shard+"/"+child, &MailConfigAlarm{Reason: MailConfigAlarmInvalid, Burner: family == mailBurnerFamily})
				continue
			}
			entry := held[name.key]
			_, headVersion, err := self.store.Read(ctx, name.path, max(self.settings.RecordMaxByteCount, 1))
			switch {
			case errors.Is(err, ErrEvsPathAbsent):
				// listed, then removed: read below as a path that no longer stands
				continue
			case errors.Is(err, ErrMailStoreTooLarge):
				headVersion = 0
			case mailStoreUnopened(err):
				next[name.key] = self.unopenedEntry(name, entry)
				continue
			case err != nil:
				return nil, err
			}
			if entry != nil && entry.standing && !entry.unopened && !entry.unfinished && headVersion != 0 && entry.headVersion == headVersion {
				next[name.key] = entry
				continue
			}
			replayed, err := self.replayEntry(ctx, name, entry)
			if mailStoreUnopened(err) {
				next[name.key] = self.unopenedEntry(name, entry)
				continue
			}
			if err != nil {
				return nil, err
			}
			if replayed != nil {
				next[name.key] = replayed
			}
		}
	}
	for key, entry := range held {
		if _, listed := next[key]; listed {
			continue
		}
		if entry.record == nil && !entry.unfinished {
			continue
		}
		if entry.record != nil && entry.record.removedForever {
			next[key] = entry
			continue
		}
		name, ok := nameOf(key)
		if !ok {
			continue
		}
		replayed, err := self.replayEntry(ctx, name, entry)
		if mailStoreUnopened(err) {
			next[key] = self.unopenedEntry(name, entry)
			continue
		}
		if err != nil {
			return nil, err
		}
		if replayed != nil {
			next[key] = replayed
		}
	}
	return next, nil
}

// The entry of a path with a version that does not open: held as it was, nil for a path this table never read, whose
// lookups then answer ErrMailConfigUnopened (pathUnopened).
func (self *MailConfig) unopenedEntry(name *mailConfigName, held *mailConfigEntry) *mailConfigEntry {
	self.alarm(name.path, &MailConfigAlarm{Reason: MailConfigAlarmInvalid, Burner: name.burner})
	entry := &mailConfigEntry{path: name.path}
	if held != nil {
		*entry = *held
	}
	entry.unopened = true
	return entry
}

// ErrMailConfigUnopened where the newest versions of name's path do not open, so that a record which is not known to
// take mail is not known to be gone either. Nil for a nil name.
func (self *MailConfig) pathUnopened(name *mailConfigName) error {
	if name == nil {
		return nil
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if entry := self.entriesWithLock(name)[name.key]; entry != nil && entry.unopened {
		return ErrMailConfigUnopened
	}
	return nil
}

// One path replayed into its table entry, nil for none; a path past the replay bound is kept as unreadable, so it
// is unknown and not read again until it moves, and one with versions left to walk so the next Sync goes on.
func (self *MailConfig) replayEntry(ctx context.Context, name *mailConfigName, entry *mailConfigEntry) (*mailConfigEntry, error) {
	held := entry.honored()
	replay, err := self.replay(ctx, name, held)
	unfinished := errors.Is(err, ErrMailConfigReplayUnfinished)
	if unfinished || errors.Is(err, ErrMailConfigReplayBound) {
		_, headVersion, readErr := self.store.Read(ctx, name.path, max(self.settings.RecordMaxByteCount, 1))
		if readErr != nil && !errors.Is(readErr, ErrMailStoreTooLarge) && !errors.Is(readErr, ErrEvsPathAbsent) {
			return nil, readErr
		}
		unread := &mailConfigEntry{path: name.path, headVersion: headVersion, standing: readErr == nil, unreadable: true, unfinished: unfinished}
		if unfinished {
			unread.recordBefore = held
			if entry == nil || !entry.unfinished {
				self.log.Infof("[mail] a mailcfg record has more versions than one read walks: it is unknown until they are read")
			}
		}
		return unread, nil
	}
	if err != nil {
		return nil, err
	}
	return mailConfigEntryOf(name, replay), nil
}

// Replays one path now and puts what it finds in the table: what a write of this device's does after it lands.
func (self *MailConfig) refresh(ctx context.Context, name *mailConfigName) (*mailConfigReplay, error) {
	held := func() *mailConfigRecord {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.entriesWithLock(name)[name.key].honored()
	}()
	replay, err := self.replay(ctx, name, held)
	if err != nil {
		return nil, err
	}
	entry := mailConfigEntryOf(name, replay)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	entries := self.entriesWithLock(name)
	if entry == nil {
		delete(entries, name.key)
	} else if current := entries[name.key]; current == nil || current.headVersion <= entry.headVersion {
		entries[name.key] = entry
	}
	return replay, nil
}

// The table name's family lives in.
func (self *MailConfig) entriesWithLock(name *mailConfigName) map[string]*mailConfigEntry {
	if name.burner {
		return self.burnerEntries
	}
	return self.addressEntries
}

// The table name a recipient's mail is looked up by, false for one that is no recipient of this mailcfg: another
// root, network or scope, or a label the network no longer holds. A reverse alias is looked up by its burner's label,
// and a custom domain's bounce by its address, in a network's own mailcfg alone.
func (self *MailConfig) recipientName(recipient MailRecipient) (*mailConfigName, bool) {
	zone, row, err := self.zone()
	if err != nil || recipient.Zone.Root != zone.Root {
		return nil, false
	}
	if recipient.CustomDomain != "" {
		if recipient.Kind != MailAddressKindBounce || zone.Scope != "" {
			return nil, false
		}
		return mailConfigAddressName(zone, recipient.Address())
	}
	if recipient.Zone.Scope != zone.Scope || !recipient.Zone.OfNetwork(row) {
		return nil, false
	}
	spelled := recipient
	spelled.Zone = zone
	switch recipient.Kind {
	case MailAddressKindAdmin:
		spelled.LocalPart = mailAdminLocalParts[0]
		return mailConfigAddressName(zone, spelled.Address())
	case MailAddressKindName, MailAddressKindBounce:
		return mailConfigAddressName(zone, spelled.Address())
	case MailAddressKindBurner, MailAddressKindReverseAlias:
		// a reverse alias reaches its burner's mailbox while the burner is live: ra/ is the mailbox's, so its reader
		// finds the alias's record (§15.10, MAIL-M9-04)
		return mailConfigBurnerName(recipient.BurnerLabel)
	}
	return nil, false
}

// The record the table holds for name, nil for none.
func (self *MailConfig) heldRecord(name *mailConfigName) (*mailConfigRecord, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	entry := self.entriesWithLock(name)[name.key]
	if entry == nil || entry.unreadable {
		return nil, self.synced
	}
	return entry.record, self.synced
}

// ErrMailConfigReplayUnfinished while name's record is not read to its first version, nil otherwise.
func (self *MailConfig) unfinished(name *mailConfigName) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if name == nil {
		return nil
	}
	if entry := self.entriesWithLock(name)[name.key]; entry != nil && entry.unfinished {
		return ErrMailConfigReplayUnfinished
	}
	return nil
}

// Why name's record is not known, where it does not open (pathUnopened) or is not read to its first version yet
// (unfinished): a lookup that finds nothing then says nothing of the recipient.
func (self *MailConfig) pathUnread(name *mailConfigName) error {
	if err := self.pathUnopened(name); err != nil {
		return err
	}
	return self.unfinished(name)
}

// What a held record answers a lookup with at now: known while policy grants its creator the alias's listen and,
// for a burner, while its label is live.
func (self *MailConfig) lookupOf(name *mailConfigName, record *mailConfigRecord) *MailAddressLookup {
	unknown := &MailAddressLookup{}
	if record == nil || !self.honors(record.creatorSidecarId, record.alias, record.mailboxRepoId, self.clock.Now()) {
		return unknown
	}
	if record.burner != nil {
		if record.burner.GetState() != protocol.MailBurnerState_MAIL_BURNER_LIVE || mailBurnerEnded(record.burner, self.clock.Now()) {
			// a rotated label past its end answers as a burned one before any device burns it (§15.9's Rotation)
			return unknown
		}
		return &MailAddressLookup{
			Known: true, Kind: protocol.MailAddressKind_MAIL_ADDRESS_BURNER, BurnerLabel: name.key,
			MailboxRepoId: record.mailboxRepoId, CreatorSidecarId: record.creatorSidecarId, Replying: record.burner.GetReplying(),
		}
	}
	lookup := &MailAddressLookup{
		Known: true, Kind: record.address.GetKind(), Address: name.key,
		MailboxRepoId: record.mailboxRepoId, CreatorSidecarId: record.creatorSidecarId,
	}
	for _, member := range record.address.GetMembers() {
		memberId, _ := IdFromBytes(member)
		lookup.MemberIds = append(lookup.MemberIds, memberId)
	}
	return lookup
}

// The mailbox a recipient's mail goes to as the table stands, zero for none.
func (self *MailConfig) heldMailbox(recipient MailRecipient) Id {
	name, ok := self.recipientName(recipient)
	if !ok {
		return Id{}
	}
	record, _ := self.heldRecord(name)
	return self.lookupOf(name, record).MailboxRepoId
}

// Where a recipient's mail goes (§15.8): Known with the mailbox's repo, or unknown, which burned and paused labels,
// records policy no longer grants, and recipients of another zone all are. A miss asks for one more Sync when the
// last is older than MissRefreshInterval; an error is that Sync's, ErrMailConfigNotSynced before the first,
// ErrMailConfigReplayUnfinished for a record not read to its first version yet, or ErrMailConfigUnopened for one that
// does not open, and a receiver answers it as a temporary failure.
func (self *MailConfig) Resolve(ctx context.Context, recipient MailRecipient) (*MailAddressLookup, error) {
	name, ok := self.recipientName(recipient)
	record, synced := (*mailConfigRecord)(nil), false
	if ok {
		record, synced = self.heldRecord(name)
	} else {
		synced = func() bool {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			return self.synced
		}()
	}
	lookup := &MailAddressLookup{}
	if record != nil {
		lookup = self.lookupOf(name, record)
	}
	if lookup.Known || !ok && synced {
		return lookup, nil
	}
	// one Sync for the misses of an interval: the rest take the table as it is, and that Sync's error while it failed
	wait, missErr := self.takeMissSync()
	if 0 < wait {
		if missErr == nil {
			missErr = self.pathUnread(name)
		}
		return lookup, missErr
	}
	if err := self.syncMiss(ctx, synced); err != nil {
		return lookup, err
	}
	if name, ok = self.recipientName(recipient); !ok {
		return lookup, nil
	}
	record, _ = self.heldRecord(name)
	if lookup = self.lookupOf(name, record); lookup.Known {
		return lookup, nil
	}
	return lookup, self.pathUnread(name)
}

// The interval's one Sync for a miss: 0 for the caller that takes it, which then calls syncMiss, else how long until
// the next is due, with the last one's error while it failed.
func (self *MailConfig) takeMissSync() (time.Duration, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	now := self.clock.Now()
	last := self.syncedTime
	if last.Before(self.missTime) {
		last = self.missTime
	}
	if self.synced || !self.missTime.IsZero() {
		if wait := self.settings.MissRefreshInterval - now.Sub(last); 0 < self.settings.MissRefreshInterval && 0 < wait {
			return wait, self.missErr
		}
	}
	self.missTime = now
	return 0, nil
}

// The Sync takeMissSync gave the caller, its error kept for the interval's other misses.
func (self *MailConfig) syncMiss(ctx context.Context, synced bool) error {
	err := self.Sync(ctx)
	if err == nil {
		return nil
	}
	if !synced {
		err = fmt.Errorf("%w: %w", ErrMailConfigNotSynced, err)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.missErr = err
	return err
}

// How many Syncs have begun: what a caller notes at an event, so that resolveSince's miss is read after it.
func (self *MailConfig) syncCount() uint64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.syncBeginCount
}

// Resolve for an answer that lasts, as a receiver's 550 does: a recipient that is not known is unknown only by a Sync
// begun after syncCount was noted, or by a record that says it is gone for good. A miss still starts at most one Sync
// each MissRefreshInterval, whoever asks: the others wait for the next that is due, so a table read before a name was
// made never refuses it. An error, that Sync's or ctx's, answers nothing about the recipient.
func (self *MailConfig) resolveSince(ctx context.Context, recipient MailRecipient, syncCount uint64) (*MailAddressLookup, error) {
	for {
		_, syncEnd := self.syncEnds.Get()
		// read before the record, which is then at least as fresh
		syncedBegin, synced := func() (uint64, bool) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			return self.syncedBegin, self.synced
		}()
		lookup := &MailAddressLookup{}
		name, ok := self.recipientName(recipient)
		if ok {
			if record, _ := self.heldRecord(name); record != nil {
				lookup = self.lookupOf(name, record)
				if lookup.Known || record.burnedForGood(self.clock.Now()) {
					return lookup, nil
				}
			}
		} else if synced {
			// the network's row, which no Sync reads, says it is no recipient of this mailcfg
			return lookup, nil
		}
		if syncCount < syncedBegin {
			return lookup, self.pathUnread(name)
		}
		wait, missErr := self.takeMissSync()
		if 0 < wait {
			if missErr != nil {
				return lookup, missErr
			}
			select {
			case <-ctx.Done():
				return lookup, ctx.Err()
			case <-syncEnd:
			case <-self.clock.After(wait):
			}
			continue
		}
		if err := self.syncMiss(ctx, synced); err != nil {
			return lookup, err
		}
	}
}

// Every address record a reader honors, by address, each Known only while policy grants its creator: what
// mail_aliases and `ur id ls` list. ErrMailConfigNotSynced before the first Sync.
func (self *MailConfig) Addresses() ([]*MailAddressLookup, error) {
	names, records, err := self.snapshot(false)
	if err != nil {
		return nil, err
	}
	lookups := make([]*MailAddressLookup, 0, len(names))
	for index, name := range names {
		lookup := self.lookupOf(name, records[index])
		if !lookup.Known {
			// listed all the same, as a record policy does not grant
			lookup = &MailAddressLookup{
				Kind: records[index].address.GetKind(), Address: name.key,
				MailboxRepoId: records[index].mailboxRepoId, CreatorSidecarId: records[index].creatorSidecarId,
			}
		}
		lookups = append(lookups, lookup)
	}
	return lookups, nil
}

// Every inbox marked at repo creation or named in a verified address record, including withdrawn aliases.
func (self *MailConfig) groupInboxes(repos []*protocol.AclRepo) (map[Id]bool, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.synced {
		return nil, ErrMailConfigNotSynced
	}
	groups := map[Id]bool{}
	for _, repo := range repos {
		if AclRepoIsInbox(repo) {
			id, err := IdFromBytes(repo.GetRepoId())
			if err != nil {
				return nil, ErrMailConfigNotSynced
			}
			groups[id] = true
		}
	}
	for _, entry := range self.addressEntries {
		if entry.unreadable || entry.unopened || entry.standing && entry.record == nil {
			return nil, ErrMailConfigNotSynced
		}
		if record := entry.record; record != nil && record.address.GetKind() == protocol.MailAddressKind_MAIL_ADDRESS_GROUP {
			groups[record.mailboxRepoId] = true
		}
	}
	return groups, nil
}

// Every burner label a reader honors, by label, burned and paused ones included, since a label is kept forever:
// what a label drawer skips and the burner limits count. ErrMailConfigNotSynced before the first Sync.
func (self *MailConfig) Burners() ([]*MailBurnerInfo, error) {
	names, records, err := self.snapshot(true)
	if err != nil {
		return nil, err
	}
	now := self.clock.Now()
	burners := make([]*MailBurnerInfo, 0, len(names))
	for index, name := range names {
		record := records[index]
		burners = append(burners, self.burnerInfo(name.key, record, now))
	}
	return burners, nil
}

// One family's honored records, sorted by key.
func (self *MailConfig) snapshot(burner bool) ([]*mailConfigName, []*mailConfigRecord, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.synced {
		return nil, nil, ErrMailConfigNotSynced
	}
	entries := self.addressEntries
	if burner {
		entries = self.burnerEntries
	}
	keys := make([]string, 0, len(entries))
	for key, entry := range entries {
		if entry.record != nil && !entry.unreadable {
			keys = append(keys, key)
		}
	}
	slices.Sort(keys)
	names := make([]*mailConfigName, 0, len(keys))
	records := make([]*mailConfigRecord, 0, len(keys))
	for _, key := range keys {
		entry := entries[key]
		names = append(names, &mailConfigName{burner: burner, key: key, alias: entry.record.alias, path: entry.path})
		records = append(records, entry.record)
	}
	return names, records, nil
}
