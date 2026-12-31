//go:build !sidecar_http && !ios_extension

// What picked files hold against what is here (storage_bring_back.go), one line for a person each:
//
//	files     a repo that people keep files in, and an agent's: what is missing comes into a repo of its own, called by the
//	          day the files are from, which only this device's person can read until they share it
//	git       a repo with git's history comes whole into one of its own, on a computer
//	mail      into the person's one mailbox (storage_back_mail.go)
//	shown     the record of sessions, secrets, addresses, rules and a group's mail are compared and can't be chosen: they say
//	          who may do what, or prove what was done, and an old copy of them beside the one in force would say it again
//	erased    a line apart, which nobody chose for the person. A repo that was deleted here is one as a whole
//	readers   a new repo is readable by those the network's rules let read any repo. Where one of them couldn't read the files
//	          where they come from, the line can't be chosen: bringing back never shows anything to anybody new

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strconv"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// This device has no client of the storage in use right now.
var errStorageBackAway = errors.New("storage: the storage in use isn't open")

const (
	// how long an act that isn't made again by itself waits for the storage in use, and how often it looks: this device's own
	// opens some moments after its app
	storageBackOpenWait     = 30 * time.Second
	storageBackOpenInterval = 250 * time.Millisecond
)

// A comparison of one picked export or takeout.
type storageBackCompare struct {
	sidecar *Sidecar
	record  *storageBackRecord
	// nil for a takeout
	source *storageBackSource
	client *EvsClient
	// the log and the names of today
	own *ConfigState
	// today's log didn't go on from the source's (storageBackLogsApart)
	apart     bool
	names     map[Id]string
	sidecarId Id
	// this device can give a repo its name, without which nobody would know what came
	canName bool
	// the person's mailbox, nil until asked for
	mailbox *storageBackMailbox
}

// Gathers what a comparison needs: the evs client, this device's verified state and the names of the repos that stand, else the
// storage counts as away.
func (self *Sidecar) newStorageBackCompare(ctx context.Context, record *storageBackRecord, source *storageBackSource) (*storageBackCompare, error) {
	client, identity := self.EvsClient(), self.currentIdentity()
	own, err := self.verifiedConfigState()
	if err != nil {
		return nil, errors.Join(errStorageBackAway, err)
	}
	if client == nil || identity == nil {
		return nil, errStorageBackAway
	}
	names, err := self.readStandingRepoNames(ctx)
	if err != nil {
		return nil, errors.Join(errStorageBackAway, err)
	}
	compare := &storageBackCompare{
		sidecar: self, record: record, client: client, own: own, names: names, sidecarId: identity.SidecarId,
		canName: configServiceSettingsSigner(own, identity.SidecarId) == nil,
	}
	compare.setSource(source)
	return compare, nil
}

// newStorageBackCompare, once the storage in use is open.
func (self *Sidecar) awaitStorageBackCompare(ctx context.Context, record *storageBackRecord, source *storageBackSource) (*storageBackCompare, error) {
	for waited := time.Duration(0); ; waited += storageBackOpenInterval {
		compare, err := self.newStorageBackCompare(ctx, record, source)
		if !errors.Is(err, errStorageBackAway) || storageBackOpenWait <= waited {
			return compare, err
		}
		if err := self.sleepStorageBack(ctx, storageBackOpenInterval); err != nil {
			return nil, err
		}
	}
}

// Compares with source from here on, nil for none. Nothing else sets it: how its log stands to today's goes with it.
func (self *storageBackCompare) setSource(source *storageBackSource) {
	self.source, self.apart = source, source != nil && storageBackLogsApart(source.state, self.own, self.record.Copy)
}

// Who else could read what comes from fromId in from into a repo of its own (storageBackReaders).
func (self *storageBackCompare) readers(from *ConfigState, fromId Id) ([]Id, error) {
	return storageBackReaders(from, fromId, self.own, self.apart, self.sidecarId, self.sidecar.clock.Now())
}

// A line for an export's repo, nothing said of it yet.
func (self *storageBackCompare) part(repoId Id, kind protocol.RepoKind) *storageBackPart {
	name := self.source.names[repoId]
	if name == "" {
		name = self.names[repoId]
	}
	broughtKind := storageBroughtKind(kind)
	if name == "" && broughtKind == StorageBroughtRepositories {
		// as an unnamed repo is called everywhere
		name = repoId.String()[:8]
	}
	return &storageBackPart{
		StorageBringBackPart: StorageBringBackPart{Key: repoId.String(), Kind: broughtKind, Name: name},
		SourceId:             &repoId, RepoKind: kind,
	}
}

// Whether a repo here is called name.
func (self *storageBackCompare) taken(name string) bool {
	for _, held := range self.names {
		if held == name {
			return true
		}
	}
	return false
}

// What a repo that comes whole is called where its name is taken, "" where it isn't.
func (self *storageBackCompare) takenName(name string) string {
	if !self.taken(name) {
		return ""
	}
	return storageMigrateKeptName(name, self.record.label())
}

// What the repo that part's files come into is called: its own name where that is free and nothing of it is here, else by the
// day of the picked files.
func (self *storageBackCompare) madeName(part *storageBackPart, isGone bool) string {
	if isGone && !self.taken(part.Name) {
		return part.Name
	}
	label := self.record.label()
	name := storageMigrateKeptName(part.Name, label)
	for number := 2; self.taken(name); number += 1 {
		name = storageMigrateKeptName(part.Name, label+" "+strconv.Itoa(number))
	}
	return name
}

// The repo that an earlier bringing of the same files made, nil where none stands.
func (self *storageBackCompare) made(part *storageBackPart) *EvsRepo {
	repoId, held := self.record.Made[self.record.madeKey(part)]
	if row := self.own.Repo(repoId); !held || row == nil || !aclRepoRowStands(row) || self.names[repoId] == "" {
		return nil
	}
	return self.client.Repo(repoId)
}

// Whether this device may read the repo now.
func (self *storageBackCompare) reads(repoId Id) (bool, error) {
	acl, err := self.own.Acl()
	if err != nil {
		return false, err
	}
	return acl.EvsAccess(AclSidecarSubject(self.sidecarId), repoId, AclTokenAudienceEvs, self.sidecar.clock.Now()).Rights.Has(AclEvsRead), nil
}

// The lines of one repo of an export of this storage, or of one that the storage in use knows by its id.
func (self *storageBackCompare) repo(ctx context.Context, repoId Id) ([]*storageBackPart, error) {
	row := self.source.state.Repo(repoId)
	if row == nil || !aclRepoRowStands(row) || storageBroughtKind(row.GetKind()) == "" {
		return nil, nil
	}
	part := self.part(repoId, row.GetKind())
	closed := func(stayed string) ([]*storageBackPart, error) {
		part.State, part.CanChoose, part.Stayed = StorageBringBackClosed, false, stayed
		return []*storageBackPart{part}, nil
	}
	held := self.own.Repo(repoId)
	stands := held != nil && aclRepoRowStands(held)
	if stands {
		if reads, err := self.reads(repoId); err != nil {
			return nil, err
		} else if !reads {
			return closed(StorageStaysOtherMember)
		}
	}
	refs, err := storageBackRefs(ctx, self.source.repo(repoId))
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		// another member's, or one whose keys this device never had
		self.sidecar.log.Infof("[storage]a repo of a picked export does not open: %s", err)
		return closed("")
	}
	var present *EvsRepo
	if stands {
		present = self.client.Repo(repoId)
	}
	isInbox := row.GetInbox() != protocol.RepoInbox_REPO_INBOX_NONE
	switch kind := row.GetKind(); {
	case kind == protocol.RepoKind_REPO_KIND_MAILBOX:
		return self.mailParts(ctx, part, held != nil && !stands)
	case isInbox, kind != protocol.RepoKind_REPO_KIND_GENERAL && kind != protocol.RepoKind_REPO_KIND_UNSPECIFIED && kind != protocol.RepoKind_REPO_KIND_AGENT:
		if isInbox {
			part.Kind = StorageBroughtMail
		}
		if len(refs) == 0 {
			return nil, nil
		}
		part.AllCount = int64(len(refs))
		if part.State, err = self.heads(ctx, refs, present, held); err != nil {
			return nil, err
		}
		if part.State != StorageBringBackSame {
			part.Stayed = StorageStaysRules
		}
		return []*storageBackPart{part}, nil
	case len(refs) == 0:
		return nil, nil
	case storageBackRefsGit(refs):
		return self.gitPart(ctx, part, refs, present, held)
	}
	readerIds, err := self.readers(self.source.state, repoId)
	if err != nil {
		return nil, err
	}
	against := &storageBackAgainst{present: present, made: self.made(part), erased: held != nil && !stands}
	parts, err := self.fileParts(ctx, part, &storageBackRepoTree{repo: self.source.repo(repoId), refs: refs}, against, len(readerIds) != 0)
	if err != nil && ctx.Err() == nil && !StoreUnanswered(err) && storageBackShut(err) {
		return closed("")
	}
	return parts, err
}

// Whether err says that content can't be opened with any key there is.
func storageBackShut(err error) bool {
	return errors.Is(err, ErrGkmKeyMissing) || errors.Is(err, ErrGkmUnavailable) || mailMergeGone(err) ||
		IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
}

// How refs stand against the same repo here, by their heads alone.
func (self *storageBackCompare) heads(ctx context.Context, refs []*storageBackRef, present *EvsRepo, held *protocol.AclRepo) (string, error) {
	if present == nil {
		if held != nil {
			return StorageBringBackErased, nil
		}
		return StorageBringBackMissing, nil
	}
	listing, err := present.ListRefs(ctx, nil)
	if err != nil {
		return "", err
	}
	for _, ref := range refs {
		if !slices.ContainsFunc(listing.Refs, func(head *protocol.EvsHeadSummary) bool {
			return bytes.Equal(head.GetRefId(), ref.refId.Bytes()) && !head.GetDeleted() && head.GetVersion() == ref.version && bytes.Equal(head.GetChain(), ref.chain)
		}) {
			return StorageBringBackDiffers, nil
		}
	}
	return StorageBringBackSame, nil
}

// Says of part whether it can be chosen, and chooses it unless it was erased.
func (self *storageBackCompare) offer(part *storageBackPart, isReadByOthers bool) {
	needsRepo := part.Way == storageBackWayFiles || part.Way == storageBackWayGit
	switch {
	case part.State == StorageBringBackSame || part.State == StorageBringBackClosed:
	case needsRepo && isReadByOthers:
		part.Stayed = StorageStaysNewReaders
	case needsRepo && !self.canName:
		part.Stayed = StorageStaysRules
	case part.Way == storageBackWayGit && !self.sidecar.storageBackGit():
		part.Stayed, part.As = StorageStaysGit, ""
		if self.record.SourceKind == StorageBringBackTakeout {
			part.Stayed = StorageStaysGitFile
		}
	default:
		part.CanChoose, part.Chosen = true, !part.Erased
	}
}

// The lines of files: those that are missing, and those that were erased.
func (self *storageBackCompare) fileParts(ctx context.Context, part *storageBackPart, tree storageBackTree, against *storageBackAgainst, isReadByOthers bool) ([]*storageBackPart, error) {
	count, err := against.count(ctx, tree)
	if err != nil || count.all == 0 {
		return nil, err
	}
	part.Way = storageBackWayFiles
	return self.countedParts(part, count, against.present == nil && against.made == nil, isReadByOthers), nil
}

// The lines that a count makes of part.
func (self *storageBackCompare) countedParts(part *storageBackPart, count *storageBackCount, isGone bool, isReadByOthers bool) []*storageBackPart {
	part.AllCount = count.all
	parts := []*storageBackPart{}
	if count.missing != 0 || count.erased == 0 {
		missing := *part
		missing.Count, missing.ByteCount, missing.State = count.missing, count.missingBytes, StorageBringBackDiffers
		switch {
		case count.missing == 0:
			missing.State = StorageBringBackSame
		case isGone:
			missing.State = StorageBringBackMissing
		}
		parts = append(parts, &missing)
	}
	if count.erased != 0 {
		erased := *part
		erased.Key, erased.Erased, erased.State = part.Key+"/erased", true, StorageBringBackErased
		erased.Count, erased.ByteCount = count.erased, count.erasedByteCount
		parts = append(parts, &erased)
	}
	for _, counted := range parts {
		if counted.Way == storageBackWayFiles && counted.State != StorageBringBackSame {
			if name := self.madeName(counted, isGone); name != counted.Name {
				counted.As = name
			}
			if repoId, held := self.record.Made[self.record.madeKey(counted)]; held && self.names[repoId] != "" {
				// it goes on where it began
				counted.As = self.names[repoId]
			}
		}
		self.offer(counted, isReadByOthers)
	}
	return parts
}

// The line of a git repo. Its history that is here at the same place is the same, and one that went on since, or was moved,
// comes whole or not at all, so nothing is chosen for the person but one of which a branch is gone.
func (self *storageBackCompare) gitPart(ctx context.Context, part *storageBackPart, refs []*storageBackRef, present *EvsRepo, held *protocol.AclRepo) ([]*storageBackPart, error) {
	part.Way, part.AllCount, part.Count = storageBackWayGit, int64(len(refs)), int64(len(refs))
	state, err := self.heads(ctx, refs, present, held)
	if err != nil {
		return nil, err
	}
	if made := self.made(part); made != nil && state != StorageBringBackSame {
		// it came before: whole, or cut, in which case its import goes on
		madeRefs, err := storageBackRefs(ctx, made)
		if err != nil {
			return nil, err
		}
		if !slices.ContainsFunc(refs, func(ref *storageBackRef) bool {
			return !slices.ContainsFunc(madeRefs, func(madeRef *storageBackRef) bool { return bytes.Equal(madeRef.name, ref.name) })
		}) {
			state = StorageBringBackSame
		}
	}
	part.State, part.Erased = state, state == StorageBringBackErased
	if state == StorageBringBackSame {
		part.Count = 0
		return []*storageBackPart{part}, nil
	}
	status, err := self.source.repo(*part.SourceId).StorageStatus(ctx, nil)
	if err == nil {
		part.ByteCount = int64(status.VersionlessByteCount + status.UnnamedByteCount)
		for _, statusPath := range status.Paths {
			part.ByteCount += int64(statusPath.ByteCount)
		}
	} else if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if name := self.madeName(part, present == nil); name != part.Name {
		part.As = name
	}
	if repoId, held := self.record.Made[self.record.madeKey(part)]; held && self.names[repoId] != "" {
		part.As = self.names[repoId]
	}
	readerIds, err := self.readers(self.source.state, *part.SourceId)
	if err != nil {
		return nil, err
	}
	self.offer(part, len(readerIds) != 0)
	if present != nil && part.Chosen {
		listing, err := present.ListRefs(ctx, nil)
		if err != nil {
			return nil, err
		}
		part.Chosen = slices.ContainsFunc(refs, func(ref *storageBackRef) bool {
			return !slices.ContainsFunc(listing.Refs, func(head *protocol.EvsHeadSummary) bool {
				return bytes.Equal(head.GetRefId(), ref.refId.Bytes()) && !head.GetDeleted()
			})
		})
	}
	return []*storageBackPart{part}, nil
}

// Whether git's history can come in on this device: on none yet (storage_migrate_merge_git.go's header).
func (self *Sidecar) storageBackGit() bool {
	client := self.EvsClient()
	return client != nil && storageMergeGitCheck(self.storageBackMergeArgs(nil, client.Repo(Id{}), "")) == nil
}

// The lines of the person's own mailbox.
func (self *storageBackCompare) mailParts(ctx context.Context, part *storageBackPart, isErased bool) ([]*storageBackPart, error) {
	mailbox, err := self.openMailbox(ctx)
	if err != nil {
		return nil, err
	}
	if mailbox == nil || mailbox.repo.RepoId() != *part.SourceId && !isErased {
		part.State, part.Stayed = StorageBringBackClosed, StorageStaysOtherMember
		return []*storageBackPart{part}, nil
	}
	count, err := mailbox.count(ctx, newStorageBackMailSource(self.source.repo(*part.SourceId)))
	if err != nil {
		if ctx.Err() == nil && storageBackShut(err) {
			part.State = StorageBringBackClosed
			return []*storageBackPart{part}, nil
		}
		return nil, err
	}
	if count.all == 0 && count.erased == 0 {
		return nil, nil
	}
	part.Way = storageBackWayMail
	return self.countedParts(part, count, false, false), nil
}

// The person's mailbox, opened once. It is nil with no error where there is none or the rules keep it closed.
func (self *storageBackCompare) openMailbox(ctx context.Context) (*storageBackMailbox, error) {
	if self.mailbox != nil {
		return self.mailbox, nil
	}
	mailbox, err := self.sidecar.openStorageBackMailbox(ctx)
	if errors.Is(err, ErrMailNoMailbox) || errors.Is(err, ErrMailUnbound) || errors.Is(err, ErrStorageMergeRefused) {
		return nil, nil
	}
	self.mailbox = mailbox
	return mailbox, err
}

// The lines of a takeout.
func (self *storageBackCompare) takeout(ctx context.Context, takeout *storageBackTakeout) ([]*storageBackPart, error) {
	parts := []*storageBackPart{}
	for _, part := range takeout.parts() {
		var counted []*storageBackPart
		var err error
		switch part.Way {
		case storageBackWayFiles:
			counted, err = self.takeoutFiles(ctx, takeout, part)
		case storageBackWayGit:
			counted, err = self.takeoutBundle(takeout, part)
		case storageBackWayMail:
			counted, err = self.takeoutMail(ctx, takeout, part)
		case storageBackWayLogins:
			counted, err = self.takeoutLogins(ctx, takeout, part)
		}
		if err != nil {
			return nil, err
		}
		parts = append(parts, counted...)
	}
	return parts, nil
}

// What a takeout's files are held against, and who else could read them in a repo of their own.
func (self *storageBackCompare) takeoutAgainst(part *storageBackPart) (*storageBackAgainst, bool, error) {
	against := &storageBackAgainst{made: self.made(part)}
	var from *ConfigState
	presentId := Id{}
	if part.Kind == StorageBroughtRepositories {
		if repoId, refName := self.sidecar.storageBackNamed(part.Name); repoId != nil {
			if reads, err := self.reads(*repoId); err != nil {
				return nil, false, err
			} else if reads {
				against.present, against.presentRef = self.client.Repo(*repoId), refName
				from, presentId = self.own, *repoId
			}
		}
	}
	readerIds, err := self.readers(from, presentId)
	return against, len(readerIds) != 0, err
}

// What the files of one repo in a takeout hold that the repo here doesn't.
func (self *storageBackCompare) takeoutFiles(ctx context.Context, takeout *storageBackTakeout, part *storageBackPart) ([]*storageBackPart, error) {
	against, isReadByOthers, err := self.takeoutAgainst(part)
	if err != nil {
		return nil, err
	}
	return self.fileParts(ctx, part, &storageBackFolderTree{takeout: takeout, folder: part.Folder}, against, isReadByOthers)
}

// A bundle isn't opened before it is brought: whether its history is here can't be said, so nobody chose it for the person
// where a repo of its name is.
func (self *storageBackCompare) takeoutBundle(takeout *storageBackTakeout, part *storageBackPart) ([]*storageBackPart, error) {
	against, isReadByOthers, err := self.takeoutAgainst(part)
	if err != nil {
		return nil, err
	}
	part.Count, part.AllCount, part.ByteCount = 1, 1, takeout.sizes[part.Folder]
	for _, name := range takeout.lfsObjects(part.Folder) {
		part.ByteCount += takeout.sizes[name]
	}
	if against.present != nil {
		part.State = StorageBringBackDiffers
	}
	if name := self.madeName(part, against.present == nil); name != part.Name {
		part.As = name
	}
	self.offer(part, isReadByOthers)
	part.Chosen = part.Chosen && against.present == nil
	return []*storageBackPart{part}, nil
}

// What a takeout's mail holds that the mailbox here doesn't.
func (self *storageBackCompare) takeoutMail(ctx context.Context, takeout *storageBackTakeout, part *storageBackPart) ([]*storageBackPart, error) {
	messages, unknown, err := storageBackMessages(ctx, takeout.files, part.Folder, takeout.sizes)
	if err != nil {
		return nil, err
	}
	takeout.unknown += unknown
	if len(messages) == 0 {
		return nil, nil
	}
	mailbox, err := self.openMailbox(ctx)
	if err != nil {
		return nil, err
	}
	if mailbox == nil {
		part.State, part.Stayed, part.AllCount = StorageBringBackClosed, StorageStaysRules, int64(len(messages))
		return []*storageBackPart{part}, nil
	}
	count := &storageBackCount{}
	if err := mailbox.eachMessage(ctx, messages, func(message *storageBackMessage, state storageBackFileState) error {
		count.add(&storageBackFile{byteCount: message.byteCount}, state)
		return nil
	}); err != nil {
		return nil, err
	}
	return self.countedParts(part, count, false, false), nil
}

// What a takeout's saved logins hold that the vault here doesn't.
func (self *storageBackCompare) takeoutLogins(ctx context.Context, takeout *storageBackTakeout, part *storageBackPart) ([]*storageBackPart, error) {
	logins, err := storageBackLogins(takeout.files, part.Folder)
	if err != nil || len(logins) == 0 {
		return nil, err
	}
	part.AllCount = int64(len(logins))
	mailbox, err := self.openMailbox(ctx)
	if err != nil {
		return nil, err
	}
	if mailbox == nil {
		part.State, part.Stayed = StorageBringBackClosed, StorageStaysRules
		return []*storageBackPart{part}, nil
	}
	missing, err := self.sidecar.storageBackLoginsMissing(ctx, logins)
	if err != nil {
		return nil, err
	}
	part.Count, part.State = int64(len(missing)), StorageBringBackDiffers
	for _, login := range missing {
		part.ByteCount += int64(proto.Size(login))
	}
	switch {
	case len(missing) == 0:
		part.State = StorageBringBackSame
	case part.Erased:
		part.State = StorageBringBackErased
	}
	self.offer(part, false)
	return []*storageBackPart{part}, nil
}

// Whether to, today's log, isn't one that went on from from: it is another storage's, it went another way, or it ends before.
// from may then have shut somebody out whom to lets in. One that to no longer retains can't be told: an export's is an old one,
// and a full copy's counts as apart, since a copy may have the entries that were lost with the storage's last holder.
func storageBackLogsApart(from *ConfigState, to *ConfigState, isCopy bool) bool {
	if from == to {
		return false
	}
	if !bytes.Equal(from.GenesisSha256(), to.GenesisSha256()) {
		return true
	}
	_, err := to.At(from.Pin())
	return err != nil && (isCopy || !errors.Is(err, ErrGkmAuthNotRetained))
}

// The devices that could read a new general repo of this device's, and couldn't read what goes into it: fromId in from, or
// in the log of today where it stands there, and nothing at all for a nil from. Where the two logs are apart, a device must
// have been able to read it in both. None of this device's own person's.
func storageBackReaders(from *ConfigState, fromId Id, to *ConfigState, apart bool, sidecarId Id, now time.Time) ([]Id, error) {
	rows := &protocol.AclRows{}
	if to.aclRows != nil {
		rows = proto.CloneOf(to.aclRows)
	}
	newId := NewEvsRepoId()
	rows.Repos = append(rows.Repos, &protocol.AclRepo{
		RepoId: newId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL,
		Admins: []*protocol.AclRepoAdminRow{{SidecarId: sidecarId.Bytes(), Signer: sidecarId.Bytes(), At: to.Pin().GetVersion()}},
	})
	toAcl, err := NewAclState(rows, to)
	if err != nil {
		return nil, err
	}
	fromAcls := []*AclState{}
	if from != nil {
		froms := []*ConfigState{from}
		if row := to.Repo(fromId); row != nil && aclRepoRowStands(row) {
			// somebody who was shut out since stays so
			froms = []*ConfigState{to}
			if apart {
				// neither log is the later one, so whom either shuts out stays so
				froms = []*ConfigState{from, to}
			}
		}
		for _, state := range froms {
			acl, err := state.Acl()
			if err != nil {
				return nil, err
			}
			fromAcls = append(fromAcls, acl)
		}
	}
	ownMemberId, ownMember := configRowMember(to.SidecarRow(sidecarId))
	readerIds := []Id{}
	for _, readerId := range to.SidecarIds() {
		device, standing := to.standingSidecar(readerId, max(to.timeMs, now.UnixMilli()))
		if memberId, member := configRowMember(device); !standing || readerId == sidecarId || ownMember && member && memberId == ownMemberId {
			continue
		}
		reads := func(acl *AclState, repoId Id) bool {
			return acl.EvsAccess(AclSidecarSubject(readerId), repoId, AclTokenAudienceEvs, now).Rights.Has(AclEvsRead)
		}
		readBefore := len(fromAcls) != 0 && !slices.ContainsFunc(fromAcls, func(acl *AclState) bool { return !reads(acl, fromId) })
		if reads(toAcl, newId) && !readBefore {
			readerIds = append(readerIds, readerId)
		}
	}
	slices.SortFunc(readerIds, Id.Cmp)
	return readerIds, nil
}
