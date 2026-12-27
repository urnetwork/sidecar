//go:build !ios_extension && !sidecar_http

// The file-shaped merges (§11.12's merge table's files and mailcfg rows, D-UI-6; FS-133):
//
//	general   a general repo's refs, each checked before anything is written: a file-mode shared ref file by file
//	          (below), a git-mode one through the git merge (storage_migrate_merge_git.go, the desktop legs); an
//	          owned, deposit or erasure ref, a ref of another mode, or a destination ref of the same name in the
//	          other mode refuses the merge. A same-id repo's merge is its replay (storage_migrate_replay.go). Neither
//	          has a comparing pass: with Compare it refuses, as a store that is given over whole moves its general
//	          repos under their own ids and merges none
//	files     every file from both: each source path's newest version written into the destination's ref,
//	          create-only, where the destination holds none; nothing where it holds the same content; and where it
//	          holds other content, both having changed it, the source's beside it under its name suffixed with the
//	          source's, "report (Pixel).txt". Older versions stay with the source, which keep both or an export
//	          carries. The harness config, the one file §16.7 gives its own merge, is the vault's, whose merge is
//	          M13a's
//	git-lfs   ur/lfs's objects as files, written as the git-lfs store writes them (evs_lfs_store.go), and before
//	          every git ref: a tip never reaches the destination without what the source holds of it. One the
//	          destination holds already is touched where its newest version is LfsFreshAge old, as a push's tip check
//	          touches what its tip needs (§11.11), so the destination's own prune, which may have listed it before the
//	          tip came, loses to the merge; one that prune took is written again. The settings
//	          stay the destination's where it holds some. A destination outside §19.11's format2 gate has no store for
//	          them and refuses the merge. ur/index is no one's content: each store builds its own (§11.14)
//	mailcfg   the union of the records (addr/, burner/), each source record the destination lacks written
//	          create-only with versioning on, one both hold keeping the destination's, as mailcfg's records are
//	          created only if absent (§15.7). A record's first version counts only from its creator (mail_config.go's
//	          authority row: an address's creator field, a burner's first signer), so only a record this device
//	          created is carried, written as this device's own first version; and its mailbox must end in the
//	          destination: a repo of the migration moved or kept beside, the repo it merges into (the record
//	          rewritten to name it), or one the destination holds already. Any other record, or a path that is no
//	          record, refuses the merge before it writes
//	whole     where a device gives its whole store over (StorageMergeArgs.LeaveBehind; decisions 1339 and 1347), a
//	          record that another device of the same member created there is made anew as this device's own, since it
//	          leads the member's mail to the member's mailbox either way; what else can't be carried is left out and
//	          named by its address. A record is created only where its path never stood in the destination, so an
//	          address taken away there stays away. With Compare each record the destination has never held is missing
//
// The agents merge, D-SKILL-13's union and suffix, is agents_merge.go's (storage-compute-agents). On the compute legs.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Registers the general and mailcfg merges in the process's registry.
func init() {
	RegisterStorageMerge(protocol.RepoKind_REPO_KIND_GENERAL, storageMergeGeneral)
	RegisterStorageMerge(protocol.RepoKind_REPO_KIND_MAILCFG, storageMergeMailcfg)
}

// One ref of a general repo's merge.
type storageMergeRef struct {
	name []byte
	mode protocol.EvsRefMode
}

// The order a merge carries refs in: git refs last, after the git-lfs objects their tips need, which are files of the
// ur/lfs ref. A store lists the refs by their ids, so by chance.
func storageMergeFilesFirst(a, b protocol.EvsRefMode) int {
	const git = protocol.EvsRefMode_EVS_REF_GIT
	switch {
	case a != git && b == git:
		return -1
	case a == git && b != git:
		return 1
	}
	return 0
}

// See the file header's general row.
func storageMergeGeneral(ctx context.Context, args *StorageMergeArgs) (*StorageMergeResult, error) {
	if args.Compare {
		return nil, fmt.Errorf("%w: a general repo's merge has no comparing pass", ErrStorageMergeRefused)
	}
	if args.Forks != nil {
		return storageMigrateReplay(ctx, args)
	}
	sourceRefs, err := args.Source.ListRefs(ctx, nil)
	if err != nil {
		return nil, err
	}
	destinationRefs, err := args.Destination.ListRefs(ctx, nil)
	if err != nil {
		return nil, err
	}
	destinationModes := map[Id]protocol.EvsRefMode{}
	for _, head := range destinationRefs.Refs {
		if refId, err := IdFromBytes(head.GetRefId()); err == nil && !head.GetDeleted() {
			destinationModes[refId] = head.GetRefMode()
		}
	}
	refs := []*storageMergeRef{}
	for _, head := range sourceRefs.Refs {
		if head.GetDeleted() || head.GetVersion() == 0 {
			continue
		}
		refId, err := IdFromBytes(head.GetRefId())
		if err != nil {
			return nil, fmt.Errorf("%w: a listed ref's id", ErrEvsReplyInvalid)
		}
		if head.GetRefKind() != protocol.EvsRefKind_EVS_REF_SHARED {
			return nil, fmt.Errorf("%w: a %s ref, which only its owner writes", ErrStorageMergeRefused, head.GetRefKind())
		}
		mode := head.GetRefMode()
		switch mode {
		case protocol.EvsRefMode_EVS_REF_GIT:
			if err := storageMergeGitCheck(args); err != nil {
				return nil, err
			}
		case protocol.EvsRefMode_EVS_REF_FILE:
		default:
			return nil, fmt.Errorf("%w: a ref of mode %s", ErrStorageMergeRefused, mode)
		}
		name, err := args.Source.prefixRefName(ctx, refId)
		if err != nil {
			return nil, err
		}
		if bytes.Equal(name, EvsIndexRefName) {
			continue
		}
		destinationRefId, err := args.Destination.RefIdOf(ctx, name)
		if err != nil {
			return nil, err
		}
		if held, ok := destinationModes[destinationRefId]; ok && held != mode {
			return nil, fmt.Errorf("%w: a ref the destination holds in another mode", ErrStorageMergeRefused)
		}
		refs = append(refs, &storageMergeRef{name: name, mode: mode})
	}
	slices.SortStableFunc(refs, func(a, b *storageMergeRef) int { return storageMergeFilesFirst(a.mode, b.mode) })
	result := &StorageMergeResult{}
	for _, ref := range refs {
		if ref.mode == protocol.EvsRefMode_EVS_REF_GIT {
			if err := storageMergeGitRef(ctx, args, ref.name, result); err != nil {
				return nil, err
			}
			continue
		}
		if err := storageMergeFilesRef(ctx, args, ref.name, result); err != nil {
			return nil, err
		}
	}
	return result, nil
}

// See the file header's files row: one file-mode ref of two repos.
func storageMergeFilesRef(ctx context.Context, args *StorageMergeArgs, refName []byte, result *StorageMergeResult) error {
	lfs := bytes.Equal(refName, EvsLfsRefName)
	return storageMergeWalk(ctx, args.Source, refName, func(filePath string) error {
		if lfs && filePath != evsLfsSettingsName {
			return storageMergeLfsObject(ctx, args, filePath, result)
		}
		blob, info, err := storageMergeReadBlob(ctx, args.Source, args.Store, refName, filePath, 0)
		if err != nil {
			return err
		}
		defer blob.Close()
		if !lfs {
			// written by an earlier run, here or beside
			for _, landedPath := range []string{filePath, StorageMergeBesideName(filePath, args.SourceLabel)} {
				landed, err := storageMergeLanded(ctx, args, refName, landedPath, info)
				if err != nil {
					return err
				}
				if landed {
					result.Kept += 1
					return nil
				}
			}
		}
		outcome, err := storageMergeCreate(ctx, args, refName, filePath, blob, info, EvsVersioningKeepSetting)
		if err != nil {
			return err
		}
		switch {
		case outcome == storageMergeCreated:
			result.Written += 1
		case outcome == storageMergeSame, lfs:
			result.Kept += 1
		default:
			// both changed it: the source's beside the destination's
			return storageMergeWriteBeside(ctx, args, refName, filePath, 0, result)
		}
		return nil
	})
}

// A git-lfs object the destination's prune or another writer moved under every try of a merge.
var errStorageMergeLfsBusy = errors.New("storage: a git-lfs object of the destination moved every time the merge kept it")

// See the file header's git-lfs row: one object of the source, whose path names its content, so what the destination
// holds there is not read again.
func storageMergeLfsObject(ctx context.Context, args *StorageMergeArgs, filePath string, result *StorageMergeResult) error {
	client := args.Destination.Client()
	refId, err := args.Destination.RefIdOf(ctx, EvsLfsRefName)
	if err != nil {
		return err
	}
	for attempt := 0; attempt <= client.settings.LfsPruneRerunCount; attempt += 1 {
		read, err := args.Destination.read(ctx, refId, []string{filePath}, 0, true)
		if err != nil {
			return err
		}
		if held := read.replies[0]; held != nil && !held.Absent && !held.Ignored && held.Entry != nil {
			signedAt := time.UnixMilli(held.Statement.Push.GetTimeMs())
			if client.clock.Now().Sub(signedAt) < client.settings.LfsFreshAge || !client.Format2Admitted() {
				// too young for a prune to take, or in a repo of a network where none runs
				result.Kept += 1
				return nil
			}
			version := held.Entry.GetVersion()
			_, err := args.Destination.WritePaths(ctx, &EvsWritePathsArgs{RefName: EvsLfsRefName, Writes: []*EvsPathWrite{{
				Path: filePath, Touch: true, IfVersion: &version, Options: storageMergeWriteOptions(EvsLfsRefName, filePath, EvsVersioningKeepSetting),
			}}, insists: true})
			if err == nil {
				result.Kept += 1
				return nil
			}
			if !storageMergeConflicted(err) {
				return err
			}
			continue
		}
		outcome, err := func() (storageMergeOutcome, error) {
			blob, info, err := storageMergeReadBlob(ctx, args.Source, args.Store, EvsLfsRefName, filePath, 0)
			if err != nil {
				return storageMergeOther, err
			}
			defer blob.Close()
			outcome, err := storageMergeCreate(ctx, args, EvsLfsRefName, filePath, blob, info, EvsVersioningKeepSetting)
			if errors.Is(err, ErrEvsPathAbsent) {
				// another writer's stood there and was taken out since
				return storageMergeOther, nil
			}
			return outcome, err
		}()
		if err != nil {
			return err
		}
		if outcome == storageMergeCreated {
			result.Written += 1
			return nil
		}
	}
	return errStorageMergeLfsBusy
}

// Counts a union's create-only write: the destination's own kept where it held the path.
func (self *StorageMergeResult) count(outcome storageMergeOutcome) {
	if outcome == storageMergeCreated {
		self.Written += 1
	} else {
		self.Kept += 1
	}
}

// The mailcfg record directories (mail_config.go's records row).
var storageMergeMailcfgPrefixes = []string{"addr/", "burner/"}

// One mailcfg record a merge carries: its path and its content as written, the mailbox rewritten where it merged.
type storageMergeRecord struct {
	path    string
	content []byte
}

// A mailcfg record that stays behind, by why: a refusal of the whole merge unless it may leave things behind.
type storageMergeRecordBehind struct {
	why string
}

// See error.
func (self *storageMergeRecordBehind) Error() string {
	return ErrStorageMergeRefused.Error() + ": " + self.why
}

// The refusal beneath, where one is.
func (self *storageMergeRecordBehind) Unwrap() error {
	return ErrStorageMergeRefused
}

// See the file header's mailcfg and whole rows: every record judged first, then the ones the destination lacks
// written.
func storageMergeMailcfg(ctx context.Context, args *StorageMergeArgs) (*StorageMergeResult, error) {
	if !args.LeaveBehind {
		return storageMergeMailcfgOf(ctx, args, nil)
	}
	sourceAcl, sourceIdentity, err := storageMergeAcl(args.Source.Client())
	if err != nil {
		return nil, err
	}
	sidecar := sourceAcl.sidecarState(sourceIdentity.SidecarId)
	if sidecar == nil || sidecar.memberId == (Id{}) {
		return nil, fmt.Errorf("%w: this device is no member's in the source", ErrStorageMergeRefused)
	}
	return storageMergeMailcfgOf(ctx, args, func(creatorId Id) bool { return sourceAcl.ConsentedFor(creatorId, sidecar.memberId) })
}

// storageMergeMailcfg with the source's word on whose device a record's creator is (storageMergeMailcfgJudge's
// sameMember).
func storageMergeMailcfgOf(ctx context.Context, args *StorageMergeArgs, sameMember func(creatorId Id) bool) (*StorageMergeResult, error) {
	identity := args.Destination.Client().args.Identity()
	if identity == nil {
		return nil, fmt.Errorf("%w: no identity to judge a record's creator by", ErrStorageMergeRefused)
	}
	judge := &storageMergeMailcfgJudge{args: args, writer: identity.SidecarId, sameMember: sameMember, heldMailboxIds: map[Id]bool{}}
	result := &StorageMergeResult{}
	records := []*storageMergeRecord{}
	err := storageMergeWalk(ctx, args.Source, EvsMainRefName, func(filePath string) error {
		record, err := judge.record(ctx, filePath)
		var behind *storageMergeRecordBehind
		if args.LeaveBehind && errors.As(err, &behind) {
			// where the destination has the address, its record counts and nothing is left behind
			stood, err := storageMergeStood(ctx, args.Destination, EvsMainRefName, filePath)
			if err != nil {
				return err
			}
			if stood {
				result.Kept += 1
			} else {
				result.leaveBehind(path.Base(filePath))
			}
			return nil
		}
		if err != nil {
			return err
		}
		records = append(records, record)
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, record := range records {
		if args.Compare {
			stood, err := storageMergeStood(ctx, args.Destination, EvsMainRefName, record.path)
			if err != nil {
				return nil, err
			}
			if stood {
				result.Kept += 1
			} else {
				result.Missing += 1
			}
			continue
		}
		if landed, err := storageMergeLandedBytes(ctx, args, EvsMainRefName, record.path, record.content); err != nil {
			return nil, err
		} else if landed {
			// an address removed in the destination since stays removed
			result.Kept += 1
			continue
		}
		if args.LeaveBehind {
			created, err := storageMergeCreateOnce(ctx, args, record.path, record.content, EvsVersioningOn)
			if err != nil {
				return nil, err
			}
			if created {
				result.Written += 1
			} else {
				result.Kept += 1
			}
			continue
		}
		// a record both hold keeps the destination's
		outcome, err := storageMergeCreateBytes(ctx, args, EvsMainRefName, record.path, record.content, EvsVersioningOn)
		if err != nil {
			return nil, err
		}
		result.count(outcome)
	}
	return result, nil
}

// What decides each record of a mailcfg merge: whose first version this device may write, and where its mail goes.
type storageMergeMailcfgJudge struct {
	args *StorageMergeArgs
	// this device
	writer Id
	// Whether the source knew the creator as a device of this device's own member. Nil where a record of any other
	// device stays behind.
	sameMember func(creatorId Id) bool
	// whether the destination holds each mailbox asked of it
	heldMailboxIds map[Id]bool
}

// The repo a record's mail goes to in the destination.
func (self *storageMergeMailcfgJudge) mailboxOf(ctx context.Context, mailbox []byte) ([]byte, error) {
	mailboxId, err := IdFromBytes(mailbox)
	if err != nil {
		return nil, &storageMergeRecordBehind{why: "a record naming no mailbox"}
	}
	if target, ok := self.args.Targets[mailboxId]; ok {
		return target.Bytes(), nil
	}
	holds, ok := self.heldMailboxIds[mailboxId]
	if !ok {
		_, err := self.args.Destination.Client().Repo(mailboxId).ListRefs(ctx, nil)
		switch {
		case err == nil:
			holds = true
		case IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND), IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_MOVED):
		default:
			return nil, err
		}
		self.heldMailboxIds[mailboxId] = holds
	}
	if !holds {
		return nil, &storageMergeRecordBehind{why: "a record whose mailbox stays behind"}
	}
	return mailbox, nil
}

// The source's record at filePath as this device writes it in the destination, a *storageMergeRecordBehind for one it
// can't carry.
func (self *storageMergeMailcfgJudge) record(ctx context.Context, filePath string) (*storageMergeRecord, error) {
	burner := strings.HasPrefix(filePath, storageMergeMailcfgPrefixes[1])
	if !burner && !strings.HasPrefix(filePath, storageMergeMailcfgPrefixes[0]) {
		return nil, &storageMergeRecordBehind{why: "a mailcfg path that is no record"}
	}
	out := &bytes.Buffer{}
	if _, err := self.args.Source.ReadHead(ctx, &EvsReadArgs{Path: filePath, MaxByteCount: self.args.Settings.RecordMaxByteCount}, out); err != nil {
		if errors.Is(err, ErrEvsReadTooLarge) {
			return nil, &storageMergeRecordBehind{why: "a record past its bound"}
		}
		if self.args.LeaveBehind && storageMergeUnreadable(err) {
			return nil, &storageMergeRecordBehind{why: "a record that can't be read"}
		}
		return nil, err
	}
	var message proto.Message
	changed := false
	if burner {
		record := &protocol.MailBurner{}
		if err := proto.Unmarshal(out.Bytes(), record); err != nil {
			return nil, &storageMergeRecordBehind{why: "a burner record that does not decode"}
		}
		drawer, isWhole, err := storageMergeFirstSigner(ctx, self.args.Source, filePath)
		if err != nil {
			return nil, err
		}
		// a burner's creator is the signer of its first version, which this device's write becomes
		if !isWhole || drawer != self.writer && (self.sameMember == nil || !self.sameMember(drawer)) {
			return nil, &storageMergeRecordBehind{why: "a label another device drew, which would not count as this device's"}
		}
		mapped, err := self.mailboxOf(ctx, record.GetMailbox())
		if err != nil {
			return nil, err
		}
		changed = !bytes.Equal(mapped, record.GetMailbox())
		record.Mailbox, message = mapped, record
	} else {
		record := &protocol.MailAddress{}
		if err := proto.Unmarshal(out.Bytes(), record); err != nil {
			return nil, &storageMergeRecordBehind{why: "an address record that does not decode"}
		}
		creator, err := IdFromBytes(record.GetCreator())
		if err != nil || creator != self.writer && (self.sameMember == nil || !self.sameMember(creator)) {
			return nil, &storageMergeRecordBehind{why: "an address another device created, which would not count as this device's"}
		}
		mapped, err := self.mailboxOf(ctx, record.GetMailbox())
		if err != nil {
			return nil, err
		}
		changed = creator != self.writer || !bytes.Equal(mapped, record.GetMailbox())
		record.Mailbox, record.Creator, message = mapped, self.writer.Bytes(), record
	}
	content := out.Bytes()
	if changed {
		// the mailbox merged into another repo, or another device of the member made the address: the record names
		// that repo and this device
		rewritten, err := proto.MarshalOptions{Deterministic: true}.Marshal(message)
		if err != nil {
			return nil, err
		}
		content = rewritten
	}
	return &storageMergeRecord{path: filePath, content: content}, nil
}

// Whether filePath stands or ever stood in repo's ref, read past this device's cache: a removal is a version too.
func storageMergeStood(ctx context.Context, repo *EvsRepo, refName []byte, filePath string) (bool, error) {
	_, err := repo.History(ctx, &EvsReadArgs{RefName: refName, Path: filePath, Fresh: true, VersionCount: 1})
	if errors.Is(err, ErrEvsPathAbsent) {
		return false, nil
	}
	return err == nil, err
}

// Creates filePath on the destination's main ref holding content where it never stood, false where a file stands or
// stood there: one taken away in the destination stays away.
func storageMergeCreateOnce(ctx context.Context, args *StorageMergeArgs, filePath string, content []byte, versioning string) (bool, error) {
	_, err := args.Destination.WritePaths(ctx, &EvsWritePathsArgs{RefName: EvsMainRefName, Writes: []*EvsPathWrite{{
		Path: filePath, Content: BlobOf(content), IfBaseVersion: new(uint64), Options: &EvsWriteOptions{Versioning: versioning},
	}}})
	if storageMergeConflicted(err) {
		return false, nil
	}
	return err == nil, err
}

// storageMergeCreate of a small content held in memory, which a merge bounded by its settings read or rewrote.
func storageMergeCreateBytes(ctx context.Context, args *StorageMergeArgs, refName []byte, filePath string, content []byte, versioning string) (storageMergeOutcome, error) {
	oid, err := EvsGitBlobOid(bytes.NewReader(content), int64(len(content)))
	if err != nil {
		return storageMergeOther, err
	}
	return storageMergeCreate(ctx, args, refName, filePath, BlobOf(content), &EvsFileInfo{GitOid: oid}, versioning)
}
