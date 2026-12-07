//go:build !ios_extension && !sidecar_http

// The file-shaped merges (§11.12's merge table's files, mailcfg and agents rows, D-UI-6, D-SKILL-13; FS-133):
//
//	general   a general repo's refs, each checked before anything is written: a file-mode shared ref file by file
//	          (below), a git-mode one through the git merge (storage_migrate_merge_git.go, the desktop legs); an
//	          owned, deposit or erasure ref, a ref of another mode, or a destination ref of the same name in the
//	          other mode refuses the merge. A same-id repo's merge is its replay (storage_migrate_replay.go)
//	files     every file from both: each source path's newest version written into the destination's ref,
//	          create-only, where the destination holds none; nothing where it holds the same content; and where it
//	          holds other content, both having changed it, the source's beside it under its name suffixed with the
//	          source's, "report (Pixel).txt". Older versions stay with the source, which keep both or an export
//	          carries. The harness config, the one file §16.7 gives its own merge, is the vault's, whose merge is
//	          M13a's
//	mailcfg   the union of the records (addr/, burner/), each source record the destination lacks written
//	          create-only with versioning on, one both hold keeping the destination's, as mailcfg's records are
//	          created only if absent (§15.7). A record's first version counts only from its creator (mail_config.go's
//	          authority row: an address's creator field, a burner's first signer), so only a record this device
//	          created is carried, written as this device's own first version; and its mailbox must end in the
//	          destination: a repo of the migration moved or kept beside, the repo it merges into (the record
//	          rewritten to name it), or one the destination holds already. Any other record, or a path that is no
//	          record, refuses the merge before it writes
//	agents    the union of both repos' paths, every card of both read first, each within the skill's card bound: an
//	          agent the destination holds by its agent_id joins under the name the destination holds it by, so a
//	          rerun takes the suffix its last run chose; one whose name the destination holds for another agent_id
//	          takes §20.5's next free suffix (AgentNameWithSuffix), its card rewritten to that name, any card naming
//	          it as parent with it, and its status and summary moving with it, its threads keeping their paths; the
//	          member's me card is one person's on both; a path both hold keeps the destination's
//
// Incomplete: a renamed agent's agent/<name> repo carries its label in the config (RepoCreate.label_mac), which this
// merge cannot rewrite, so the merge refuses where a card it would rename names an agent repo. The union is written
// in path order, each entry carrying its own time, not in time order. On the compute legs, as the agents files are.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Registers the general, mailcfg and agents merges in the process's registry.
func init() {
	RegisterStorageMerge(protocol.RepoKind_REPO_KIND_GENERAL, storageMergeGeneral)
	RegisterStorageMerge(protocol.RepoKind_REPO_KIND_MAILCFG, storageMergeMailcfg)
	RegisterStorageMerge(protocol.RepoKind_REPO_KIND_AGENTS, storageMergeAgents)
}

// One ref of a general repo's merge.
type storageMergeRef struct {
	name []byte
	mode protocol.EvsRefMode
}

// See the file header's general row.
func storageMergeGeneral(ctx context.Context, args *StorageMergeArgs) (*StorageMergeResult, error) {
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
		destinationRefId, err := args.Destination.RefIdOf(ctx, name)
		if err != nil {
			return nil, err
		}
		if held, ok := destinationModes[destinationRefId]; ok && held != mode {
			return nil, fmt.Errorf("%w: a ref the destination holds in another mode", ErrStorageMergeRefused)
		}
		refs = append(refs, &storageMergeRef{name: name, mode: mode})
	}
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
	return storageMergeWalk(ctx, args.Source, refName, func(filePath string) error {
		blob, info, err := storageMergeReadBlob(ctx, args.Source, args.Store, refName, filePath, 0)
		if err != nil {
			return err
		}
		defer blob.Close()
		outcome, err := storageMergeCreate(ctx, args, refName, filePath, blob, info, EvsVersioningKeepSetting)
		if err != nil {
			return err
		}
		switch outcome {
		case storageMergeCreated:
			result.Written += 1
		case storageMergeSame:
			result.Kept += 1
		default:
			// both changed it: the source's beside the destination's
			return storageMergeWriteBeside(ctx, args, refName, filePath, 0, result)
		}
		return nil
	})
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

// See the file header's mailcfg row: every record judged first, then the ones the destination lacks written.
func storageMergeMailcfg(ctx context.Context, args *StorageMergeArgs) (*StorageMergeResult, error) {
	identity := args.Destination.Client().args.Identity()
	if identity == nil {
		return nil, fmt.Errorf("%w: no identity to judge a record's creator by", ErrStorageMergeRefused)
	}
	writer := identity.SidecarId
	held := map[Id]bool{}
	mailboxOf := func(mailbox []byte) ([]byte, error) {
		mailboxId, err := IdFromBytes(mailbox)
		if err != nil {
			return nil, fmt.Errorf("%w: a record naming no mailbox", ErrStorageMergeRefused)
		}
		if target, ok := args.Targets[mailboxId]; ok {
			return target.Bytes(), nil
		}
		holds, ok := held[mailboxId]
		if !ok {
			_, err := args.Destination.Client().Repo(mailboxId).ListRefs(ctx, nil)
			switch {
			case err == nil:
				holds = true
			case IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND), IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_MOVED):
			default:
				return nil, err
			}
			held[mailboxId] = holds
		}
		if !holds {
			return nil, fmt.Errorf("%w: a record whose mailbox stays behind", ErrStorageMergeRefused)
		}
		return mailbox, nil
	}
	records := []*storageMergeRecord{}
	err := storageMergeWalk(ctx, args.Source, EvsMainRefName, func(filePath string) error {
		burner := strings.HasPrefix(filePath, storageMergeMailcfgPrefixes[1])
		if !burner && !strings.HasPrefix(filePath, storageMergeMailcfgPrefixes[0]) {
			return fmt.Errorf("%w: a mailcfg path that is no record", ErrStorageMergeRefused)
		}
		out := &bytes.Buffer{}
		if _, err := args.Source.ReadHead(ctx, &EvsReadArgs{Path: filePath, MaxByteCount: args.Settings.RecordMaxByteCount}, out); err != nil {
			if errors.Is(err, ErrEvsReadTooLarge) {
				return fmt.Errorf("%w: a record past its bound", ErrStorageMergeRefused)
			}
			return err
		}
		var message proto.Message
		var original, mapped []byte
		if burner {
			record := &protocol.MailBurner{}
			if err := proto.Unmarshal(out.Bytes(), record); err != nil {
				return fmt.Errorf("%w: a burner record that does not decode", ErrStorageMergeRefused)
			}
			history, err := args.Source.History(ctx, &EvsReadArgs{Path: filePath})
			if err != nil {
				return err
			}
			if !history.Whole || len(history.Versions) == 0 || history.Versions[len(history.Versions)-1].SignerSidecarId != writer {
				return fmt.Errorf("%w: a label another device drew, which would not count as this device's", ErrStorageMergeRefused)
			}
			original = record.GetMailbox()
			if mapped, err = mailboxOf(original); err != nil {
				return err
			}
			record.Mailbox, message = mapped, record
		} else {
			record := &protocol.MailAddress{}
			if err := proto.Unmarshal(out.Bytes(), record); err != nil {
				return fmt.Errorf("%w: an address record that does not decode", ErrStorageMergeRefused)
			}
			if creator, err := IdFromBytes(record.GetCreator()); err != nil || creator != writer {
				return fmt.Errorf("%w: an address another device created, which would not count as this device's", ErrStorageMergeRefused)
			}
			original = record.GetMailbox()
			var err error
			if mapped, err = mailboxOf(original); err != nil {
				return err
			}
			record.Mailbox, message = mapped, record
		}
		content := out.Bytes()
		if !bytes.Equal(mapped, original) {
			// the mailbox merged into another repo: the record names that one
			rewritten, err := proto.MarshalOptions{Deterministic: true}.Marshal(message)
			if err != nil {
				return err
			}
			content = rewritten
		}
		records = append(records, &storageMergeRecord{path: filePath, content: content})
		return nil
	})
	if err != nil {
		return nil, err
	}
	result := &StorageMergeResult{}
	for _, record := range records {
		// a record both hold keeps the destination's
		outcome, err := storageMergeCreateBytes(ctx, args, EvsMainRefName, record.path, record.content, EvsVersioningOn)
		if err != nil {
			return nil, err
		}
		result.count(outcome)
	}
	return result, nil
}

// storageMergeCreate of a small content held in memory, which a merge bounded by its settings read or rewrote.
func storageMergeCreateBytes(ctx context.Context, args *StorageMergeArgs, refName []byte, filePath string, content []byte, versioning string) (storageMergeOutcome, error) {
	oid, err := EvsGitBlobOid(bytes.NewReader(content), int64(len(content)))
	if err != nil {
		return storageMergeOther, err
	}
	return storageMergeCreate(ctx, args, refName, filePath, BlobOf(content), &EvsFileInfo{GitOid: oid}, versioning)
}

// One agent's rename in an agents merge: its name in the destination.
type storageMergeAgent struct {
	from, to AgentName
}

// The cards of an agents repo by name.
func storageMergeAgentNames(ctx context.Context, repo *EvsRepo) (map[string]bool, error) {
	names := map[string]bool{}
	listing, err := repo.List(ctx, &EvsReadArgs{Path: agentCardDirectory})
	if errors.Is(err, ErrEvsPathAbsent) {
		return names, nil
	}
	if err != nil {
		return nil, err
	}
	for _, entry := range listing.Entries {
		if name, ok := strings.CutSuffix(string(entry.Name), agentCardFileSuffix); ok && entry.Kind == protocol.EvsEntryKind_EVS_ENTRY_FILE {
			names[name] = true
		}
	}
	return names, nil
}

// An agent's card as its repo holds it, bounded by the skill's card bound.
func storageMergeReadCard(ctx context.Context, repo *EvsRepo, filePath string, settings *SkillSettings) (*AgentCard, error) {
	out := &bytes.Buffer{}
	if _, err := repo.ReadHead(ctx, &EvsReadArgs{Path: filePath, MaxByteCount: int64(settings.CardMaxByteCount)}, out); err != nil {
		if errors.Is(err, ErrEvsReadTooLarge) {
			return nil, fmt.Errorf("%w: a card past its bound", ErrStorageMergeRefused)
		}
		return nil, err
	}
	card, err := ParseAgentCard(out.Bytes(), settings)
	if err != nil {
		return nil, fmt.Errorf("%w: a card that does not parse: %w", ErrStorageMergeRefused, err)
	}
	return card, nil
}

// See the file header's agents row: the renames planned from both repos' cards, then the union written.
func storageMergeAgents(ctx context.Context, args *StorageMergeArgs) (*StorageMergeResult, error) {
	settings := DefaultSkillSettings()
	sourceNames, err := storageMergeAgentNames(ctx, args.Source)
	if err != nil {
		return nil, err
	}
	destinationNames, err := storageMergeAgentNames(ctx, args.Destination)
	if err != nil {
		return nil, err
	}
	// every card of both, the destination's by its agent, so an agent the destination holds keeps the name it holds
	// it by and a rerun takes the suffix its last run chose
	sourceCards := map[string]*AgentCard{}
	for name := range sourceNames {
		if sourceCards[name], err = storageMergeReadCard(ctx, args.Source, AgentCardPath(AgentName(name)), settings); err != nil {
			return nil, err
		}
	}
	heldAs := map[Id]AgentName{}
	for name := range destinationNames {
		card, err := storageMergeReadCard(ctx, args.Destination, AgentCardPath(AgentName(name)), settings)
		if err != nil {
			return nil, err
		}
		if card.AgentId != (Id{}) {
			heldAs[card.AgentId] = AgentName(name)
		}
	}
	taken := map[string]bool{}
	for name := range destinationNames {
		taken[name] = true
	}
	for name := range sourceNames {
		taken[name] = true
	}
	renames := map[AgentName]*storageMergeAgent{}
	for _, name := range slices.Sorted(maps.Keys(sourceNames)) {
		card := sourceCards[name]
		if held, ok := heldAs[card.AgentId]; ok && card.AgentId != (Id{}) {
			// one agent: its paths join under the destination's name for it, the destination's kept where both hold one
			if held != AgentName(name) {
				renames[AgentName(name)] = &storageMergeAgent{from: AgentName(name), to: held}
			}
			continue
		}
		if !destinationNames[name] || card.Person() {
			// a name the destination lacks, or the member's own me card, which is one person's on both
			continue
		}
		if card.AgentRepo != (Id{}) {
			return nil, fmt.Errorf("%w: an agent whose name the destination holds names an agent repo, whose label this merge cannot move", ErrStorageMergeRefused)
		}
		renamed := AgentName("")
		for suffix := 2; renamed == ""; suffix += 1 {
			if candidate := AgentNameWithSuffix(AgentName(name), suffix, settings); !taken[string(candidate)] {
				renamed = candidate
			}
		}
		taken[string(renamed)] = true
		renames[AgentName(name)] = &storageMergeAgent{from: AgentName(name), to: renamed}
	}
	// a path's place in the destination: a renamed agent's card, status and summary under its new name
	target := func(filePath string) string {
		for _, directory := range []string{agentCardDirectory, agentStatusDirectory, agentSummaryDirectory} {
			rest, ok := strings.CutPrefix(filePath, directory+"/")
			if !ok || strings.Contains(rest, "/") {
				continue
			}
			for from, rename := range renames {
				if suffix, ok := strings.CutPrefix(rest, string(from)); ok && strings.HasPrefix(suffix, ".") {
					return directory + "/" + string(rename.to) + suffix
				}
			}
		}
		return filePath
	}
	result := &StorageMergeResult{}
	err = storageMergeWalk(ctx, args.Source, EvsMainRefName, func(filePath string) error {
		destinationPath := target(filePath)
		if strings.HasPrefix(filePath, agentCardDirectory+"/") && strings.HasSuffix(filePath, agentCardFileSuffix) {
			card, err := storageMergeReadCard(ctx, args.Source, filePath, settings)
			if err != nil {
				return err
			}
			rename, parentRename := renames[card.Name], renames[card.Parent]
			if rename != nil || parentRename != nil {
				if rename != nil {
					card.Name = rename.to
				}
				if parentRename != nil {
					card.Parent = parentRename.to
				}
				encoded, err := EncodeAgentCard(card, settings)
				if err != nil {
					return err
				}
				outcome, err := storageMergeCreateBytes(ctx, args, EvsMainRefName, destinationPath, encoded, EvsVersioningKeepSetting)
				if err != nil {
					return err
				}
				result.count(outcome)
				return nil
			}
		}
		blob, info, err := storageMergeReadBlob(ctx, args.Source, args.Store, EvsMainRefName, filePath, 0)
		if err != nil {
			return err
		}
		defer blob.Close()
		outcome, err := storageMergeCreate(ctx, args, EvsMainRefName, destinationPath, blob, info, EvsVersioningKeepSetting)
		if err != nil {
			return err
		}
		result.count(outcome)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}
