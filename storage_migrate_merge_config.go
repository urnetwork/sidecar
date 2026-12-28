//go:build !ios_extension && !sidecar_http

// The config merge (§11.12's config row, DESIGN-UI ST9, D-EVS-78; FS-133): the source's device names, tags and rules
// offered to a config writer for review, and only what it approves signed into the destination's config.
//
//	review    before anything moves for the repo (storage_migrate.go's review step), both configs are read through
//	          the seam and the source's items the destination lacks are offered: each device name whose client the
//	          destination does not name, a name the destination gives another device coming over with the source's
//	          name added, "laptop-pixel" (an LDH label, as device names are); each tag of tagOwners the destination
//	          does not hold, with its owners; each grant and requests rule whose canonical form the destination does
//	          not hold. Each is shown whole, a tag with its owners and a rule with all it says, since the person signs
//	          another log's words: settings with one too long to show are not offered. Only that repo waits, its
//	          clash's Review set, until ApproveConfigMerge records what a config writer approved, a person's confirmed
//	          act; the other repos go on
//	sign      after the cut, both configs are read again and planned again: each approved item still offered is
//	          inserted into the destination's policy text, a tag into its tagOwners and a rule into its grants or
//	          requests, the destination's comments and order kept, and the policy and the names are signed through
//	          the seam, the config writer's save (§8.8: validate, compile, test, sign), over the policy they were
//	          planned on alone: one another writer signed meanwhile is read and planned again. An approved item already in
//	          the destination is done, so a rerun after a kill signs nothing twice; one the source no longer holds
//	          refuses the merge
//	whole     where a device gives its whole store over (StorageMergeArgs.LeaveBehind; decision 1347) the network's
//	          settings count: nothing is reviewed, no rule, tag, group or other name comes over, and none is missing.
//	          Only this device's own name is added, "laptop-2" where the destination gives it another device, with the
//	          policy left as it stands; the destination's own name for this device stays. With Compare it is missing
//	          until the destination names this device. Without a seam a name that only the source's names table gives
//	          this device is left behind, and where that gives none nothing is
//	ids       a review id binds a rule to its policy section and full text, a tag to its owners, and a device's name
//	          to its client and approved spelling. A changed approval reopens the clash for a fresh review.
//
// The seam: a merge between two logs signs into the destination's config through this Sidecar's own config writer
// (storage_migrate_config_across.go); a move within one log has one config, so its engine wires none. A tag both hold keeps the
// destination's owners; groups, hosts, tests and the blocks are not offered, so a rule naming one the destination
// lacks fails the writer's validation, which refuses the merge.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Registers the config merge in the process's registry.
func init() {
	RegisterStorageMerge(protocol.RepoKind_REPO_KIND_CONFIG, storageMergeConfig)
}

// A device's name in a config, by its client.
type StorageConfigName struct {
	ClientId Id
	Name     string
}

// A config as a merge reads it: its policy's source, HuJSON (§8.5), and its device names.
type StorageConfigState struct {
	Policy []byte
	Names  []*StorageConfigName
}

// The config merge's reads and its config writer's signing (see the file header's seam).
type StorageConfigMergeSeam interface {
	// The config repo's newest policy source and device names. A policy source past maxByteCount it refuses with an
	// error wrapping ErrStorageMergeRefused rather than read whole.
	ReadConfig(ctx context.Context, repo *EvsRepo, maxByteCount int64) (*StorageConfigState, error)
	// Signs policy as the destination config's new head and adds names, as its config writer, where that config still
	// holds the policy held, the one policy was made from; else nothing is signed, and the error is one to try again
	// after. An error wrapping ErrStorageMergeRefused, a policy the writer's validation or tests refuse among them,
	// reopens the clash. Nil for both leaves the destination's policy as it stands at the signing, whoever changed it
	// since ReadConfig.
	SignConfig(ctx context.Context, destination *EvsRepo, held []byte, policy []byte, names []*StorageConfigName) error
}

// The kinds of item a config review offers.
const (
	StorageConfigItemName = "name"
	StorageConfigItemTag  = "tag"
	StorageConfigItemRule = "rule"
)

// One item a config merge's review offers (ST9): its id, which ApproveConfigMerge names, its kind and the wizard's
// line for it, which says all that its approval signs.
type StorageConfigReviewItem struct {
	Id    string `json:"id"`
	Kind  string `json:"kind"`
	Label string `json:"label"`
}

// The policy's top-level keys a config merge offers from, each a rule or tag container.
const (
	storageConfigTagOwners = "tagOwners"
	storageConfigGrants    = "grants"
	storageConfigRequests  = "requests"
)

// A planned item: the review's, where it goes and its text there, and whether the destination holds it already.
type storageConfigItem struct {
	review    *StorageConfigReviewItem
	container string
	text      []byte
	name      *StorageConfigName
	present   bool
}

// A JSON value's byte span in a policy's source, and an object member's key.
type storageConfigSpan struct {
	key        string
	start, end int
}

// The members of the object or the elements of the array at standard[start:end], and the offset of its closing
// bracket. standard is the policy as aclStandardizeHujson gives it, at the source's own offsets.
func storageConfigChildren(standard []byte, start int, end int) ([]*storageConfigSpan, int, error) {
	decoder := json.NewDecoder(bytes.NewReader(standard[start:end]))
	open, err := decoder.Token()
	if err != nil {
		return nil, 0, err
	}
	object := open == json.Delim('{')
	if !object && open != json.Delim('[') {
		return nil, 0, fmt.Errorf("%w: a policy value that is no object or array", ErrStorageMergeRefused)
	}
	children := []*storageConfigSpan{}
	for decoder.More() {
		span := &storageConfigSpan{}
		if object {
			key, err := decoder.Token()
			if err != nil {
				return nil, 0, err
			}
			span.key, _ = key.(string)
		}
		raw := json.RawMessage{}
		if err := decoder.Decode(&raw); err != nil {
			return nil, 0, err
		}
		span.end = start + int(decoder.InputOffset())
		span.start = span.end - len(raw)
		children = append(children, span)
	}
	if _, err := decoder.Token(); err != nil {
		return nil, 0, err
	}
	return children, start + int(decoder.InputOffset()) - 1, nil
}

// A JSON value's canonical form: its keys sorted and its spacing gone.
func storageConfigCanonical(value []byte) ([]byte, error) {
	decoder := json.NewDecoder(bytes.NewReader(value))
	decoder.UseNumber()
	var parsed any
	if err := decoder.Decode(&parsed); err != nil {
		return nil, err
	}
	return json.Marshal(parsed)
}

// A review item's id over its kind and the length-delimited values the writer approves.
func storageConfigItemId(kind string, values ...[]byte) string {
	digest := sha256.New()
	digest.Write([]byte("ur storage config item\x00" + kind + "\x00"))
	var size [8]byte
	for _, value := range values {
		binary.BigEndian.PutUint64(size[:], uint64(len(value)))
		digest.Write(size[:])
		digest.Write(value)
	}
	return hex.EncodeToString(digest.Sum(nil)[:16])
}

// A tag's line: its name and every owner the source's config gives it, canonical being the owners' value.
func storageConfigTagLabel(tag string, canonical []byte) string {
	owners := []string{}
	if err := json.Unmarshal(canonical, &owners); err != nil {
		return tag + ", owned by " + string(canonical)
	}
	if len(owners) == 0 {
		return tag + ", owned by no one"
	}
	return tag + ", owned by " + strings.Join(owners, ", ")
}

// Whether every rune of a label prints, so none can hide or reorder the rest of the line.
func storageConfigLabelPrints(label string) bool {
	return utf8.ValidString(label) && !strings.ContainsFunc(label, func(char rune) bool { return !unicode.IsPrint(char) })
}

// A device name from text as an LDH label (§7's device names): lowercase letters, digits and hyphens, none at an end.
func storageConfigLdh(text string) string {
	out := strings.Builder{}
	hyphen := false
	for _, r := range strings.ToLower(text) {
		switch {
		case 'a' <= r && r <= 'z', '0' <= r && r <= '9':
			out.WriteRune(r)
			hyphen = false
		case !hyphen && out.Len() != 0:
			out.WriteByte('-')
			hyphen = true
		}
	}
	return strings.TrimRight(out.String(), "-")
}

// The most bytes of an LDH label.
const storageConfigLdhMaxByteCount = 63

// name with the source's name added, "laptop-pixel", then a number while the destination gives it another device.
func storageConfigNameBeside(name string, label string, taken map[string]bool) string {
	suffix := storageConfigLdh(label)
	if suffix == "" {
		suffix = "moved"
	}
	for n := 1; ; n += 1 {
		tail := "-" + suffix
		if 1 < n {
			tail += "-" + strconv.Itoa(n)
		}
		base := name
		if room := storageConfigLdhMaxByteCount - len(tail); room < len(base) {
			base = strings.TrimRight(base[:max(room, 1)], "-")
		}
		if candidate := base + tail; !taken[candidate] {
			return candidate
		}
	}
}

// A policy's source standardized and its top-level members, refusing one past the settings' bound.
func storageConfigParse(policy []byte, settings *StorageMergeSettings) ([]byte, []byte, []*storageConfigSpan, int, error) {
	if settings.ConfigPolicyMaxByteCount < int64(len(policy)) {
		return nil, nil, nil, 0, fmt.Errorf("%w: a policy past its bound", ErrStorageMergeRefused)
	}
	if len(bytes.TrimSpace(policy)) == 0 {
		policy = []byte("{}")
	}
	standard, err := aclStandardizeHujson(policy)
	if err != nil {
		return nil, nil, nil, 0, fmt.Errorf("%w: %w", ErrStorageMergeRefused, err)
	}
	start := len(standard) - len(bytes.TrimLeft(standard, " \t\r\n"))
	end := len(bytes.TrimRight(standard, " \t\r\n"))
	members, closing, err := storageConfigChildren(standard, start, end)
	if err != nil {
		return nil, nil, nil, 0, fmt.Errorf("%w: a policy that does not parse: %w", ErrStorageMergeRefused, err)
	}
	return policy, standard, members, closing, nil
}

// See the file header's review row: the source's items, each marked present where the destination holds it.
func storageConfigPlan(source *StorageConfigState, destination *StorageConfigState, label string, settings *StorageMergeSettings) ([]*storageConfigItem, error) {
	sourcePolicy, sourceStandard, sourceMembers, _, err := storageConfigParse(source.Policy, settings)
	if err != nil {
		return nil, err
	}
	_, destinationStandard, destinationMembers, _, err := storageConfigParse(destination.Policy, settings)
	if err != nil {
		return nil, err
	}
	held := map[string]bool{}
	for _, member := range destinationMembers {
		switch member.key {
		case storageConfigTagOwners, storageConfigGrants, storageConfigRequests:
			children, _, err := storageConfigChildren(destinationStandard, member.start, member.end)
			if err != nil {
				return nil, fmt.Errorf("%w: %w", ErrStorageMergeRefused, err)
			}
			for _, child := range children {
				if member.key == storageConfigTagOwners {
					held[storageConfigTagOwners+"\x00"+child.key] = true
					continue
				}
				canonical, err := storageConfigCanonical(destinationStandard[child.start:child.end])
				if err != nil {
					return nil, fmt.Errorf("%w: %w", ErrStorageMergeRefused, err)
				}
				held[member.key+"\x00"+string(canonical)] = true
			}
		}
	}
	items := []*storageConfigItem{}
	add := func(item *storageConfigItem) error {
		if settings.ConfigItemMaxCount <= len(items) {
			return fmt.Errorf("%w: a review past its bound of items", ErrStorageMergeRefused)
		}
		if !item.present && (settings.ConfigLabelMaxByteCount < len(item.review.Label) || !storageConfigLabelPrints(item.review.Label)) {
			// never cut: the person would sign what the line left out
			return fmt.Errorf("%w: a setting its review cannot show whole", ErrStorageMergeRefused)
		}
		items = append(items, item)
		return nil
	}
	destinationNames := map[Id]string{}
	taken := map[string]bool{}
	for _, name := range destination.Names {
		destinationNames[name.ClientId] = name.Name
		taken[name.Name] = true
	}
	for _, name := range source.Names {
		target, present := destinationNames[name.ClientId]
		review := &StorageConfigReviewItem{Kind: StorageConfigItemName, Label: name.Name}
		item := &storageConfigItem{review: review, present: present}
		if !present {
			target = name.Name
			if taken[target] {
				target = storageConfigNameBeside(name.Name, label, taken)
				review.Label = name.Name + " as " + target
			}
			taken[target] = true
			item.name = &StorageConfigName{ClientId: name.ClientId, Name: target}
		}
		review.Id = storageConfigItemId(StorageConfigItemName, name.ClientId.Bytes(), []byte(name.Name), []byte(target))
		if err := add(item); err != nil {
			return nil, err
		}
	}
	for _, member := range sourceMembers {
		if member.key != storageConfigTagOwners && member.key != storageConfigGrants && member.key != storageConfigRequests {
			continue
		}
		children, _, err := storageConfigChildren(sourceStandard, member.start, member.end)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrStorageMergeRefused, err)
		}
		for _, child := range children {
			canonical, err := storageConfigCanonical(sourceStandard[child.start:child.end])
			if err != nil {
				return nil, fmt.Errorf("%w: %w", ErrStorageMergeRefused, err)
			}
			item := &storageConfigItem{container: member.key}
			if member.key == storageConfigTagOwners {
				key, _ := json.Marshal(child.key)
				item.text = slices.Concat(key, []byte(": "), sourcePolicy[child.start:child.end])
				item.review = &StorageConfigReviewItem{
					Id: storageConfigItemId(StorageConfigItemTag, []byte(child.key), canonical), Kind: StorageConfigItemTag,
					Label: storageConfigTagLabel(child.key, canonical),
				}
				item.present = held[storageConfigTagOwners+"\x00"+child.key]
			} else {
				item.text = slices.Clone(sourcePolicy[child.start:child.end])
				item.review = &StorageConfigReviewItem{
					Id: storageConfigItemId(StorageConfigItemRule, []byte(member.key), canonical), Kind: StorageConfigItemRule,
					Label: strings.TrimSuffix(member.key, "s") + " " + string(canonical),
				}
				item.present = held[member.key+"\x00"+string(canonical)]
			}
			if err := add(item); err != nil {
				return nil, err
			}
		}
	}
	return items, nil
}

// One insertion into a policy's source.
type storageConfigInsertion struct {
	at   int
	text []byte
}

// The destination's policy with items' tags and rules inserted (see the file header's sign row), its comments, order
// and spacing kept; checked to parse as a policy.
func storageConfigApply(policy []byte, items []*storageConfigItem, settings *StorageMergeSettings) ([]byte, error) {
	policy, standard, members, closing, err := storageConfigParse(policy, settings)
	if err != nil {
		return nil, err
	}
	byContainer := map[string][][]byte{}
	for _, item := range items {
		if item.container != "" {
			byContainer[item.container] = append(byContainer[item.container], item.text)
		}
	}
	insertions := []*storageConfigInsertion{}
	missing := []byte{}
	for _, container := range []string{storageConfigTagOwners, storageConfigGrants, storageConfigRequests} {
		texts := byContainer[container]
		if len(texts) == 0 {
			continue
		}
		joined := bytes.Join(texts, []byte(",\n\t\t"))
		index := slices.IndexFunc(members, func(member *storageConfigSpan) bool { return member.key == container })
		if index < 0 {
			open, close := "[", "]"
			if container == storageConfigTagOwners {
				open, close = "{", "}"
			}
			if len(members) != 0 || len(missing) != 0 {
				missing = append(missing, ","...)
			}
			missing = append(missing, "\n\t\""+container+"\": "+open+"\n\t\t"...)
			missing = append(missing, joined...)
			missing = append(missing, "\n\t"+close...)
			continue
		}
		member := members[index]
		children, inner, err := storageConfigChildren(standard, member.start, member.end)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrStorageMergeRefused, err)
		}
		if len(children) == 0 {
			insertions = append(insertions, &storageConfigInsertion{at: inner, text: slices.Concat([]byte("\n\t\t"), joined, []byte("\n\t"))})
		} else {
			insertions = append(insertions, &storageConfigInsertion{at: children[len(children)-1].end, text: slices.Concat([]byte(",\n\t\t"), joined)})
		}
	}
	if len(missing) != 0 {
		at := closing
		if len(members) != 0 {
			at = members[len(members)-1].end
		} else {
			missing = append(missing, "\n"...)
		}
		insertions = append(insertions, &storageConfigInsertion{at: at, text: missing})
	}
	slices.SortStableFunc(insertions, func(a *storageConfigInsertion, b *storageConfigInsertion) int { return b.at - a.at })
	merged := slices.Clone(policy)
	for _, insertion := range insertions {
		merged = slices.Insert(merged, insertion.at, insertion.text...)
	}
	if _, err := ParseAclPolicy(merged); err != nil {
		return nil, fmt.Errorf("%w: the merged policy does not parse: %w", ErrStorageMergeRefused, err)
	}
	return merged, nil
}

// Both configs read and planned (see the file header's review row).
func storageConfigPlanOf(ctx context.Context, seam StorageConfigMergeSeam, source *EvsRepo, destination *EvsRepo, label string, settings *StorageMergeSettings) ([]*storageConfigItem, *StorageConfigState, error) {
	sourceConfig, err := seam.ReadConfig(ctx, source, settings.ConfigPolicyMaxByteCount)
	if err != nil {
		return nil, nil, err
	}
	destinationConfig, err := seam.ReadConfig(ctx, destination, settings.ConfigPolicyMaxByteCount)
	if err != nil {
		return nil, nil, err
	}
	items, err := storageConfigPlan(sourceConfig, destinationConfig, label, settings)
	if err != nil {
		return nil, nil, err
	}
	return items, destinationConfig, nil
}

// A config merge's review waits for a config writer (moveRepo keeps the repo at its review step).
var errStorageMigrateReviewWait = errors.New("storage: a config merge waits for its review")

// The review step of a merge (see the file header's review row): nil for any repo but a config's, and for one
// reviewed; else the review's items recorded and errStorageMigrateReviewWait, or a reopened clash where the seam is
// not wired or the plan refuses.
func (self *storageMigrationRun) reviewed(ctx context.Context, repo *SidecarMigrationRepo) error {
	clash := self.migration.clashOfRepo(repo.RepoId)
	if repo.Kind != protocol.RepoKind_REPO_KIND_CONFIG || clash == nil || clash.Reviewed {
		return nil
	}
	seam := self.configSeam()
	if seam == nil {
		return self.reopen(ctx, repo, SidecarMigrationMerge, fmt.Errorf("%w: no config writer's seam on this engine", ErrStorageMergeRefused))
	}
	args := self.mergeArgs(repo, clash)
	items, _, err := storageConfigPlanOf(ctx, seam, args.Source, args.Destination, args.SourceLabel, args.Settings)
	if errors.Is(err, ErrStorageMergeRefused) {
		return self.reopen(ctx, repo, SidecarMigrationMerge, err)
	}
	if err != nil {
		return err
	}
	clash.ReviewItems = []*StorageConfigReviewItem{}
	for _, item := range items {
		if !item.present {
			review := *item.review
			clash.ReviewItems = append(clash.ReviewItems, &review)
		}
	}
	if len(clash.ReviewItems) == 0 {
		// nothing of the source's is missing: the merge signs nothing
		clash.Reviewed = true
		return nil
	}
	clash.Review = true
	return errStorageMigrateReviewWait
}

// A config writer's approval of a config merge's review (ST9), a person's confirmed act: the items of clashId's review
// to sign into the destination's config, none for none. Recorded before its effect, as an answer is, and once no clash
// waits the migration runs again, the merge signing what was approved.
func (self *StorageMigrationEngine) ApproveConfigMerge(ctx context.Context, clashId Id, approved []string, origin SidecarActOrigin) (*SidecarMigration, error) {
	if err := storageMigrateConfirmed(origin); err != nil {
		return nil, err
	}
	migration, clash, release, err := self.claimClash(clashId)
	if err != nil {
		return nil, err
	}
	defer release()
	if !clash.Review {
		return nil, fmt.Errorf("%w: no review waits", ErrStorageMigrationState)
	}
	offered := map[string]bool{}
	for _, item := range clash.ReviewItems {
		offered[item.Id] = true
	}
	kept := []string{}
	for _, id := range approved {
		if !offered[id] {
			return nil, fmt.Errorf("%w: %q is not an item of the review", ErrStorageClashChoice, id)
		}
		if !slices.Contains(kept, id) {
			kept = append(kept, id)
		}
	}
	clash.Approved, clash.Reviewed, clash.Review = kept, true, false
	if err := self.save(migration); err != nil {
		return nil, err
	}
	if hook := self.args.Barrier; hook != nil {
		if err := hook(StorageMigrateBarrierResolve, migration.MigrationId, clash.RepoId); err != nil {
			return nil, err
		}
	}
	if migration.openClash() {
		return migration.clone(), nil
	}
	migration.State = SidecarMigrationRunning
	if err := self.save(migration); err != nil {
		return nil, err
	}
	return self.runClaimed(ctx, migration)
}

// One or more approved items no longer match the merger's current plan.
var errStorageConfigReviewChanged = fmt.Errorf("%w: approved config items changed since review", ErrStorageMergeRefused)

// The config's merge (see the file header's sign row).
func storageMergeConfig(ctx context.Context, args *StorageMergeArgs) (*StorageMergeResult, error) {
	if args.LeaveBehind {
		return storageMergeOwnName(ctx, args)
	}
	if args.Config == nil {
		return nil, fmt.Errorf("%w: no config writer's seam", ErrStorageMergeRefused)
	}
	items, destination, err := storageConfigPlanOf(ctx, args.Config, args.Source, args.Destination, args.SourceLabel, args.Settings)
	if err != nil {
		return nil, err
	}
	approved := map[string]bool{}
	for _, id := range args.Approved {
		approved[id] = true
	}
	found := map[string]bool{}
	inserted := []*storageConfigItem{}
	names := []*StorageConfigName{}
	for _, item := range items {
		if !approved[item.review.Id] {
			continue
		}
		found[item.review.Id] = true
		switch {
		case item.present:
		case item.name != nil:
			names = append(names, item.name)
		default:
			inserted = append(inserted, item)
		}
	}
	for _, id := range args.Approved {
		if !found[id] {
			return nil, errStorageConfigReviewChanged
		}
	}
	result := &StorageMergeResult{Written: len(inserted) + len(names)}
	if result.Written == 0 {
		return result, nil
	}
	policy := destination.Policy
	if len(inserted) != 0 {
		if policy, err = storageConfigApply(destination.Policy, inserted, args.Settings); err != nil {
			return nil, err
		}
	}
	if err := args.Config.SignConfig(ctx, args.Destination, destination.Policy, policy, names); err != nil {
		return nil, err
	}
	return result, nil
}

// What a config merge names where it can't bring this device's name over (StorageMergeResult.BehindNames).
const StorageMergeBehindDeviceName = "device name"

// This device's own name alone: see the file header's whole row.
func storageMergeOwnName(ctx context.Context, args *StorageMergeArgs) (*StorageMergeResult, error) {
	result := &StorageMergeResult{}
	sourceIdentity, identity := args.Source.Client().args.Identity(), args.Destination.Client().args.Identity()
	if sourceIdentity == nil || identity == nil {
		return nil, fmt.Errorf("%w: no identity to know this device's name by", ErrStorageMergeRefused)
	}
	if args.Config == nil {
		return storageMergeOwnNameUnsigned(ctx, args, sourceIdentity.SidecarId, identity.SidecarId)
	}
	nameOf := func(names []*StorageConfigName, clientId Id) string {
		for _, name := range names {
			if name.ClientId == clientId {
				return name.Name
			}
		}
		return ""
	}
	source, err := args.Config.ReadConfig(ctx, args.Source, args.Settings.ConfigPolicyMaxByteCount)
	if err != nil {
		return storageMergeOwnNameBehind(result, err)
	}
	name := nameOf(source.Names, sourceIdentity.ClientId)
	if name == "" {
		return result, nil
	}
	destination, err := args.Config.ReadConfig(ctx, args.Destination, args.Settings.ConfigPolicyMaxByteCount)
	if err != nil {
		return storageMergeOwnNameBehind(result, err)
	}
	if nameOf(destination.Names, identity.ClientId) != "" {
		result.Kept = 1
		return result, nil
	}
	if args.Compare {
		result.Missing = 1
		return result, nil
	}
	taken := map[string]bool{}
	for _, held := range destination.Names {
		taken[held.Name] = true
	}
	if taken[name] {
		name = storageConfigNameNumbered(name, taken)
	}
	if err := args.Config.SignConfig(ctx, args.Destination, nil, nil, []*StorageConfigName{{ClientId: identity.ClientId, Name: name}}); err != nil {
		return storageMergeOwnNameBehind(result, err)
	}
	result.Written = 1
	return result, nil
}

// The config merge of an engine with no seam, which writes no name: one that only the source gives this device is left
// behind.
func storageMergeOwnNameUnsigned(ctx context.Context, args *StorageMergeArgs, sourceSidecarId Id, sidecarId Id) (*StorageMergeResult, error) {
	result := &StorageMergeResult{}
	isNamed, err := storageConfigNamesSidecar(ctx, args.Source, sourceSidecarId, args.Settings.ConfigPolicyMaxByteCount)
	if storageMergeUnreadable(err) || errors.Is(err, ErrEvsReadTooLarge) || errors.Is(err, ErrConfigHeadMalformed) {
		result.leaveBehind(StorageMergeBehindDeviceName)
		return result, nil
	}
	if err != nil {
		return nil, err
	}
	if !isNamed {
		return result, nil
	}
	if isNamed, err = storageConfigNamesSidecar(ctx, args.Destination, sidecarId, args.Settings.ConfigPolicyMaxByteCount); err != nil {
		return nil, err
	}
	if isNamed {
		result.Kept = 1
	} else {
		result.leaveBehind(StorageMergeBehindDeviceName)
	}
	return result, nil
}

// Whether the names table at the head of a config repo names sidecarId.
func storageConfigNamesSidecar(ctx context.Context, repo *EvsRepo, sidecarId Id, maxByteCount int64) (bool, error) {
	out := &bytes.Buffer{}
	_, err := repo.ReadHead(ctx, &EvsReadArgs{RefName: EvsMainRefName, Path: ConfigHeadNamesPath, Fresh: true, MaxByteCount: maxByteCount}, out)
	if errors.Is(err, ErrEvsPathAbsent) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	table := &protocol.ConfigNameTable{}
	if err := proto.Unmarshal(out.Bytes(), table); err != nil {
		return false, fmt.Errorf("%w: names: %w", ErrConfigHeadMalformed, err)
	}
	return slices.ContainsFunc(table.GetNames(), func(name *protocol.ConfigName) bool {
		return bytes.Equal(name.GetSidecarId(), sidecarId.Bytes()) && name.GetName() != ""
	}), nil
}

// A refusal of the config's writer leaves the name behind; any other error is the merge's.
func storageMergeOwnNameBehind(result *StorageMergeResult, err error) (*StorageMergeResult, error) {
	if !errors.Is(err, ErrStorageMergeRefused) {
		return nil, err
	}
	result.leaveBehind(StorageMergeBehindDeviceName)
	return result, nil
}

// name with the first number from 2 that gives no other device's name, "laptop-2".
func storageConfigNameNumbered(name string, taken map[string]bool) string {
	for n := 2; ; n += 1 {
		tail := "-" + strconv.Itoa(n)
		base := name
		if room := storageConfigLdhMaxByteCount - len(tail); room < len(base) {
			base = strings.TrimRight(base[:room], "-")
		}
		if candidate := base + tail; !taken[candidate] {
			return candidate
		}
	}
}
