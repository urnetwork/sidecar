//go:build !ios_extension

// The names a ref's pushes changed after its names partition was written (§39.6's evs row; Q-FILE-2). A phone, an older
// client and a writer whose index was full push content without the partition, so a find reads those pushes itself, and
// the next writer folds them in before it raises the partition past them.
//
//	pushes    from evs's log, each statement verified, and its record checked against it; a push's record is read once
//	names     from the listings of the directories the changes sit in, whose tokens the changes name: a listing opens
//	          only where a push changed something, and no other directory is read. Those side by side are read together
//	standing  a name in such a directory that its listing no longer holds is gone, and so is all below it
//	bounds    EvsSettings.NamePushCount and NameChangeCount: past either the answer is incomplete, holding the newest
//	          pushes, and its reader says "indexing"
//
// Every name, version and time comes from the ref's verified head: the log says only where to look, and one that leaves
// a version out is refused, since a find would miss that push and say nothing. Names stay on the device (I-13).

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/urnetwork/sidecar/protocol"
)

// The log lacks a version between the partition and the verified head.
var errEvsNamesLogGap = fmt.Errorf("%w: a log that leaves out a version of a ref's names", ErrEvsChainBroken)

// What one push past the partition changed, as its verified record names it.
type evsNamesPush struct {
	// The epoch its paths' tokens are of.
	epoch uint64
	// The run that wrote it was tainted, or it carries an import.
	tainted bool
	outside bool
	paths   []EvsTokenPath
	// Whether each made its path anew, in paths' order, rather than writing over a version of it, and whether it took
	// the path away, with all below it.
	created []bool
	removed []bool
}

// What one reading of the names past a partition takes.
type evsNamesRead struct {
	// The pushes in (after, through], but those covered says the partition holds; nil for none.
	after   uint64
	through uint64
	covered func(version uint64, signer Id) bool
	// The most pushes, and the most changes of them; 0 takes every one.
	pushCount   int
	changeCount int
	// Leaves out a name that a push after through wrote over, as a writer folds in no more than it says it holds. A find
	// answers for the head it read, and starts over instead.
	below bool
}

// The answer for one ref at one head.
type evsNamesSince struct {
	after   uint64
	through uint64
	// Every push past the partition was read.
	complete bool
	files    []*FileName
	// The changed names some push made anew: another file than the partition's of that name.
	created map[string]bool
	// What stands in each directory that was read, by name.
	standing map[string]map[string]protocol.EvsEntryKind
}

// What a client read last of one ref (EvsClient.namesSince), so a find that follows another reads only what is new: its
// pushes by the version each committed at, none older than the partition the last answer started from.
type evsNamesSinceRef struct {
	stateLock sync.Mutex
	pushes    map[uint64]*evsNamesPush
	answer    *evsNamesSince
}

// The changed paths of one epoch, by the token of each component.
type evsNamesToken struct {
	children map[EvsToken]*evsNamesToken
	// A push changed the path itself, not only one below it; one made it anew.
	changed bool
	created bool
	// The path's name, once a listing showed it standing.
	name string
}

// What stands at a token path below it, nil for none.
func (self *evsNamesToken) at(tokenPath EvsTokenPath) *evsNamesToken {
	at := self
	for _, token := range tokenPath {
		if at = at.children[token]; at == nil {
			return nil
		}
	}
	return at
}

// Whether a name the partition holds is gone from a directory that was read: it, or a directory above it, no longer
// stands, or stands as the other kind.
func (self *evsNamesSince) gone(name string) bool {
	directory := ""
	for rest := name; ; {
		component, below, inside := strings.Cut(rest, "/")
		if names, read := self.standing[directory]; read {
			kind, stands := names[component]
			if !stands || inside && kind != protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY {
				return true
			}
		}
		if !inside {
			return false
		}
		directory, rest = strings.TrimPrefix(directory+"/"+component, "/"), below
	}
}

// The names pushes in (after, through] changed, as they stand at the ref's head. covered, nil for none, says a push is
// in the partition though it committed after: a companion's writer's own rows.
func (self *EvsRepo) namesSince(ctx context.Context, refId Id, refKey []byte, after uint64, through uint64, covered func(version uint64, signer Id) bool) (*evsNamesSince, error) {
	if through <= after {
		return &evsNamesSince{after: after, through: through, complete: true}, nil
	}
	loaded, _ := self.client.namesSince.LoadOrStore(evsRefKey{repoId: self.repoId, refId: refId}, &evsNamesSinceRef{pushes: map[uint64]*evsNamesPush{}})
	held := loaded.(*evsNamesSinceRef)
	held.stateLock.Lock()
	defer held.stateLock.Unlock()
	if held.answer != nil && held.answer.after == after && held.answer.through == through {
		return held.answer, nil
	}
	settings := self.client.settings
	out, err := self.readNamesPast(ctx, refId, refKey, held, &evsNamesRead{
		after: after, through: through, covered: covered, pushCount: max(1, settings.NamePushCount), changeCount: max(1, settings.NameChangeCount),
	})
	if err != nil {
		return nil, err
	}
	held.answer = out
	return out, nil
}

// One reading of the names past a partition, over the pushes held already has.
func (self *EvsRepo) readNamesPast(ctx context.Context, refId Id, refKey []byte, held *evsNamesSinceRef, args *evsNamesRead) (*evsNamesSince, error) {
	after, through := args.after, args.through
	out := &evsNamesSince{after: after, through: through, complete: true, created: map[string]bool{}, standing: map[string]map[string]protocol.EvsEntryKind{}}
	first := after + 1
	if count := uint64(args.pushCount); 0 < count && count < through-after {
		first, out.complete = through-count+1, false
	}
	for version := range held.pushes {
		if version < first {
			delete(held.pushes, version)
		}
	}
	pushes, complete, err := self.namesPushes(ctx, refId, held.pushes, first, args)
	if err != nil {
		return nil, err
	}
	out.complete = out.complete && complete
	epochs := map[uint64]*evsNamesToken{}
	for _, push := range pushes {
		root := epochs[push.epoch]
		if root == nil {
			root = &evsNamesToken{}
			epochs[push.epoch] = root
		}
		for index, tokenPath := range push.paths {
			root.add(tokenPath, push.created[index])
		}
	}
	names := []string{}
	if len(epochs) != 0 {
		if err := self.namesUnder(ctx, refId, newEvsReadKeys(self), "", epochs, out, &names); err != nil {
			return nil, err
		}
	}
	for batch := range slices.Chunk(names, DefaultEvsFormatSettings().ReadMaxPathCount) {
		files, err := self.namesStanding(ctx, refId, refKey, batch, func(_ *evsReadResult, verified *EvsVerifiedPath) (*evsNamesPush, error) {
			push := pushes[verified.CommitVersion]
			if push == nil && through < verified.CommitVersion && !args.below {
				// another push landed under the read, whose provenance nothing here has read
				return nil, errEvsIndexMoved
			}
			// nil where a later push the partition holds wrote it over
			return push, nil
		})
		if err != nil {
			return nil, err
		}
		out.files = append(out.files, files...)
	}
	return out, nil
}

// Places one changed path under its epoch's root.
func (self *evsNamesToken) add(tokenPath EvsTokenPath, created bool) {
	at := self
	for _, token := range tokenPath {
		if at.children == nil {
			at.children = map[EvsToken]*evsNamesToken{}
		}
		if at.children[token] == nil {
			at.children[token] = &evsNamesToken{}
		}
		at = at.children[token]
	}
	at.changed, at.created = true, at.created || created
}

// The identity a changed name keeps from the row that held it: the row's own, unless a push made the path anew.
func (self *evsNamesSince) identity(old *FileName, file *FileName) Id {
	if old == nil || old.FileId == (Id{}) || self.created[file.Path] {
		return file.FileId
	}
	return old.FileId
}

// The ref's statements in [first, through] from evs's log, newest first, each verified, until visit answers false. A log
// that leaves a version out is refused: a reader would miss that push and say nothing.
func (self *EvsRepo) eachLogged(ctx context.Context, refId Id, first uint64, through uint64, visit func(signer Id, statement *EvsVerifiedStatement) (bool, error)) error {
	if through < first {
		return nil
	}
	logged, err := self.client.readLog(ctx, self.repoId, refId, first, through)
	if err != nil {
		return err
	}
	// the version the log has to hold next
	next := through
	// a merged ref's statements at or below its EvsMoved are proven together, before any payload is read
	boundary := self.client.MovedBoundary(self.repoId, refId)
	movedSha256s := map[uint64][sha256.Size]byte{}
	for _, sent := range slices.Backward(logged) {
		version := sent.GetVersion()
		if version < first || through < version {
			continue
		}
		if version != next {
			return errEvsNamesLogGap
		}
		next -= 1
		statement, err := self.client.verifier.verifyWalked(ctx, sent.GetStatement(), self.repoId, refId, version, boundary)
		if err != nil {
			return err
		}
		if statement.movedUnjudged {
			movedSha256s[version] = statement.Sha256
		}
		signer, err := IdFromBytes(statement.Push.GetSignerSidecarId())
		if err != nil {
			return fmt.Errorf("%w: its signer", ErrEvsStatementRefused)
		}
		further, err := visit(signer, &EvsVerifiedStatement{Version: version, Statement: statement})
		if err != nil {
			return err
		}
		if !further {
			first = version
			break
		}
	}
	if first <= next {
		return errEvsNamesLogGap
	}
	return self.client.verifier.vouchMovedStatements(ctx, boundary, movedSha256s)
}

// The pushes in [first, args.through] that change a name and are not covered, by version, the newest within the change
// bound, and whether that is all of them. held keeps each one's record for the next read.
func (self *EvsRepo) namesPushes(ctx context.Context, refId Id, held map[uint64]*evsNamesPush, first uint64, args *evsNamesRead) (map[uint64]*evsNamesPush, bool, error) {
	pushes := map[uint64]*evsNamesPush{}
	complete := true
	changeCount := 0
	unread := []*EvsVerifiedStatement{}
	if err := self.eachLogged(ctx, refId, first, args.through, func(signer Id, statement *EvsVerifiedStatement) (bool, error) {
		version := statement.Version
		if args.covered != nil && args.covered(version, signer) {
			return true, nil
		}
		changeCount += max(int(statement.Statement.Push.GetChangeCount()), len(statement.Statement.Changes))
		if 0 < args.changeCount && args.changeCount < changeCount {
			complete = false
			return false, nil
		}
		if held[version] != nil {
			pushes[version] = held[version]
		} else {
			unread = append(unread, statement)
		}
		return true, nil
	}); err != nil {
		return nil, false, err
	}
	head := &EvsVerifiedHead{RepoId: self.repoId, RefId: refId, Version: args.through}
	for batch := range slices.Chunk(unread, DefaultEvsFormatSettings().ReadMaxPathCount) {
		payloads, err := self.pushPayloads(ctx, head, batch)
		if err != nil {
			return nil, false, err
		}
		for index, statement := range batch {
			push, err := self.namesPush(ctx, head, statement, payloads[index])
			if err != nil {
				return nil, false, err
			}
			held[statement.Version], pushes[statement.Version] = push, push
		}
	}
	return pushes, complete, nil
}

// The payloads of the one-part pushes among statements, each checked as pushPayload checks one, read in one round: nil
// for a push in parts, and for a record the reply left out. What each says of its provenance is kept with the client's
// shared reads, so a file of the push that is read next asks for no record again.
func (self *EvsRepo) pushPayloads(ctx context.Context, head *EvsVerifiedHead, statements []*EvsVerifiedStatement) ([]*EvsCheckedPayload, error) {
	payloads := make([]*EvsCheckedPayload, len(statements))
	request := &protocol.EvsReadRequest{RefId: head.RefId.Bytes(), PinVersion: head.Version}
	for _, statement := range statements {
		if statement.Statement.Push.GetPartCount() == 0 {
			request.Pushes = append(request.Pushes, &protocol.EvsReadPush{PushId: statement.Statement.Push.GetPushId(), Version: statement.Version})
		}
	}
	if len(request.Pushes) == 0 {
		return payloads, nil
	}
	_, objects, err := self.client.postRead(ctx, self.repoId, request)
	if err != nil {
		return nil, err
	}
	defer objects.close()
	for index, statement := range statements {
		pushId, err := IdFromBytes(statement.Statement.Push.GetPushId())
		if err != nil {
			return nil, fmt.Errorf("%w: its push id", ErrEvsStatementRefused)
		}
		blob := evsMirrorServedRecord(objects, pushId, 0)
		if blob == nil || statement.Statement.Push.GetPartCount() != 0 {
			continue
		}
		record, err := evsBlobBytes(blob)
		if err != nil {
			return nil, err
		}
		batchRecord, tail, err := self.parseReadBatchRecord(record)
		if err != nil {
			return nil, fmt.Errorf("%w: a push record that does not parse", ErrEvsEntryRefused)
		}
		payload, err := self.checkReadPushPayload(statement.Statement, batchRecord, tail, true)
		if err != nil {
			return nil, err
		}
		payloads[index] = payload
		if sharing := self.client.sharing; sharing != nil {
			if _, err := sharing.pushMetadata(ctx, self, head.RefId, statement, func(context.Context) ([]byte, error) {
				return bytes.Clone(payload.SealedMetadata), nil
			}); err != nil {
				return nil, err
			}
		}
	}
	return payloads, nil
}

// One push's changed paths and what its provenance says of the files it wrote. A nil payload is read here.
func (self *EvsRepo) namesPush(ctx context.Context, head *EvsVerifiedHead, statement *EvsVerifiedStatement, payload *EvsCheckedPayload) (*evsNamesPush, error) {
	push := &evsNamesPush{epoch: statement.Statement.Push.GetPathEpoch()}
	if statement.Statement.Push.GetFlags()&uint32(protocol.EvsPushFlag_EVS_PUSH_PATH_EPOCH) != 0 {
		// every token changes and no name does
		return push, nil
	}
	content := &evsPushContent{Payload: payload}
	if payload == nil {
		var err error
		if content, err = self.pushContentElided(ctx, head, statement); err != nil {
			return nil, err
		}
	}
	defer content.Close()
	if err := content.EachChange(func(change *EvsCheckedChange) error {
		push.paths = append(push.paths, change.TokenPath)
		push.created = append(push.created, change.WritesEntry() && change.Change.GetBaseEntryVersion() == 0)
		push.removed = append(push.removed, !change.WritesEntry())
		return nil
	}); err != nil {
		return nil, err
	}
	if len(push.paths) == 0 {
		// an ERASE, or a push that carries none: nothing to say of a file
		return push, nil
	}
	manifest, err := newEvsReadKeys(self).manifest(ctx, statement.Statement.Push.GetGeneration())
	if err != nil {
		return nil, err
	}
	metadata, err := EvsOpenMetadata(manifest, content.Payload.SealedMetadata)
	if err != nil {
		return nil, err
	}
	provenance, err := self.client.checkPushProvenance(self.repoId, head.RefId, statement.Statement, metadata)
	if err != nil {
		return nil, err
	}
	push.tainted, push.outside = provenance.Tainted, provenance.Imported
	return push, nil
}

// Matches the changed tokens under one directory with the names its listing holds, by the epoch each was written in,
// and goes on into the directories a change sits below. names gains each changed name that stands.
func (self *EvsRepo) namesUnder(ctx context.Context, refId Id, keys *evsReadKeys, directory string, epochs map[uint64]*evsNamesToken, out *evsNamesSince, names *[]string) error {
	listing, err := self.listingAt(ctx, refId, directory)
	if err != nil {
		return err
	}
	kinds := map[string]protocol.EvsEntryKind{}
	out.standing[directory] = kinds
	// the directories a change sits below, each with its changes
	type changedBelow struct {
		directory string
		epochs    map[uint64]*evsNamesToken
	}
	next := []*changedBelow{}
	components := [][]byte{}
	if directory != "" {
		components = bytes.Split([]byte(directory), []byte("/"))
	}
	for name, row := range listing.rows {
		if err := ctx.Err(); err != nil {
			return err
		}
		kinds[name] = row.kind
		below := map[uint64]*evsNamesToken{}
		changed, created := false, false
		for epoch, root := range epochs {
			if len(root.children) == 0 {
				continue
			}
			token := row.token
			if row.epoch != epoch {
				// a row keeps the token of the epoch it was written in
				tokenPath, err := keys.tokenPathIn(ctx, append(components[:len(components):len(components)], []byte(name)), epoch)
				if err != nil {
					return err
				}
				token = tokenPath.Last()
			}
			if child := root.children[token]; child != nil {
				child.name = strings.TrimPrefix(directory+"/"+name, "/")
				changed, created = changed || child.changed, created || child.created
				if len(child.children) != 0 {
					below[epoch] = child
				}
			}
		}
		full := strings.TrimPrefix(directory+"/"+name, "/")
		if !indexNameAllowed(full) {
			continue
		}
		if changed {
			*names = append(*names, full)
			out.created[full] = created
		}
		if row.kind == protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY && len(below) != 0 {
			next = append(next, &changedBelow{directory: full, epochs: below})
		}
	}
	for batch := range slices.Chunk(next, DefaultEvsFormatSettings().ReadMaxPathCount) {
		directories := []string{}
		for _, changed := range batch {
			directories = append(directories, changed.directory)
		}
		if err := self.listingsAhead(ctx, refId, directories); err != nil {
			return err
		}
		for _, changed := range batch {
			if err := self.namesUnder(ctx, refId, keys, changed.directory, changed.epochs, out, names); err != nil {
				return err
			}
		}
	}
	return nil
}

// Every name at version, the ref's head, from its directories alone: a ref whose index is off has no partition, however
// many pushes it took. What the pushes' provenance says of each comes with it, one nothing is known of tainted, as the
// tools read it.
func (self *EvsRepo) namesListed(ctx context.Context, refId Id, refKey []byte, version uint64) ([]*FileName, error) {
	names := []string{}
	for directories := []string{""}; 0 < len(directories); {
		batch := directories[:min(len(directories), DefaultEvsFormatSettings().ReadMaxPathCount)]
		directories = directories[len(batch):]
		if err := self.listingsAhead(ctx, refId, batch); err != nil {
			return nil, err
		}
		for _, directory := range batch {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			listing, err := self.listingAt(ctx, refId, directory)
			if err != nil {
				return nil, err
			}
			if listing.headVersion != version {
				return nil, errEvsIndexMoved
			}
			for name, row := range listing.rows {
				full := strings.TrimPrefix(directory+"/"+name, "/")
				if !indexNameAllowed(full) {
					continue
				}
				names = append(names, full)
				if row.kind == protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY {
					directories = append(directories, full)
				}
			}
		}
	}
	slices.Sort(names)
	files := []*FileName{}
	for batch := range slices.Chunk(names, DefaultEvsFormatSettings().ReadMaxPathCount) {
		listed, err := self.namesStanding(ctx, refId, refKey, batch, func(result *evsReadResult, verified *EvsVerifiedPath) (*evsNamesPush, error) {
			if result.head.Version != version {
				return nil, errEvsIndexMoved
			}
			provenance, err := evsProvenanceRead(ctx, self, result, verified)
			if err != nil {
				return nil, err
			}
			if provenance == nil {
				return &evsNamesPush{tainted: true}, nil
			}
			return &evsNamesPush{tainted: provenance.Tainted, outside: provenance.Imported}, nil
		})
		if err != nil {
			return nil, err
		}
		files = append(files, listed...)
	}
	return files, nil
}

// Names as rows of the partition: each from its entry at the head, its id the one a build gives it. pushOf answers the
// push that wrote an entry, nil to leave the name out.
func (self *EvsRepo) namesStanding(ctx context.Context, refId Id, refKey []byte, names []string, pushOf func(*evsReadResult, *EvsVerifiedPath) (*evsNamesPush, error)) ([]*FileName, error) {
	result, err := self.read(ctx, refId, names, 0, false)
	if err != nil {
		return nil, err
	}
	defer result.objects.close()
	if err := self.client.preDecrypt(ctx, self.repoId, refId, nil); err != nil {
		return nil, err
	}
	files := []*FileName{}
	for index, verified := range result.replies {
		entry := verified.Entry
		if entry == nil || verified.Removal != nil || verified.Absent {
			continue
		}
		push, err := pushOf(result, verified)
		if err != nil {
			return nil, err
		}
		if push == nil {
			continue
		}
		signer, err := IdFromBytes(verified.Statement.Push.GetSignerSidecarId())
		if err != nil {
			return nil, fmt.Errorf("%w: its signer", ErrEvsStatementRefused)
		}
		file := &FileName{
			Path: names[index], Kind: "folder", Version: entry.GetVersion(), WriterId: signer,
			ChangedSeconds: verified.Statement.Push.GetTimeMs() / 1000, Hidden: strings.Contains("/"+names[index], "/."),
			FileId:  initialIndexFileIdentity(refKey, refId, names[index], entry.GetVersion(), verified.CommitVersion),
			Tainted: push.tainted, Outside: push.outside,
		}
		if entry.GetKind() == uint32(protocol.EvsEntryKind_EVS_ENTRY_FILE) {
			manifest, err := result.keys.manifest(ctx, verified.Statement.Push.GetGeneration())
			if err != nil {
				return nil, err
			}
			var fields *protocol.EvsSealedFields
			if entry.GetVersioning() == 0 {
				fields, err = EvsOpenFields(manifest, entry.GetSealedFields())
			} else {
				fields, err = EvsOpenFieldsFormat2(manifest, entry.GetSealedFields(), entry.GetVersioning())
			}
			if err != nil {
				return nil, err
			}
			file.Kind, file.Size = "file", fields.GetSize()
			if fields.GetMode() == 0o120000 {
				file.Kind = "link"
			}
		}
		files = append(files, file)
	}
	return files, nil
}
