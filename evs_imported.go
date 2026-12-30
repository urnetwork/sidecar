// The older history an import brings (§11.13.1's older row; §11.6's EvsReseed; D-EVS-79). An export is older than the
// store it was taken from, so a repo read into the network's store (storage_restore_merge.go) may end below what a
// device that went on using the old store has verified of it: the device's pins lie past the moved heads, or on refs
// made after the export, and no later history of the new store ever reaches them. Such a device takes the older history
// as a loss, by one statement and once:
//
//	sign     the import's driver, a repo admin in the store the repo comes into, signs one EvsReseed over the whole repo
//	         as it files the refs' EvsMoved: its incident is the migration's id, and its import field names the source
//	         store, when the export was taken and the SHA-256 over the refs the export held, each with its version and
//	         C_v. evs takes it on the migrate route alone, from that driver while the repo still arrives, and keeps it
//	         with the refs at reseed-import/<repo>/_ (EvsImported)
//	ask      a device asks evs for it (EvsReadRequest.imported) at the first read of the repo that shows a merge it has
//	         not settled, the EvsMoved served with a head naming its migration, or a head below its pin. The pin is the
//	         one held as the read's request left: one that another read raised meanwhile passed an answer that evs made
//	         before, which no import explains
//	unanswered an ask that is refused, cut, held open or answered with junk explains nothing, whoever makes it fail: the
//	         head is judged as with no import, so one below its pin is the fork it was, alarmed, and the refusal says
//	         what became of the ask. So does a reply that names no import, neither one nor none, as an evs from before
//	         imports answers: that is no word that the merge has none, and settles nothing. An ask ends within
//	         ImportAskTimeout, and with half of what its caller has left; the next is made ImportAskAgainInterval later.
//	         What an ask learned of a store the client has left since is not kept, for the store in use to be asked, and
//	         one that had no answer there judges no head: the read is stale, and is made again at the store in use. A
//	         statement signed at a pin above this device's log may be a true one, and an ask that ended with its caller,
//	         a person who went on or an app that closed, says nothing of the store, so each withholds the read with no
//	         alarm, but no longer than AuthPinWaitTimeout: the statement from when it was first seen, and such asks once
//	         they stood open for as long in all, however far apart they were. The last of them has no caller to alarm, so
//	         the next read does it, whenever it comes
//	verify   the statement's signer a repo admin at its signed pin, or now once the device no longer retains that pin,
//	         as an EvsMoved is judged; its signature; its migration the EvsMoved's; its refs the ones signed; and no pin
//	         of the repo at a moved head's version with another chain, which is another history and lowers nothing
//	lower    every pin of the repo past what the export held falls to it at once, one on a ref the export did not hold to
//	         the ref's start, each kept as a loss with its read records (EvsPinStore.lowerByReseed). A pin the store in
//	         use goes on from stays, and is no loss: it rose there, on a ref made since, or while no ask was answered.
//	         That is judged on the store's own heads, listed once, and its log between them and the pin
//	         (evsImportHeads); heads it does not give are an ask with no answer. A mount may have applied more of a ref
//	         than the pin says, as where its replay stopped part way: what it applied past the export is a loss of the
//	         ref too, which it starts again on, whether or not the pin falls. So is what a mirror holds past the export,
//	         whose sync pins no head that it holds only part of (evs_mirror.go): the mirror tells by it an import's head
//	         from a rollback's
//	once     the device then holds the migration settled (imports/<repo_id> beside the pins), whether it lowered a pin or
//	         none, and so does one that held no pin of the repo when it first met the merge: the same statement lowers
//	         no pin ever again, so what evs serves later below a pin is a rollback as it always was
//	carried  a whole move of the store takes the statement along as it was signed, with the log it is judged by and
//	         before it activates the repo, for the device that has not read the repo since: the EvsMoved carried with the
//	         refs still name the import to it (carryEvsImported)
//	erased   the ERASEs this device holds that the export predates are sent to the store in use again, whether or not a
//	         pin fell (evs_erase_kept.go)
//	aside    before any pin falls, what this device still holds of the versions lost is kept aside for the person
//	         (evsImportedAside); one that cannot be kept, for a full disk, stops the read and nothing falls
//
// A merge of an island or of another store that stands carries no such statement: its history is the newest there is,
// and a pin past it stays a fork.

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
	"io"
	"math"
	"net/http"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A row of EvsImported.refs: the ref id, its version, u64 big-endian, and C_v.
const evsImportedRowSize = len(Id{}) + 8 + sha256.Size

// What of the bound an EvsImported's statement and framing take, a double signature's 4 KiB among them.
const evsImportedStatementRoomByteCount = 16 * 1024

// Keeps aside what this device holds of the versions an import lost, before its pins fall; nil on a leg with no write
// queue (evs_imported_aside.go).
var evsImportedAside func(ctx context.Context, client *EvsClient, repoId Id, taken *EvsImportTaken) error

// Moves the ERASEs this device holds past version, where the import's erasure ref ends, to the ones to send again, before
// any pin falls, and sends the repo's due ones again where a read of it may; nil on a leg that erases nothing
// (evs_erase_kept.go).
var (
	evsImportedErasuresDue   func(client *EvsClient, repoId Id, version uint64) error
	evsImportedErasuresAgain func(ctx context.Context, client *EvsClient, repoId Id)
)

// How far this device's mounts applied each ref of the repo, as pins; nil on a leg with no mount (evs_local_imported.go).
var evsImportedApplied func(client *EvsClient, repoId Id) ([]*EvsPin, error)

// Hears that a repo's import was settled with a loss, once its pins fell; nil on a leg that tells nobody.
var evsImportedSettled func(client *EvsClient, repoId Id, taken *EvsImportTaken)

// Marks the context of the reads an import's own settlement makes, which wait for no settlement.
type evsImportSettlingKey struct{}

var errEvsImportSettling = errors.New("evs: a read of the store in use while a repo's import is settled")

// A reply to an ask for a repo's import that names neither one nor none.
var errEvsImportUntold = errors.New("evs: the reply does not say whether the repo came by an import")

// What this run knows of a repo's due ERASEs, under the pins' stateLock.
type evsDueErasures struct {
	// whether a read is sending them, and when one may next
	running bool
	next    time.Time
	// none is left
	done bool
}

// What a device settled of one import of a repo: see the file header.
type EvsImportTaken struct {
	// The migration the EvsMoved and the EvsReseed name.
	MigrationId Id `json:"migration_id"`
	// SHA-256 of the source store's Signed Genesis, and when the export was taken; zero where evs keeps no statement.
	SourceGenesisSha256 []byte    `json:"source_genesis_sha256,omitempty"`
	ExportTime          time.Time `json:"export_time"`
	At                  time.Time `json:"at"`
	// Whether every pin fell. False between the plan and its end, which the next read finishes.
	Settled bool `json:"settled,omitempty"`
	// The refs whose pins, or what a mount applied or a mirror held of them, lay past the export's.
	Losses []*EvsImportLoss `json:"losses,omitempty"`
	// How many versions past the export were set aside for the person, changes that waited for the old store among them,
	// and how many this device knew of and no longer holds (evs_imported_aside.go).
	KeptCount   int `json:"kept_count,omitempty"`
	UnkeptCount int `json:"unkept_count,omitempty"`
	// The version the export's erasure ref ends at, 0 for none held and for an import settled before this was kept.
	ErasureVersion uint64 `json:"erasure_version,omitempty"`
}

// One ref an import holds an older history of.
type EvsImportLoss struct {
	RefId Id `json:"ref_id"`
	// The version this device had verified, or a mount of it applied, and the one the export held, 0 for none.
	FromVersion uint64 `json:"from_version"`
	Version     uint64 `json:"version,omitempty"`
	// Whether a mount kept the tip the ref had, which KeptCount counts then (evs_local_imported.go).
	TipKept bool `json:"tip_kept,omitempty"`
}

// A copy the caller may change.
func (self *EvsImportTaken) clone() *EvsImportTaken {
	copied := *self
	copied.SourceGenesisSha256 = slices.Clone(self.SourceGenesisSha256)
	copied.Losses = nil
	for _, loss := range self.Losses {
		one := *loss
		copied.Losses = append(copied.Losses, &one)
	}
	return &copied
}

// An import's EvsReseed with the refs it covers, held to its shape and to its refs' SHA-256. Its signature and its
// signer's authority are Verify's.
type EvsImportedStatement struct {
	Signed *bridge.Signed
	Reseed *protocol.EvsReseed

	RepoId              Id
	MigrationId         Id
	SignerSidecarId     Id
	SourceGenesisSha256 []byte
	ExportTime          time.Time
	Auth                *bridge.AuthPin
	refs                []byte
}

// Parses a stored or served EvsImported of at most maxByteCount: ErrEvsPushInvalid for anything out of shape.
func ParseEvsImported(imported *protocol.EvsImported, maxByteCount int64) (*EvsImportedStatement, error) {
	refuse := func(what string) (*EvsImportedStatement, error) {
		return nil, fmt.Errorf("%w: an import's reseed %s", ErrEvsPushInvalid, what)
	}
	if maxByteCount < int64(proto.Size(imported)) {
		return refuse("past its bound")
	}
	signed, reseed := &bridge.Signed{}, &protocol.EvsReseed{}
	if err := proto.Unmarshal(imported.GetStatement(), signed); err != nil || bridge.SignedType(signed.GetType()) != bridge.SignedType_SIGNED_EVS_RESEED {
		return refuse("that is no Signed EvsReseed")
	}
	if err := proto.Unmarshal(signed.GetBody(), reseed); err != nil {
		return refuse("whose body does not parse")
	}
	repoId, err1 := IdFromBytes(reseed.GetRepoId())
	migrationId, err2 := IdFromBytes(reseed.GetIncidentId())
	signerId, err3 := IdFromBytes(signed.GetSignerId())
	named := reseed.GetImport()
	if err := errors.Join(err1, err2, err3); err != nil || named == nil || len(reseed.GetRefId()) != 0 || reseed.GetVersion() != 0 ||
		len(reseed.GetChain()) != 0 || len(named.GetSourceGenesisSha256()) != sha256.Size || named.GetExportTimeMs() <= 0 ||
		len(named.GetAuth().GetChain()) != sha256.Size {
		return refuse("out of shape")
	}
	refs := imported.GetRefs()
	if len(refs)%evsImportedRowSize != 0 || uint64(len(refs)/evsImportedRowSize) != named.GetRefCount() {
		return refuse("of another count of refs")
	}
	if digest := sha256.Sum256(refs); !bytes.Equal(digest[:], named.GetRefsSha256()) {
		return refuse("of other refs")
	}
	for at := 0; at < len(refs); at += evsImportedRowSize {
		if binary.BigEndian.Uint64(refs[at+len(Id{}):]) == 0 ||
			0 < at && bytes.Compare(refs[at-evsImportedRowSize:at-evsImportedRowSize+len(Id{})], refs[at:at+len(Id{})]) >= 0 {
			return refuse("whose refs are out of order")
		}
	}
	return &EvsImportedStatement{
		Signed: signed, Reseed: reseed, RepoId: repoId, MigrationId: migrationId, SignerSidecarId: signerId,
		SourceGenesisSha256: bytes.Clone(named.GetSourceGenesisSha256()), ExportTime: time.UnixMilli(named.GetExportTimeMs()).UTC(),
		Auth: named.GetAuth(), refs: refs,
	}, nil
}

// The version and C_v the export held of a ref, false for a ref it held no version of.
func (self *EvsImportedStatement) Ref(refId Id) (uint64, [sha256.Size]byte, bool) {
	low, high := 0, len(self.refs)/evsImportedRowSize
	for low < high {
		middle := (low + high) / 2
		row := self.refs[middle*evsImportedRowSize : (middle+1)*evsImportedRowSize]
		switch bytes.Compare(row[:len(Id{})], refId[:]) {
		case 0:
			return binary.BigEndian.Uint64(row[len(Id{}):]), [sha256.Size]byte(row[len(Id{})+8:]), true
		case -1:
			low = middle + 1
		default:
			high = middle
		}
	}
	return 0, [sha256.Size]byte{}, false
}

// Whether the statement's signer could sign it: a repo admin of the repo at the statement's own pin, or, once state no
// longer retains that pin, now, and the signature its identity key's.
func (self *EvsImportedStatement) Verify(state GkmAuthView) error {
	if state == nil {
		return fmt.Errorf("%w: an import's reseed with no state", ErrEvsNoConfig)
	}
	at, err := state.At(self.Auth)
	switch {
	case errors.Is(err, ErrGkmAuthNotRetained):
		if !EvsRepoAdminOnce(state, self.RepoId, self.SignerSidecarId) {
			return fmt.Errorf("%w: an import's reseed by one that is no repo admin now", ErrEvsStatementRefused)
		}
		at = state
	case err != nil:
		return fmt.Errorf("%w: an import's reseed's authorization: %w", ErrEvsStatementRefused, err)
	case at == nil || at.Pin().GetVersion() != self.Auth.GetVersion() || !bytes.Equal(at.Pin().GetChain(), self.Auth.GetChain()):
		return fmt.Errorf("%w: an import's reseed's authorization: %w", ErrEvsStatementRefused, ErrGkmAuthOffChain)
	default:
		authority, ok := at.(evsMovedAdminView)
		if !ok {
			return fmt.Errorf("%w: the policy at an import's reseed's pin", ErrEvsNoConfig)
		}
		admin, err := authority.EvsAdminAtPin(self.RepoId, self.SignerSidecarId)
		if err != nil {
			return fmt.Errorf("%w: the policy at an import's reseed's pin: %w", ErrEvsNoConfig, err)
		}
		if !admin {
			return fmt.Errorf("%w: an import's reseed by a non-admin at its pin", ErrEvsStatementRefused)
		}
	}
	if err := bridge.VerifySigned(self.Signed, evsReseedPurpose, bridge.SignedType_SIGNED_EVS_RESEED, bridge.SignedKeyAlgSigning, at.IdentityKey(self.SignerSidecarId)); err != nil {
		return fmt.Errorf("%w: an import's reseed's signature: %w", ErrEvsStatementRefused, err)
	}
	return nil
}

// What the import's driver signs of one repo.
type EvsImportedArgs struct {
	MigrationId         Id
	SourceGenesisSha256 []byte
	ExportTime          time.Time
	// EvsImported.refs' rows
	Refs []byte
}

// Signs the repo's import at auth, the driver's pin of the store it comes into.
func SignEvsImported(sign EvsSignFunction, repoId Id, auth *bridge.AuthPin, args *EvsImportedArgs) (*protocol.EvsImported, error) {
	if sign == nil {
		return nil, fmt.Errorf("%w: no signer", ErrEvsPushInvalid)
	}
	digest := sha256.Sum256(args.Refs)
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.EvsReseed{
		RepoId: repoId.Bytes(), IncidentId: args.MigrationId.Bytes(),
		Import: &protocol.EvsReseedImport{
			SourceGenesisSha256: args.SourceGenesisSha256, ExportTimeMs: args.ExportTime.UnixMilli(),
			RefCount: uint64(len(args.Refs) / evsImportedRowSize), RefsSha256: digest[:], Auth: auth,
		},
	})
	if err != nil {
		return nil, err
	}
	signed, err := sign(evsReseedPurpose, bridge.SignedType_SIGNED_EVS_RESEED, body, nil)
	if err != nil {
		return nil, err
	}
	statement, err := proto.MarshalOptions{Deterministic: true}.Marshal(signed)
	if err != nil {
		return nil, err
	}
	imported := &protocol.EvsImported{Statement: statement, Refs: args.Refs}
	if _, err := ParseEvsImported(imported, int64(proto.Size(imported))); err != nil {
		return nil, err
	}
	return imported, nil
}

// The driver's act: signs the arriving repo's import and files it. A repeat signs again, which evs takes in place of
// the one before while the repo arrives.
func (self *EvsRepo) FileImported(ctx context.Context, args *EvsImportedArgs) error {
	state, err := self.client.verifier.config()
	if err != nil {
		return err
	}
	auth := state.Pin()
	if len(auth.GetChain()) != sha256.Size {
		return fmt.Errorf("%w: the store's verified authorization pin", ErrEvsNoConfig)
	}
	imported, err := SignEvsImported(self.client.args.Sign, self.repoId, auth, args)
	if err != nil {
		return err
	}
	return self.fileImported(ctx, args.MigrationId, imported)
}

// Files imported under migrationId, the move the repo arrives by.
func (self *EvsRepo) fileImported(ctx context.Context, migrationId Id, imported *protocol.EvsImported) error {
	return self.client.http.callMessage(ctx, &evsCall{
		route:  "POST /evs/v1/repos/{repo_id}/migrate",
		method: http.MethodPost,
		path:   "/evs/v1/repos/" + evsUrlId(self.repoId) + "/migrate?migration=" + evsUrlId(migrationId),
		repoId: self.repoId,
		role:   evsScopeAdmin,
		body:   &protocol.EvsMigrateRequest{Imported: imported},
		retry:  true,
	}, &protocol.EvsPushReply{})
}

// The carried row: files at destination, as it was signed, the import that source keeps of the repo, which arrives there by
// the whole move migrationId with its log. One that does not parse, or that the destination refuses as invalid, as a store
// from before imports does, stays behind and the move goes on: the repo itself is whole. Any other failure stops the move
// at this step, to be tried again, since nobody files one once the repo is active.
func carryEvsImported(ctx context.Context, source *EvsClient, destination *EvsRepo, migrationId Id) error {
	repoId := destination.repoId
	stays := func(err error) error {
		source.log.Warningf("[evs]the import of repo %s does not go along with its move, and a device that read past its export will refuse the repo: %v", repoId, err)
		return nil
	}
	// any ref of the repo will do, one with no head included: the statement is the whole repo's
	imported, err := source.readImported(ctx, repoId, EvsErasureRefId(repoId))
	switch {
	case errors.Is(err, errEvsImportUntold), IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_MOVED):
		// a source from before imports took none, and one that freed the repo did so after a run that filed it
		return nil
	case errors.Is(err, ErrEvsReplyInvalid):
		return stays(err)
	case err != nil:
		return fmt.Errorf("read the import repo %s came by: %w", repoId, err)
	case imported == nil:
		return nil
	}
	err = destination.fileImported(ctx, migrationId, imported)
	switch {
	case IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND):
		// the repo arrived already: a run whose own record was lost activated it, after this
		return nil
	case IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_INVALID):
		return stays(err)
	case err != nil:
		return fmt.Errorf("carry the import repo %s came by: %w", repoId, err)
	}
	return nil
}

// What evs keeps of the repo's import, nil where it says it keeps none, errEvsImportUntold where it says neither.
func (self *EvsClient) readImported(ctx context.Context, repoId Id, refId Id) (*protocol.EvsImported, error) {
	_, objects, err := self.sendReadResumed(ctx, &evsCall{
		route:  "POST /evs/v1/repos/{repo_id}/read",
		method: http.MethodPost,
		path:   "/evs/v1/repos/" + evsUrlId(repoId) + "/read",
		repoId: repoId,
		role:   evsScopeRead,
		retry:  true,
	}, &protocol.EvsReadRequest{RefId: refId.Bytes(), Imported: true}, nil)
	if err != nil {
		return nil, err
	}
	defer objects.close()
	id := hex.EncodeToString(repoId.Bytes())
	blob := objects.objects[evsReadObjectKey{kind: protocol.EvsReadObjectKind_EVS_READ_OBJECT_IMPORTED, id: id}]
	if blob == nil {
		if !objects.missing[id] {
			return nil, errEvsImportUntold
		}
		return nil, nil
	}
	if self.settings.ImportedMaxByteCount < blob.Size() {
		return nil, fmt.Errorf("%w: an import's refs of %d bytes", ErrEvsReplyInvalid, blob.Size())
	}
	data, err := io.ReadAll(blob.Reader())
	if err != nil {
		return nil, err
	}
	imported := &protocol.EvsImported{}
	if err := proto.Unmarshal(data, imported); err != nil {
		return nil, fmt.Errorf("%w: an import that does not parse", ErrEvsReplyInvalid)
	}
	return imported, nil
}

// Why the import that might explain a head is not known: the ask for it, or for the heads it is judged on, had no answer,
// or its statement stays above this device's log. It wraps no cause, so that nothing takes a fork told with it for a
// failure to try again.
type evsImportUnanswered struct {
	cause error
	at    time.Time
	// the read that asked had lost its caller, so the next read is to be told, however much later it comes. Under the pin
	// store's lock once noted
	untold bool
}

// The words told beside the fork, the cause at their end.
func (self *evsImportUnanswered) Error() string {
	return fmt.Sprintf("the ask for an import that would explain it came to nothing: %v", self.cause)
}

// The refusal of a repo's head that does not extend its pin, with what became of the ask for an import where that is why
// none explains it.
func (self *EvsClient) headForked(repoId Id) error {
	if unanswered := self.pins.importUnanswered(repoId, self.clock.Now(), self.settings.ImportAskAgainInterval); unanswered != nil {
		return fmt.Errorf("%w: %w", ErrEvsHeadForked, unanswered)
	}
	return ErrEvsHeadForked
}

// Notes that the repo's import could not be learned, for cause, by an ask made at askedAt. Where that is the end of ctx,
// the caller's own, it is the caller's error alone, within the bound of the file header's unanswered row. storeCount is
// importStores' at the ask: where the client has left that store since, its silence says nothing of the head that the
// store in use serves, and the read is stale.
func (self *EvsClient) importNotLearned(ctx context.Context, repoId Id, storeCount uint64, askedAt time.Time, cause error) error {
	if self.pins.importStores() != storeCount {
		if err := ctx.Err(); err != nil {
			return err
		}
		return ErrEvsReadStale
	}
	now := self.clock.Now()
	left := ctx.Err() != nil
	if err := ctx.Err(); err != nil {
		// a device that slept meanwhile held no ask open for longer than one may stand
		stood := min(max(0, now.Sub(askedAt)), self.settings.ImportAskTimeout)
		if self.pins.addImportLeft(repoId, storeCount, stood) < self.settings.AuthPinWaitTimeout {
			return fmt.Errorf("evs: a repo's import was not learned before the read's end: %w", err)
		}
	}
	unanswered := &evsImportUnanswered{cause: cause, at: now, untold: left}
	self.log.Warningf("[evs]repo %s: a head stands to be judged with no import: %v", repoId, cause)
	self.pins.noteImportUnanswered(repoId, storeCount, unanswered)
	return unanswered
}

// The end of the caller whose read another context does (evsReadShares.reply), a time.Time.
type evsImportCallerEndKey struct{}

// workCtx, which outlives the caller that began its work, with that caller's own end for an ask for an import to be bounded
// by: what a store holds open uses up no more of a shared read's caller's time than of one that reads alone.
func evsWithImportCallerEnd(workCtx context.Context, callerEnd time.Time) context.Context {
	return context.WithValue(workCtx, evsImportCallerEndKey{}, callerEnd)
}

// ctx within one ask's bound, and what lets go of it: see the file header's unanswered row.
func (self *EvsClient) importAskContext(ctx context.Context) (context.Context, func()) {
	timeout := self.settings.ImportAskTimeout
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline, ok = ctx.Value(evsImportCallerEndKey{}).(time.Time)
	}
	if ok {
		if left := deadline.Sub(self.clock.Now()); 0 < left {
			timeout = min(timeout, left/2)
		}
	}
	askCtx, cancel := context.WithCancel(ctx)
	stop := self.clock.AfterFunc(timeout, cancel)
	return askCtx, func() {
		stop()
		cancel()
	}
}

// readImported within the ask's bound.
func (self *EvsClient) askImported(ctx context.Context, repoId Id, refId Id) (*protocol.EvsImported, error) {
	askCtx, end := self.importAskContext(ctx)
	defer end()
	return self.readImported(askCtx, repoId, refId)
}

// The heads of the store in use, which an import's lower row judges a pin on: listed for the first pin that asks, and
// taken unverified, as what is learned of them only keeps a pin where it is.
type evsImportHeads struct {
	client *EvsClient
	repoId Id
	// by ref, a ref with no version left out; nil before the listing
	refIdHeads map[Id]*protocol.EvsHeadSummary
	// when the last ask was made
	askedAt time.Time
}

// Lists the heads.
func (self *evsImportHeads) list(ctx context.Context) error {
	self.askedAt = self.client.clock.Now()
	askCtx, end := self.client.importAskContext(ctx)
	defer end()
	reply, _, err := self.client.Repo(self.repoId).listRefHeads(askCtx, nil)
	if err != nil {
		return err
	}
	refIdHeads := map[Id]*protocol.EvsHeadSummary{}
	for _, head := range reply.GetRefs() {
		refId, err := IdFromBytes(head.GetRefId())
		if err != nil {
			return fmt.Errorf("%w: a listed ref's id", ErrEvsReplyInvalid)
		}
		refIdHeads[refId] = head
	}
	self.refIdHeads = refIdHeads
	return nil
}

// Whether the store goes on from pin, which lies past version, the export's of its ref with chain: its head is the pin's,
// or lies past it on the pin's history. That is read on the shorter way, from the export's version to the pin or from the
// pin to the head, a page of the log at a time, each within an ask's bound.
func (self *evsImportHeads) goOnFrom(ctx context.Context, pin *EvsPin, version uint64, chain [sha256.Size]byte) (bool, error) {
	if self.refIdHeads == nil {
		if err := self.list(ctx); err != nil {
			return false, err
		}
	}
	head := self.refIdHeads[pin.RefId]
	if head.GetVersion() < pin.Version {
		return false, nil
	}
	headChain, err := EvsChainFromBytes(head.GetChain())
	if err != nil {
		return false, fmt.Errorf("%w: a listed head's chain", ErrEvsReplyInvalid)
	}
	since, through, reached := version, pin.Version, pin.Chain
	if head.GetVersion()-pin.Version < pin.Version-version {
		since, chain, through, reached = pin.Version, pin.Chain, head.GetVersion(), headChain
	}
	verifier := self.client.verifier
	for since < through {
		next := since + min(through-since, verifier.movedFoldPageCount())
		self.askedAt = self.client.clock.Now()
		pageCtx, end := self.client.importAskContext(ctx)
		chain, err = verifier.foldMoved(pageCtx, self.repoId, pin.RefId, since, chain, next, nil)
		end()
		if err != nil {
			return false, err
		}
		since = next
	}
	return chain == reached, nil
}

// The version of the ref's pin as request leaves, for takeImportServed; the largest where the pins are not loaded, so that
// the pin held as the answer comes judges it alone.
func (self *EvsClient) importPinAsked(repoId Id, request *protocol.EvsReadRequest) uint64 {
	refId, err := IdFromBytes(request.GetRefId())
	if err != nil || self.pins == nil {
		return math.MaxUint64
	}
	version, known := self.pins.heldPinVersion(repoId, refId)
	if !known {
		return math.MaxUint64
	}
	return version
}

// Settles the repo's import where this reply is the first to show it: see the file header. pinAsked is importPinAsked's as
// the request left. True when the pin of the ref read fell, so the reply was asked at a pin that no longer stands and is
// read again.
func (self *EvsClient) takeImportServed(ctx context.Context, repoId Id, request *protocol.EvsReadRequest, pinAsked uint64, reply *evsReadReply) (bool, error) {
	refId, err := IdFromBytes(request.GetRefId())
	if err != nil || self.verifier == nil || reply.head == nil {
		return false, nil
	}
	var migrationId *Id
	if reply.moved != nil {
		boundary := self.MovedBoundary(repoId, refId)
		if boundary == nil {
			return false, nil
		}
		migrationId = &boundary.MigrationId
	}
	fell, err := self.takeImport(ctx, repoId, refId, migrationId, func() (bool, error) {
		if migrationId != nil {
			settled, err := self.pins.importSettled(repoId, *migrationId)
			return !settled, err
		}
		pin, held, err := self.pins.Pin(repoId, refId)
		return err == nil && held && reply.head.GetVersion() < min(pin.Version, pinAsked) && !self.pins.importAsked(repoId), err
	})
	if unanswered := (*evsImportUnanswered)(nil); errors.As(err, &unanswered) {
		// the reader's own check judges the head, as with no import
		return false, nil
	}
	return fell, err
}

// Settles the repo's import, if evs keeps one this device has not settled, where a listed head forks from a pin and is
// about to be refused: true when the ref's pin fell, so the read is stale. An ask with no answer is no error here: the
// head is refused, in headForked's words.
func (self *EvsClient) takeImportForked(ctx context.Context, repoId Id, refId Id) (bool, error) {
	fell, err := self.takeImport(ctx, repoId, refId, nil, func() (bool, error) {
		pins, err := self.pins.Pins(&repoId)
		if err != nil || self.pins.importAsked(repoId) {
			return false, err
		}
		return 0 < len(pins) || 0 < len(self.mirroredPins(repoId)), nil
	})
	if unanswered := (*evsImportUnanswered)(nil); errors.As(err, &unanswered) {
		return false, nil
	}
	return fell, err
}

// How far this device's mirror holds each ref of the repo, as pins: none where it has no mirror, or one that does not read,
// which its own sync reports and no read of the repo waits on.
func (self *EvsClient) mirroredPins(repoId Id) []*EvsPin {
	mirror, err := self.Mirror(repoId)
	if err != nil {
		self.log.Warningf("[evs]the mirror of repo %s: %v", repoId, err)
		return nil
	}
	refs, err := mirror.Refs()
	if err != nil {
		self.log.Warningf("[evs]the mirror of repo %s: %v", repoId, err)
		return nil
	}
	pins := []*EvsPin{}
	for _, ref := range refs {
		if ref.Version != 0 {
			pins = append(pins, &EvsPin{RepoId: repoId, RefId: ref.RefId, Version: ref.Version, Chain: ref.Chain})
		}
	}
	return pins
}

// Settles the repo's import once due says one may stand, one read of the repo at a time; an *evsImportUnanswered where it
// is not known. Another repo's ask, which its store may hold open, holds none of this one's reads.
func (self *EvsClient) takeImport(ctx context.Context, repoId Id, refId Id, migrationId *Id, due func() (bool, error)) (bool, error) {
	// the first use of the pins may be this read's: what an import settled of them stands with the store they are bound to
	if err := self.pins.bind(); err != nil {
		return false, err
	}
	storeCount := self.pins.importStores()
	// counted before the first look, so that what another read settles from here on shows
	before := self.pins.reseedCount(repoId, refId)
	if ok, err := due(); err != nil || !ok {
		return false, err
	}
	if settling, _ := ctx.Value(evsImportSettlingKey{}).(bool); settling {
		// what is kept aside is read from this device alone: the store in use holds none of it, and this read's own
		// settlement holds the turn
		return false, errEvsImportSettling
	}
	recent := func() *evsImportUnanswered {
		return self.pins.tellImportUnanswered(repoId, self.clock.Now(), self.settings.ImportAskAgainInterval)
	}
	if unanswered := recent(); unanswered != nil {
		return false, unanswered
	}
	turn := self.pins.importTurn(repoId)
	select {
	case turn <- struct{}{}:
		defer func() { <-turn }()
	case <-ctx.Done():
		// the read that holds the turn judges its own head, and its ask is bounded
		return false, ctx.Err()
	}
	if unanswered := recent(); unanswered != nil {
		return false, unanswered
	}
	if self.pins.importStores() != storeCount {
		// while this one waited, the client left the store that served its head
		return false, ErrEvsReadStale
	}
	if ok, err := due(); err != nil || !ok {
		// another read settled it while this one waited: where that lowered the ref, this read is stale, and where evs
		// keeps no import, or the ref's pin stood, its own check judges the head
		return err == nil && self.pins.reseedCount(repoId, refId) != before, err
	}
	if err := self.settleImport(ctx, repoId, refId, storeCount, migrationId); err != nil {
		return false, err
	}
	return self.pins.reseedCount(repoId, refId) != before, nil
}

// The ask, verify, lower and once rows, under the repo's import turn. storeCount is importStores' as the head was read, and
// migrationId the merge the read showed, nil for a head below its pin with no EvsMoved.
func (self *EvsClient) settleImport(ctx context.Context, repoId Id, refId Id, storeCount uint64, migrationId *Id) error {
	pins, err := self.pins.Pins(&repoId)
	if err != nil {
		return err
	}
	applied := []*EvsPin{}
	if evsImportedApplied != nil {
		if applied, err = evsImportedApplied(self, repoId); err != nil {
			return err
		}
	}
	applied = append(applied, self.mirroredPins(repoId)...)
	now := self.clock.Now()
	if len(pins) == 0 && len(applied) == 0 {
		if migrationId == nil {
			// the repo's pins went while this read waited
			return nil
		}
		return self.pins.keepImport(repoId, &EvsImportTaken{MigrationId: *migrationId, At: now, Settled: true})
	}
	imported, err := self.askImported(ctx, repoId, refId)
	if err != nil {
		return self.importNotLearned(ctx, repoId, storeCount, now, err)
	}
	if imported == nil {
		self.pins.forgetImportWithheld(repoId)
		if migrationId == nil {
			self.pins.noteImportAsked(repoId, storeCount)
			return nil
		}
		if self.pins.importStores() != storeCount {
			// one of the two stores showed the merge and the other may have said this, and what is kept here is kept for good
			return ErrEvsReadStale
		}
		return self.pins.keepImport(repoId, &EvsImportTaken{MigrationId: *migrationId, At: now, Settled: true})
	}
	refused := func(err error) error {
		// the caller's own check then refuses the head, and alarms
		self.log.Warningf("[evs]the import served for repo %s is refused: %v", repoId, err)
		self.pins.forgetImportWithheld(repoId)
		self.pins.noteImportAsked(repoId, storeCount)
		return nil
	}
	statement, err := ParseEvsImported(imported, self.settings.ImportedMaxByteCount)
	if err != nil {
		return refused(err)
	}
	if statement.RepoId != repoId || migrationId != nil && statement.MigrationId != *migrationId {
		return refused(fmt.Errorf("%w: an import of another repo or move", ErrEvsStatementRefused))
	}
	if settled, err := self.pins.importSettled(repoId, statement.MigrationId); err != nil || settled {
		self.pins.noteImportAsked(repoId, storeCount)
		return err
	}
	state, err := self.verifier.config()
	if err != nil {
		return err
	}
	if err := statement.Verify(state); errors.Is(err, ErrGkmAuthAhead) {
		// this device's log has yet to reach the pin, and the next read asks again, until it had its time to
		if self.settings.AuthPinWaitTimeout <= now.Sub(self.pins.importAheadSince(repoId, storeCount, now)) {
			return self.importNotLearned(ctx, repoId, storeCount, now, err)
		}
		return err
	} else if err != nil {
		return refused(err)
	}
	taken := &EvsImportTaken{
		MigrationId: statement.MigrationId, SourceGenesisSha256: statement.SourceGenesisSha256, ExportTime: statement.ExportTime, At: now,
	}
	// a stop between the plan and its end keeps what fell already
	if begun, err := self.pins.importOf(repoId, statement.MigrationId); err != nil {
		return err
	} else if begun != nil {
		taken = begun
	}
	taken.ErasureVersion, _, _ = statement.Ref(EvsErasureRefId(repoId))
	heads := &evsImportHeads{client: self, repoId: repoId}
	lowered := []*EvsPin{}
	for _, pin := range pins {
		version, chain, held := statement.Ref(pin.RefId)
		if !held {
			chain = EvsChainStart(repoId, pin.RefId)
		}
		switch {
		case version == pin.Version && chain != pin.Chain:
			return refused(fmt.Errorf("%w: another history of ref %s", ErrEvsHeadForked, pin.RefId))
		case pin.Version <= version:
			continue
		}
		if stands, err := heads.goOnFrom(ctx, pin, version, chain); err != nil {
			return self.importNotLearned(ctx, repoId, storeCount, heads.askedAt, err)
		} else if stands {
			continue
		}
		lowered = append(lowered, &EvsPin{RepoId: repoId, RefId: pin.RefId, Version: version, Chain: chain, PinnedAt: now})
		taken.Losses = slices.DeleteFunc(taken.Losses, func(loss *EvsImportLoss) bool { return loss.RefId == pin.RefId })
		taken.Losses = append(taken.Losses, &EvsImportLoss{RefId: pin.RefId, FromVersion: pin.Version, Version: version})
	}
	for _, ref := range applied {
		version, chain, held := statement.Ref(ref.RefId)
		if !held {
			chain = EvsChainStart(repoId, ref.RefId)
		}
		if ref.Version <= version || slices.ContainsFunc(taken.Losses, func(loss *EvsImportLoss) bool { return loss.RefId == ref.RefId }) {
			continue
		}
		if stands, err := heads.goOnFrom(ctx, ref, version, chain); err != nil {
			return self.importNotLearned(ctx, repoId, storeCount, heads.askedAt, err)
		} else if !stands {
			taken.Losses = append(taken.Losses, &EvsImportLoss{RefId: ref.RefId, FromVersion: ref.Version, Version: version})
		}
	}
	if self.pins.importStores() != storeCount {
		// the statement of one store, or its heads, judge no pin of the other's
		return ErrEvsReadStale
	}
	self.pins.forgetImportWithheld(repoId)
	if 0 < len(lowered) {
		if err := self.pins.keepImport(repoId, taken); err != nil {
			return err
		}
	}
	if evsImportedErasuresDue != nil {
		// also where no pin falls: this device's own ERASE raised none, unless its ref was read since
		if err := evsImportedErasuresDue(self, repoId, taken.ErasureVersion); err != nil {
			return err
		}
	}
	if 0 < len(lowered) && evsImportedAside != nil {
		if err := evsImportedAside(context.WithValue(ctx, evsImportSettlingKey{}, true), self, repoId, taken); err != nil {
			return fmt.Errorf("what this device made after the export of %s is not kept yet: %w", taken.ExportTime.Format(time.DateOnly), err)
		}
	}
	for _, pin := range lowered {
		// the epoch of the head the export held is not known here, and a floor at the first asks for every epoch's name
		if err := self.pins.lowerByReseed(pin, taken.MigrationId.Bytes(), now, 1); err != nil {
			return err
		}
		self.forgetRefHead(repoId, pin.RefId, pin.Version)
	}
	taken.Settled = true
	if err := self.pins.keepImport(repoId, taken); err != nil {
		return err
	}
	if 0 < len(taken.Losses) {
		self.log.Warningf("[evs]repo %s came back from an export of %s: %d refs end before what this device had read", repoId,
			taken.ExportTime.Format(time.RFC3339), len(taken.Losses))
		if evsImportedSettled != nil {
			evsImportedSettled(self, repoId, taken)
		}
	}
	return nil
}

// Where the pin store keeps what it settled, a file a repo.
const evsImportDirectory = "imports/"

// The ERASEs a device keeps of a repo, and those an import predates (evs_erase_kept.go), a file each under the repo's id.
const (
	evsHeldErasureDirectory = "erasures/"
	evsDueErasureDirectory  = "erasures-due/"
)

// The repo's imports as this device settled them, oldest first.
func (self *EvsPinStore) Imports(repoId Id) ([]*EvsImportTaken, error) {
	if err := self.load(); err != nil {
		return nil, err
	}
	return self.loadedImports(repoId), nil
}

// Imports of a store that is loaded, for a caller that holds writeLock.
func (self *EvsPinStore) loadedImports(repoId Id) []*EvsImportTaken {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	imports := []*EvsImportTaken{}
	for _, taken := range self.repoIdImports[repoId] {
		imports = append(imports, taken.clone())
	}
	return imports
}

// The repos whose import took versions this device had read, each with what it lost, for the person.
func (self *EvsPinStore) ImportLosses() (map[Id][]*EvsImportTaken, error) {
	if err := self.load(); err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	losses := map[Id][]*EvsImportTaken{}
	for repoId, imports := range self.repoIdImports {
		for _, taken := range imports {
			if 0 < len(taken.Losses) {
				losses[repoId] = append(losses[repoId], taken.clone())
			}
		}
	}
	return losses, nil
}

// What was planned or settled of one import of the repo, nil for none.
func (self *EvsPinStore) importOf(repoId Id, migrationId Id) (*EvsImportTaken, error) {
	imports, err := self.Imports(repoId)
	if err != nil {
		return nil, err
	}
	for _, taken := range imports {
		if taken.MigrationId == migrationId {
			return taken, nil
		}
	}
	return nil, nil
}

// The once row's question.
func (self *EvsPinStore) importSettled(repoId Id, migrationId Id) (bool, error) {
	taken, err := self.importOf(repoId, migrationId)
	return taken != nil && taken.Settled, err
}

// Keeps taken, durably, in place of what was kept of the same import: the imports stand in the order they came.
func (self *EvsPinStore) keepImport(repoId Id, taken *EvsImportTaken) error {
	return self.changeImports(repoId, func(imports []*EvsImportTaken) ([]*EvsImportTaken, bool) {
		if at := slices.IndexFunc(imports, func(held *EvsImportTaken) bool { return held.MigrationId == taken.MigrationId }); 0 <= at {
			imports[at] = taken.clone()
			return imports, true
		}
		return append(imports, taken.clone()), true
	})
}

// Counts the tip a mount kept of refId, a ref the import of migrationId took versions of, with what that import kept,
// once.
func (self *EvsPinStore) countKeptTip(repoId Id, migrationId Id, refId Id) error {
	return self.changeImports(repoId, func(imports []*EvsImportTaken) ([]*EvsImportTaken, bool) {
		for _, taken := range imports {
			for _, loss := range taken.Losses {
				if taken.MigrationId == migrationId && loss.RefId == refId && !loss.TipKept {
					loss.TipKept = true
					taken.KeptCount += 1
					return imports, true
				}
			}
		}
		return imports, false
	})
}

// Keeps what change makes of the repo's imports, durably, one change at a time; nothing where it answers false.
func (self *EvsPinStore) changeImports(repoId Id, change func(imports []*EvsImportTaken) ([]*EvsImportTaken, bool)) error {
	return retryStaleSidecarStore(context.Background(), self.store, func() error {
		batch := NewSidecarStoreBatch(self.store)
		if err := self.load(); err != nil {
			return err
		}
		self.writeLock.Lock()
		defer self.writeLock.Unlock()
		imports, changed := change(self.loadedImports(repoId))
		if !changed {
			return nil
		}
		data, err := json.Marshal(imports)
		if err != nil {
			return err
		}
		batch.Put(self.store, evsImportDirectory+repoId.String(), data)
		if err := batch.Commit(); err != nil {
			return err
		}
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.repoIdImports[repoId] = imports
		return nil
	})
}

// Every repo's kept imports, for load.
func (self *EvsPinStore) loadImports() (map[Id][]*EvsImportTaken, error) {
	entries, err := self.store.List(evsImportDirectory)
	if err != nil {
		return nil, err
	}
	repoIdImports := map[Id][]*EvsImportTaken{}
	for _, entry := range entries {
		repoId, err := ParseId(strings.TrimPrefix(entry.Name, evsImportDirectory))
		if err != nil {
			continue
		}
		data, err := self.readFile(entry.Name)
		if err != nil {
			return nil, err
		}
		imports := []*EvsImportTaken{}
		if err := json.Unmarshal(data, &imports); err != nil {
			return nil, fmt.Errorf("%w: a repo's imports do not parse", ErrSidecarStoreFailed)
		}
		repoIdImports[repoId] = imports
	}
	return repoIdImports, nil
}

// The newest import of the repo this device settled under a driver's statement, and the last version of the erasure ref
// that the exports of all of them held, up to which every store the repo was in numbers its ERASEs alike: a later version
// is another ERASE in each. False with none settled.
func (self *EvsPinStore) importedErasures(repoId Id) (migrationId Id, version uint64, imported bool, err error) {
	imports, err := self.Imports(repoId)
	if err != nil {
		return Id{}, 0, false, err
	}
	for _, taken := range imports {
		if !taken.Settled || len(taken.SourceGenesisSha256) == 0 {
			// a merge of a store that stands took no version back
			continue
		}
		if !imported || taken.ErasureVersion < version {
			version = taken.ErasureVersion
		}
		migrationId, imported = taken.MigrationId, true
	}
	return migrationId, version, imported, nil
}

// One import's loss of one ref.
type evsImportLost struct {
	taken *EvsImportTaken
	loss  *EvsImportLoss
}

// Every loss of a ref past a settled import, oldest first, the import since and those before it left out where it is not
// nil.
func (self *EvsPinStore) importLosses(repoId Id, refId Id, since *Id) ([]*evsImportLost, error) {
	imports, err := self.Imports(repoId)
	if err != nil {
		return nil, err
	}
	if since != nil {
		at := slices.IndexFunc(imports, func(taken *EvsImportTaken) bool { return taken.MigrationId == *since })
		imports = imports[at+1:]
	}
	losses := []*evsImportLost{}
	for _, taken := range imports {
		for _, loss := range taken.Losses {
			if taken.Settled && loss.RefId == refId {
				losses = append(losses, &evsImportLost{taken: taken, loss: loss})
			}
		}
	}
	return losses, nil
}

// Forgets every such answer: the client reaches another store.
func (self *EvsPinStore) forgetImportAsked() {
	if !self.bound.Load() {
		// not opened yet: no answer to forget
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.importStoreCount += 1
	clear(self.repoIdImportAsked)
	clear(self.repoIdImportUnanswered)
	clear(self.repoIdImportAhead)
	clear(self.repoIdImportLeft)
}

// The repo's turn to settle its import, which the read that puts one into it holds until it takes that out.
func (self *EvsPinStore) importTurn(repoId Id) chan struct{} {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	turn := self.repoIdImportTurn[repoId]
	if turn == nil {
		turn = make(chan struct{}, 1)
		self.repoIdImportTurn[repoId] = turn
	}
	return turn
}

// How often they were forgotten: what an ask learns is noted only where that is as it was when the ask was made.
func (self *EvsPinStore) importStores() uint64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.importStoreCount
}

// The repo's last ask that had no answer, nil for none within again before now that somebody was told of.
func (self *EvsPinStore) importUnanswered(repoId Id, now time.Time, again time.Duration) *evsImportUnanswered {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	unanswered := self.repoIdImportUnanswered[repoId]
	if unanswered == nil || !unanswered.untold && again <= now.Sub(unanswered.at) {
		return nil
	}
	return unanswered
}

// The same for a read that is told of it, by which one that nobody was told of counts as asked now.
func (self *EvsPinStore) tellImportUnanswered(repoId Id, now time.Time, again time.Duration) *evsImportUnanswered {
	unanswered := self.importUnanswered(repoId, now, again)
	if unanswered == nil {
		return nil
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if unanswered.untold {
		unanswered = &evsImportUnanswered{cause: unanswered.cause, at: now}
		self.repoIdImportUnanswered[repoId] = unanswered
	}
	return unanswered
}

// Notes such an ask, made at storeCount of importStores, in memory alone.
func (self *EvsPinStore) noteImportUnanswered(repoId Id, storeCount uint64, unanswered *evsImportUnanswered) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.importStoreCount == storeCount {
		self.repoIdImportUnanswered[repoId] = unanswered
	}
}

// Since when the repo's import is signed above this device's log: now, where it is the first time, or where the client has
// left the store asked at storeCount of importStores.
func (self *EvsPinStore) importAheadSince(repoId Id, storeCount uint64, now time.Time) time.Time {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.importStoreCount != storeCount {
		return now
	}
	if _, ok := self.repoIdImportAhead[repoId]; !ok {
		self.repoIdImportAhead[repoId] = now
	}
	return self.repoIdImportAhead[repoId]
}

// How long the asks for the repo's import that ended with their callers stood open in all, with one more that stood so,
// made at storeCount of importStores: that one alone, where the client has left the store.
func (self *EvsPinStore) addImportLeft(repoId Id, storeCount uint64, stood time.Duration) time.Duration {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.importStoreCount != storeCount {
		return stood
	}
	self.repoIdImportLeft[repoId] += stood
	return self.repoIdImportLeft[repoId]
}

// Forgets both: the import was judged, or evs keeps none.
func (self *EvsPinStore) forgetImportWithheld(repoId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.repoIdImportAhead, repoId)
	delete(self.repoIdImportLeft, repoId)
}

// Whether evs already answered, since the store opened, that it keeps no import of the repo this device could take.
func (self *EvsPinStore) importAsked(repoId Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.repoIdImportAsked[repoId]
}

// Notes that answer to an ask made at storeCount of importStores, in memory alone.
func (self *EvsPinStore) noteImportAsked(repoId Id, storeCount uint64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.importStoreCount == storeCount {
		self.repoIdImportAsked[repoId] = true
	}
}
