//go:build !ios_extension

// Remote mail's wire (D-MAIL-22; STORAGE-814.md T60 and section 7's reading: JSON between devices, end to end
// encrypted, with no proto, fence or §2.8 row): POST /mail/v1/remote/<call> on the receiver's evs/store, its body the
// call's JSON, at most MailRemoteSettings.RequestMaxByteCount.
//
//	reply   200: a u32be length, the reply's JSON of that many bytes, at most ReplyJsonMaxByteCount, then the body
//	        to the stream's end, at most ReplyBodyMaxByteCount: a read's message text, read_sent's message and
//	        read_sent_picture's copy, empty for every other call.
//	        The body streams on the wire: the paired device reads it into its cache's file or the result's text,
//	        never more than the bound. The receiver writes it from the text its own read parsed, which that read
//	        holds whole within MailSettings.ReadMaxByteCount; writing it from the message's blob through the Blobs
//	        streaming seals is not built. An attachment's is its bytes, its transfer encoding undone
//	error   any other status: mailRemoteError as plain JSON, its code one of mailRemoteCode*, naming no input. A
//	        message absent from what reads of its month says so beside the code, which a device that knows no such
//	        word reads as absent
//
// A message's IndexEntry crosses as its proto bytes inside the JSON, so it is the entry ingest sealed, byte for byte.
// Every other value is the call's Go result as JSON, which the sdk's C ABI carries alike.
//
// The apps' calls (D-SDK-41; STORAGE-814.md T63) cross alike: a vault entry, its one-time auth and its Used at as
// their proto bytes, the vault's readers being the mailbox owner's consented devices on both ends (the receiver checks
// the paired device's consent at each vault and code call); a burner's creation and its rotation carry the effect key the
// paired device's gate reserved, as alias_create does.
//
// The send calls (owner decision 816's answer 25, D-MAIL-22, QD-1683; STORAGE-814.md T77) cross alike. An internet
// send, or a tainted run's, carries the effect key the paired device's gate reserved for its mail_send use and the
// approval's not_after, and its route is MailRemoteSendMode's, which mailRemoteSendModeFor alone decides from
// whether each end proves: send, the receiver queueing its own signed o/ entry (receiver_outbox), or file_sent, the
// receiver keeping the sent copy, depositing the member part and filing or/ queued under the key, its reply's body
// the message as it leaves, which the paired desktop proves itself, filing each outcome by file_outcomes and each DSN
// by file_dsn (paired_proves). A record crosses as MailOutcomeRecord's proto bytes, so each domain's recipient progress
// crosses with it. check_send and send_result are the receiver's CheckSend and SendResult, their answers as JSON.
// taken_back asks of a send's draft whether the person took that very mail back (mail_send_taken_back.go).
// send_file brings a send's files first, in parts, which a send then names (mail_remote_files.go).

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The bytes of a reply's JSON length: a format value.
const mailRemoteFrameLengthByteCount = 4

// The codes a remote mail refusal names. Format values both ends share.
const (
	// The peer is no paired device of this island, or the island's policy does not let that device do the call.
	mailRemoteCodeRefused = "refused"
	// The call's JSON is out of shape.
	mailRemoteCodeInvalid = "invalid"
	// The receiver's mail cannot serve now: nothing bound, no mailbox or no mailcfg yet.
	mailRemoteCodeUnavailable = "unavailable"
	// The receiver holds no mail repos: it is no longer the receiver.
	mailRemoteCodeNotReceiver = "not_receiver"
	// No message of the mailbox has the id named.
	mailRemoteCodeAbsent = "absent"
	// The message is past what a read holds.
	mailRemoteCodeTooLarge = "too_large"
	// The receiver does not show that picture of a message (ErrMailSentPicture).
	mailRemoteCodePicture = "picture"
	// The receiver loads no pictures from the web (ErrMailSentPicturesOff).
	mailRemoteCodeNoPictures = "no_pictures"
	// The receiver has no search engine
	mailRemoteCodeNoSearch = "no_search"
	// A send names a recipient outside the network, and neither the receiver nor the paired device proves.
	mailRemoteCodeInternetSend = "internet_send"
	// The receiver's send mode is not the one the call assumed (mailRemoteSendModeFor): the paired device asks again.
	mailRemoteCodeSendMode = "send_mode"
	// No send a paired device proves stands filed under the effect key named.
	mailRemoteCodeNotFiled = "not_filed"
	// No send of the member's has the send_id named.
	mailRemoteCodeUnknownSend = "unknown_send"
	// The send named does not wait, so it is not taken back.
	mailRemoteCodeNotWaiting = "not_waiting"
	// An address is taken, or absent, or this device may not change it.
	mailRemoteCodeTaken     = "taken"
	mailRemoteCodeNoAddress = "no_address"
	mailRemoteCodeNoGrant   = "no_grant"
	// The act did nothing, provably.
	mailRemoteCodeNotDone = "not_done"
	// Whether the act happened is not known.
	mailRemoteCodeUncertain = "uncertain"
	// The receiver failed for a reason it does not say.
	mailRemoteCodeFailed = "failed"
	// The paired device is not a consented device of the mailbox's owner: the vault and its codes are not its to read.
	mailRemoteCodeNotConsented = "not_consented"
	// No vault entry stands at the id named, or an ERASE took it.
	mailRemoteCodeVaultAbsent = "vault_absent"
	// A local burner limit refused the burner: nothing was made.
	mailRemoteCodeBurnerLimit = "burner_limit"
	// The use's burner was made and burned since: a use makes one burner.
	mailRemoteCodeBurned = "burned"
	// The category's address was rotated already (ErrMailConfigRotated).
	mailRemoteCodeRotated = "rotated"
	// The group selected no longer stands at its address.
	mailRemoteCodeGroupChanged = "group_changed"
	// a file of the message is not at the receiver (ErrMailDraftFileAbsent), or the files are more than it takes
	mailRemoteCodeNoFile        = "no_file"
	mailRemoteCodeFilesTooLarge = "files_too_large"
	// forwarding: the target cannot take it, a source is none of the member's, or none is confirmed (mail_forward_status.go)
	mailRemoteCodeForwardAddress = "forward_address"
	mailRemoteCodeForwardSource  = "forward_source"
	mailRemoteCodeForwardNone    = "forward_none"
)

// The apps' remote calls (D-SDK-41; STORAGE-814.md T63), each a route under MailRemoteRoutePrefix beside
// mail_remote.go's: identifiers, format values both ends share.
const (
	MailRemoteCallBurners           = "burners"
	MailRemoteCallBurnerCreate      = "burner_create"
	MailRemoteCallBurn              = "burn"
	MailRemoteCallBurnerPause       = "burner_pause"
	MailRemoteCallBurnerRotate      = "burner_rotate"
	MailRemoteCallVaultEntries      = "vault_entries"
	MailRemoteCallStoreCandidate    = "store_candidate"
	MailRemoteCallFillLogins        = "fill_logins"
	MailRemoteCallFillCredential    = "fill_credential"
	MailRemoteCallFillCopy          = "fill_copy"
	MailRemoteCallFillSave          = "fill_save"
	MailRemoteCallVaultEntry        = "vault_entry"
	MailRemoteCallVaultPut          = "vault_put"
	MailRemoteCallVaultUpdate       = "vault_update"
	MailRemoteCallVaultDelete       = "vault_delete"
	MailRemoteCallUsedAt            = "used_at"
	MailRemoteCallLoginEnd          = "login_end"
	MailRemoteCallUnchecked         = "unchecked"
	MailRemoteCallOneTimeCodes      = "one_time_codes"
	MailRemoteCallGroups            = "groups"
	MailRemoteCallGroupMemberAdd    = "group_member_add"
	MailRemoteCallGroupMemberRemove = "group_member_remove"
	MailRemoteCallPeople            = "people"
	// The mailbox's forwarding, and a write of it (mail_forward_remote.go): consented devices' alone, never cached
	MailRemoteCallForward    = "forward"
	MailRemoteCallForwardPut = "forward_put"
)

// The send calls (STORAGE-814.md T77), each a route under MailRemoteRoutePrefix beside send: identifiers, format values
// both ends share. None is cached: a send's mode, check, result and list are asked as they stand, and the rest are acts.
const (
	MailRemoteCallSendMode     = "send_mode"
	MailRemoteCallCheckSend    = "check_send"
	MailRemoteCallSendResult   = "send_result"
	MailRemoteCallCancelSend   = "cancel_send"
	MailRemoteCallSends        = "sends"
	MailRemoteCallTakenBack    = "taken_back"
	MailRemoteCallFileSent     = "file_sent"
	MailRemoteCallOutcomes     = "outcomes"
	MailRemoteCallFileOutcomes = "file_outcomes"
	MailRemoteCallFileDsn      = "file_dsn"
)

// Whether call is one of the send calls.
func mailRemoteSendCallKnown(call string) bool {
	switch call {
	case MailRemoteCallSendFile, MailRemoteCallSendMode, MailRemoteCallCheckSend, MailRemoteCallSendResult, MailRemoteCallSends,
		MailRemoteCallCancelSend, MailRemoteCallTakenBack, MailRemoteCallFileSent, MailRemoteCallOutcomes,
		MailRemoteCallFileOutcomes, MailRemoteCallFileDsn:
		return true
	}
	return false
}

// How a paired device's internet send goes (D-MAIL-22; QD-1683): a format value both ends share.
type MailRemoteSendMode string

const (
	// The receiver queues the send in its own outbox, an o/ entry it signs itself, which a prover host of its
	// member, the receiver among them, sends (§14.4, §15.10's step 4): a phone while its app is open.
	MailRemoteSendReceiverOutbox MailRemoteSendMode = "receiver_outbox"
	// The paired desktop proves the send itself (§14.5) and the receiver files its sent copy and or/ outcomes, so a
	// network whose receiver is a phone sends through a paired desktop.
	MailRemoteSendPairedProves MailRemoteSendMode = "paired_proves"
)

// The one choice of a paired device's internet send's route (D-MAIL-22's phone clause, adopted by QD-1683; owner
// decision 1090): a paired device that proves, a desktop, proves its own send where the receiver is a phone or a page,
// which would send only while it is open (receiverAlwaysOn false). Any other send waits in the outbox of a receiver that
// proves. Where neither proves, ErrMailRemoteSendInternet: the queued wait for a prover host is not built, so the send
// fails closed, nothing kept or queued. Both ends ask it with the same answers, the receiver of its own proving and the
// paired device of its own, so neither takes a route the other would not.
func mailRemoteSendModeFor(receiverProves bool, receiverAlwaysOn bool, pairedProves bool) (MailRemoteSendMode, error) {
	switch {
	case receiverProves && (receiverAlwaysOn || !pairedProves):
		return MailRemoteSendReceiverOutbox, nil
	case pairedProves:
		return MailRemoteSendPairedProves, nil
	}
	return "", ErrMailRemoteSendInternet
}

// The receiver's send mode is not the one the call assumed: it began or stopped proving between the paired device's
// send_mode and its send. Nothing was kept or queued; the paired device asks again.
var ErrMailRemoteSendModeChanged = errors.New("mail: the receiver's send mode changed: ask again")

// A filing call (outcomes, file_outcomes, file_dsn) names an effect key no proved send stands filed under at the
// receiver: nothing was read or written.
var ErrMailRemoteNotFiled = errors.New("mail: no proved send is filed under that key")

// Whether call is one of the apps' reads, which the paired device caches as mail_remote.go's reads are. The one-time
// codes are no such read: a code is the receiver's for now, and one kept would be stale by the time it showed.
func mailRemoteAppCallIsRead(call string) bool {
	switch call {
	case MailRemoteCallBurners, MailRemoteCallVaultEntries, MailRemoteCallVaultEntry, MailRemoteCallUsedAt, MailRemoteCallGroups,
		MailRemoteCallPeople:
		return true
	}
	return false
}

// Whether call is one of the apps' calls, a read or not.
func mailRemoteAppCallKnown(call string) bool {
	switch call {
	case MailRemoteCallBurnerCreate, MailRemoteCallBurn, MailRemoteCallBurnerPause, MailRemoteCallBurnerRotate, MailRemoteCallVaultPut, MailRemoteCallVaultUpdate,
		MailRemoteCallVaultDelete, MailRemoteCallLoginEnd, MailRemoteCallUnchecked, MailRemoteCallOneTimeCodes, MailRemoteCallFillLogins, MailRemoteCallFillCredential, MailRemoteCallFillCopy, MailRemoteCallFillSave, MailRemoteCallStoreCandidate, MailRemoteCallGroupMemberAdd, MailRemoteCallGroupMemberRemove,
		MailRemoteCallForward, MailRemoteCallForwardPut:
		return true
	}
	return mailRemoteAppCallIsRead(call)
}

// The receiver's burner limit refused a paired device's burner: what mail_burner.go reads as ErrMailBurnerLimit, which
// this file's legs do not all build. Nothing was made.
var errMailRemoteBurnerLimit = errors.New("mail: the receiver's burner limit refused the burner")

// A refusal's JSON.
type mailRemoteError struct {
	Code string `json:"code"`
	// absent's alone: part of the message's month does not read at the receiver, so it may stand all the same
	// (errMailViewMonthPart)
	Part bool `json:"part,omitempty"`
}

// The error the refusal stands for on the paired device (mailRemoteCodeError).
func (self *mailRemoteError) asError() error {
	if self.Code == mailRemoteCodeAbsent && self.Part {
		return fmt.Errorf("%w: %w", errMailViewMonthPart, ErrMailRemoteRefused)
	}
	return mailRemoteCodeError(self.Code)
}

// One call's reply as the paired device reads it: the JSON part, and the body, which the caller closes.
type MailRemoteReply struct {
	Json []byte
	Body io.ReadCloser
}

// Closes the body, if any.
func (self *MailRemoteReply) Close() error {
	if self == nil || self.Body == nil {
		return nil
	}
	return self.Body.Close()
}

// Writes a 200 reply: payload's length, payload, then body to its end, nil for none.
func writeMailRemoteReply(w http.ResponseWriter, payload []byte, body io.Reader) error {
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	header := binary.BigEndian.AppendUint32(nil, uint32(len(payload)))
	if _, err := w.Write(header); err != nil {
		return err
	}
	if _, err := w.Write(payload); err != nil {
		return err
	}
	if body == nil {
		return nil
	}
	_, err := io.Copy(w, body)
	return err
}

// Writes a refusal under status.
func writeMailRemoteError(w http.ResponseWriter, status int, code string) {
	writeMailRemoteRefusal(w, status, &mailRemoteError{Code: code})
}

// Writes refusal under status.
func writeMailRemoteRefusal(w http.ResponseWriter, status int, refusal *mailRemoteError) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(refusal)
}

// Reads a 200 reply's frame from body: its JSON, at most jsonMaxByteCount bytes, and the rest, which reads at most
// bodyMaxByteCount bytes before it answers an error. The caller closes body.
func readMailRemoteFrame(body io.Reader, jsonMaxByteCount int, bodyMaxByteCount int64) ([]byte, io.Reader, error) {
	header := make([]byte, mailRemoteFrameLengthByteCount)
	if _, err := io.ReadFull(body, header); err != nil {
		return nil, nil, fmt.Errorf("%w: a reply with no frame", ErrMailRemoteRefused)
	}
	length := binary.BigEndian.Uint32(header)
	if uint64(jsonMaxByteCount) < uint64(length) {
		return nil, nil, fmt.Errorf("%w: a reply past its bound", ErrMailRemoteRefused)
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(body, payload); err != nil {
		return nil, nil, fmt.Errorf("%w: a cut reply", ErrMailRemoteRefused)
	}
	return payload, &mailRemoteBoundedReader{reader: body, remaining: bodyMaxByteCount}, nil
}

// A body read past its bound answers an error rather than a short read, so nothing cut passes for whole.
type mailRemoteBoundedReader struct {
	reader    io.Reader
	remaining int64
}

// See io.Reader.
func (self *mailRemoteBoundedReader) Read(p []byte) (int, error) {
	if self.remaining < 0 {
		return 0, fmt.Errorf("%w: a reply's body past its bound", ErrMailRemoteRefused)
	}
	if int64(len(p)) > self.remaining+1 {
		p = p[:self.remaining+1]
	}
	n, err := self.reader.Read(p)
	self.remaining -= int64(n)
	if self.remaining < 0 {
		return 0, fmt.Errorf("%w: a reply's body past its bound", ErrMailRemoteRefused)
	}
	return n, err
}

// The sentinel a refusal's code stands for on the paired device, so the callers' own error mapping (MCP's among
// them) reads a remote refusal as it reads the local one.
func mailRemoteCodeError(code string) error {
	switch code {
	case mailRemoteCodeInvalid:
		return fmt.Errorf("%w: %w", ErrMailClientInvalid, ErrMailRemoteRefused)
	case mailRemoteCodeUnavailable:
		return fmt.Errorf("%w: %w", ErrMailUnbound, ErrMailRemoteRefused)
	case mailRemoteCodeNotReceiver:
		return fmt.Errorf("%w: %w", ErrMailOnReceiver, ErrMailRemoteRefused)
	case mailRemoteCodeAbsent:
		return fmt.Errorf("%w: %w", ErrMailViewEntryAbsent, ErrMailRemoteRefused)
	case mailRemoteCodeTooLarge:
		return fmt.Errorf("%w: %w", ErrMailStoreTooLarge, ErrMailRemoteRefused)
	case mailRemoteCodePicture:
		return fmt.Errorf("%w: %w", ErrMailSentPicture, ErrMailRemoteRefused)
	case mailRemoteCodeNoPictures:
		return fmt.Errorf("%w: %w", ErrMailSentPicturesOff, ErrMailRemoteRefused)
	case mailRemoteCodeNoSearch:
		return fmt.Errorf("%w: %w", ErrMailSearchUnavailable, ErrMailRemoteRefused)
	case mailRemoteCodeInternetSend:
		return ErrMailRemoteSendInternet
	case mailRemoteCodeSendMode:
		return fmt.Errorf("%w: %w", ErrMailRemoteSendModeChanged, ErrMailRemoteRefused)
	case mailRemoteCodeNotFiled:
		return fmt.Errorf("%w: %w", ErrMailRemoteNotFiled, ErrMailRemoteRefused)
	case mailRemoteCodeUnknownSend:
		return fmt.Errorf("%w: %w", ErrMailSendUnknown, ErrMailRemoteRefused)
	case mailRemoteCodeNotWaiting:
		return fmt.Errorf("%w: %w", ErrMailSendNotWaiting, ErrMailRemoteRefused)
	case mailRemoteCodeTaken:
		return fmt.Errorf("%w: %w", ErrMailConfigAddressTaken, ErrMailRemoteRefused)
	case mailRemoteCodeNoAddress:
		return fmt.Errorf("%w: %w", ErrMailConfigAddressAbsent, ErrMailRemoteRefused)
	case mailRemoteCodeNoGrant:
		return fmt.Errorf("%w: %w", ErrMailConfigNoGrant, ErrMailRemoteRefused)
	case mailRemoteCodeNotDone:
		return fmt.Errorf("%w: %w", ErrSidecarEffectNotDone, ErrMailRemoteRefused)
	case mailRemoteCodeUncertain:
		return fmt.Errorf("%w: %w", ErrMailConfigUncertain, ErrMailRemoteRefused)
	case mailRemoteCodeNotConsented:
		return fmt.Errorf("%w: %w", ErrMailVaultNotConsented, ErrMailRemoteRefused)
	case mailRemoteCodeVaultAbsent:
		return fmt.Errorf("%w: %w", ErrMailVaultEntryAbsent, ErrMailRemoteRefused)
	case mailRemoteCodeBurnerLimit:
		return fmt.Errorf("%w: %w", errMailRemoteBurnerLimit, ErrMailRemoteRefused)
	case mailRemoteCodeBurned:
		return fmt.Errorf("%w: %w", ErrMailConfigBurned, ErrMailRemoteRefused)
	case mailRemoteCodeRotated:
		return fmt.Errorf("%w: %w", ErrMailConfigRotated, ErrMailRemoteRefused)
	case mailRemoteCodeGroupChanged:
		return fmt.Errorf("%w: %w", ErrMailConfigGroupChanged, ErrMailRemoteRefused)
	case mailRemoteCodeNoFile:
		return fmt.Errorf("%w: %w", ErrMailDraftFileAbsent, ErrMailRemoteRefused)
	case mailRemoteCodeFilesTooLarge:
		return fmt.Errorf("%w: %w", ErrMailDraftFilesTooLarge, ErrMailRemoteRefused)
	case mailRemoteCodeForwardAddress:
		return fmt.Errorf("%w: %w", ErrMailForwardAddressRefused, ErrMailRemoteRefused)
	case mailRemoteCodeForwardSource:
		return fmt.Errorf("%w: %w", ErrMailForwardBurnerRefused, ErrMailRemoteRefused)
	case mailRemoteCodeForwardNone:
		return fmt.Errorf("%w: %w", ErrMailForwardNone, ErrMailRemoteRefused)
	}
	return ErrMailRemoteRefused
}

// The code the receiver answers err with: the call's own refusal where it is one a paired device reads, else failed.
func mailRemoteErrorCode(err error) (int, string) {
	switch {
	case errors.Is(err, ErrMailVaultNotConsented):
		return http.StatusForbidden, mailRemoteCodeNotConsented
	case errors.Is(err, ErrMailVaultEntryAbsent), errors.Is(err, ErrMailVaultEntryDeleted):
		return http.StatusNotFound, mailRemoteCodeVaultAbsent
	case errors.Is(err, ErrMailConfigBurned):
		return http.StatusConflict, mailRemoteCodeBurned
	case errors.Is(err, ErrMailConfigRotated):
		return http.StatusConflict, mailRemoteCodeRotated
	case errors.Is(err, ErrMailConfigGroupChanged):
		return http.StatusConflict, mailRemoteCodeGroupChanged
	case errors.Is(err, ErrMailDraftFileAbsent):
		return http.StatusConflict, mailRemoteCodeNoFile
	case errors.Is(err, ErrMailDraftFilesTooLarge):
		return http.StatusRequestEntityTooLarge, mailRemoteCodeFilesTooLarge
	case errors.Is(err, ErrMailForwardAddressRefused):
		return http.StatusBadRequest, mailRemoteCodeForwardAddress
	case errors.Is(err, ErrMailForwardBurnerRefused):
		return http.StatusBadRequest, mailRemoteCodeForwardSource
	case errors.Is(err, ErrMailForwardNone):
		return http.StatusConflict, mailRemoteCodeForwardNone
	case errors.Is(err, ErrMailConfigUncertain), errors.Is(err, ErrMailSendUncertain):
		// first: an act that may have happened never reads as a refusal before it ran, whatever it wraps
		return http.StatusServiceUnavailable, mailRemoteCodeUncertain
	case errors.Is(err, ErrMailClientInvalid), errors.Is(err, ErrMailViewArgsInvalid), errors.Is(err, ErrMailRecipientInvalid),
		errors.Is(err, ErrMailSendInvalid), errors.Is(err, ErrMailConfigInvalid), errors.Is(err, ErrMailLocalPartInvalid),
		errors.Is(err, ErrMailLocalPartReserved), errors.Is(err, ErrMailVaultEntryInvalid), errors.Is(err, ErrMailReposInvalid),
		errors.Is(err, ErrMailReposAbsent), errors.Is(err, ErrMailGroupUnconfirmed):
		return http.StatusBadRequest, mailRemoteCodeInvalid
	case errors.Is(err, ErrMailViewEntryAbsent), errors.Is(err, ErrEvsPathAbsent):
		return http.StatusNotFound, mailRemoteCodeAbsent
	case errors.Is(err, ErrMailStoreTooLarge):
		return http.StatusRequestEntityTooLarge, mailRemoteCodeTooLarge
	case errors.Is(err, ErrMailSentPicture):
		return http.StatusUnprocessableEntity, mailRemoteCodePicture
	case errors.Is(err, ErrMailSentPicturesOff):
		return http.StatusServiceUnavailable, mailRemoteCodeNoPictures
	case errors.Is(err, ErrMailSearchUnavailable):
		return http.StatusServiceUnavailable, mailRemoteCodeNoSearch
	case errors.Is(err, ErrMailRemoteSendInternet):
		return http.StatusForbidden, mailRemoteCodeInternetSend
	case errors.Is(err, ErrMailRemoteSendModeChanged):
		return http.StatusConflict, mailRemoteCodeSendMode
	case errors.Is(err, ErrMailRemoteNotFiled):
		return http.StatusNotFound, mailRemoteCodeNotFiled
	case errors.Is(err, ErrMailSendUnknown):
		return http.StatusNotFound, mailRemoteCodeUnknownSend
	case errors.Is(err, ErrMailSendNotWaiting):
		return http.StatusConflict, mailRemoteCodeNotWaiting
	case errors.Is(err, ErrMailConfigAddressTaken):
		return http.StatusConflict, mailRemoteCodeTaken
	case errors.Is(err, ErrMailConfigAddressAbsent):
		return http.StatusNotFound, mailRemoteCodeNoAddress
	case errors.Is(err, ErrMailConfigNoGrant), errors.Is(err, ErrMailConfigNotOwner), errors.Is(err, ErrMailSendFromRefused):
		return http.StatusForbidden, mailRemoteCodeNoGrant
	case errors.Is(err, ErrSidecarEffectNotDone):
		return http.StatusConflict, mailRemoteCodeNotDone
	case errors.Is(err, ErrMailUnbound), errors.Is(err, ErrMailNoMailbox), errors.Is(err, ErrMailNoConfig),
		errors.Is(err, ErrMailConfigNotSynced), errors.Is(err, ErrMailConfigUnopened), errors.Is(err, ErrMailReposNoState):
		return http.StatusServiceUnavailable, mailRemoteCodeUnavailable
	}
	return http.StatusInternalServerError, mailRemoteCodeFailed
}

// A list's place as the wire carries it.
type mailRemoteCursor struct {
	Time uint64 `json:"time"`
	Id   Id     `json:"id"`
}

// The wire's cursor of cursor, nil for nil.
func mailRemoteCursorOf(cursor *MailListCursor) *mailRemoteCursor {
	if cursor == nil {
		return nil
	}
	return &mailRemoteCursor{Time: cursor.Time, Id: cursor.Id}
}

// The cursor the wire's names, nil for nil.
func (self *mailRemoteCursor) cursor() *MailListCursor {
	if self == nil {
		return nil
	}
	return &MailListCursor{Time: self.Time, Id: self.Id}
}

// list's and list_address's request.
type mailRemoteListRequest struct {
	// list_address's, lowercased by the receiver; "" for list.
	Address string            `json:"address,omitempty"`
	Folder  MailFolder        `json:"folder"`
	Label   string            `json:"label,omitempty"`
	After   *mailRemoteCursor `json:"after,omitempty"`
	Limit   int               `json:"limit,omitempty"`
}

// The request args names.
func mailRemoteListRequestOf(address string, args *MailListArgs) *mailRemoteListRequest {
	request := &mailRemoteListRequest{Address: address}
	if args != nil {
		request.Folder = args.Folder
		request.Label = args.Label
		request.After = mailRemoteCursorOf(args.After)
		request.Limit = args.Limit
	}
	return request
}

// The list args the request names.
func (self *mailRemoteListRequest) args() *MailListArgs {
	return &MailListArgs{Folder: self.Folder, Label: self.Label, After: self.After.cursor(), Limit: self.Limit}
}

// One message of a page on the wire: its IndexEntry as proto bytes.
type mailRemoteViewEntry struct {
	RepoId Id         `json:"repo_id"`
	Entry  []byte     `json:"entry"`
	Flags  *MailFlags `json:"flags,omitempty"`
	Spam   bool       `json:"spam,omitempty"`
}

// A page on the wire.
type mailRemoteListPage struct {
	Entries    []*mailRemoteViewEntry `json:"entries"`
	Next       *mailRemoteCursor      `json:"next,omitempty"`
	Unreadable int                    `json:"unreadable,omitempty"`
}

// The wire's page of page.
func mailRemoteListPageOf(page *MailListPage) (*mailRemoteListPage, error) {
	wire := &mailRemoteListPage{Entries: []*mailRemoteViewEntry{}, Next: mailRemoteCursorOf(page.Next), Unreadable: page.Unreadable}
	for _, entry := range page.Entries {
		entryBytes, err := proto.Marshal(entry.Entry)
		if err != nil {
			return nil, err
		}
		wire.Entries = append(wire.Entries, &mailRemoteViewEntry{RepoId: entry.RepoId, Entry: entryBytes, Flags: entry.Flags, Spam: entry.Spam})
	}
	return wire, nil
}

// The page the wire's names; ErrMailRemoteRefused for an entry that does not parse.
func (self *mailRemoteListPage) page() (*MailListPage, error) {
	page := &MailListPage{Next: self.Next.cursor(), Unreadable: self.Unreadable}
	for _, wireEntry := range self.Entries {
		if wireEntry == nil {
			return nil, fmt.Errorf("%w: an empty entry", ErrMailRemoteRefused)
		}
		entry := &protocol.IndexEntry{}
		if err := proto.Unmarshal(wireEntry.Entry, entry); err != nil {
			return nil, fmt.Errorf("%w: an entry that does not parse", ErrMailRemoteRefused)
		}
		page.Entries = append(page.Entries, &MailViewEntry{RepoId: wireEntry.RepoId, Entry: entry, Flags: wireEntry.Flags, Spam: wireEntry.Spam})
	}
	return page, nil
}

// read's, read_message's and read_sent's request.
type mailRemoteMessageRequest struct {
	Month MailYearMonth `json:"month"`
	Id    Id            `json:"id"`
}

// read_sent_picture's request: a picture by its number in the message (MailSentBlock.Picture).
type mailRemoteSentPictureRequest struct {
	mailRemoteMessageRequest
	Picture int `json:"picture"`
}

// load_pictures' answer, whose request is a message's, and read_loaded_picture's request.
type mailRemoteLoadReply struct {
	Load Id `json:"load"`
}

// read_loaded_picture's request: a picture of a message under the load that fetched it.
type mailRemoteLoadedPictureRequest struct {
	mailRemoteSentPictureRequest
	Load Id `json:"load"`
}

// erased's request and its answer, one for each message in order.
type mailRemoteErasedRequest struct {
	Refs []*mailRemoteMessageRequest `json:"refs"`
}

// erased's answer, one for each message asked about.
type mailRemoteErasedReply struct {
	Erased []bool `json:"erased"`
}

// open_file's request: a file by its number in the message (MailSentFile.Number).
type mailRemoteFileRequest struct {
	mailRemoteMessageRequest
	File int `json:"file"`
}

// attachment's request; its reply is a MailAttachmentPart, its body the part's bytes.
type mailRemoteAttachmentRequest struct {
	Month MailYearMonth `json:"month"`
	Id    Id            `json:"id"`
	Index int           `json:"index"`
}

// read's reply beside its body, the text: MailReadResult less Text.
type mailRemoteReadResult struct {
	RepoId          Id                    `json:"repo_id"`
	Entry           []byte                `json:"entry"`
	Flags           *MailFlags            `json:"flags,omitempty"`
	Spam            bool                  `json:"spam,omitempty"`
	Headers         []*MailReadHeader     `json:"headers"`
	Attachments     []*MailReadAttachment `json:"attachments"`
	AttachmentCount int                   `json:"attachment_count"`
	Trust           MailTrust             `json:"trust"`
	Label           string                `json:"label"`
	LabelStatement  string                `json:"label_statement"`
}

// The wire's result of read, its text left for the body.
func mailRemoteReadResultOf(read *MailReadResult) (*mailRemoteReadResult, error) {
	entryBytes, err := proto.Marshal(read.Entry)
	if err != nil {
		return nil, err
	}
	return &mailRemoteReadResult{
		RepoId:          read.RepoId,
		Entry:           entryBytes,
		Flags:           read.Flags,
		Spam:            read.Spam,
		Headers:         read.Headers,
		Attachments:     read.Attachments,
		AttachmentCount: read.AttachmentCount,
		Trust:           read.Trust,
		Label:           read.Label,
		LabelStatement:  read.LabelStatement,
	}, nil
}

// The result the wire's names, with text.
func (self *mailRemoteReadResult) result(text string) (*MailReadResult, error) {
	entry := &protocol.IndexEntry{}
	if err := proto.Unmarshal(self.Entry, entry); err != nil {
		return nil, fmt.Errorf("%w: an entry that does not parse", ErrMailRemoteRefused)
	}
	return &MailReadResult{
		RepoId:          self.RepoId,
		Entry:           entry,
		Flags:           self.Flags,
		Spam:            self.Spam,
		Text:            text,
		Headers:         self.Headers,
		Attachments:     self.Attachments,
		AttachmentCount: self.AttachmentCount,
		Trust:           self.Trust.received(),
		Label:           self.Label,
		LabelStatement:  self.LabelStatement,
	}, nil
}

// alias_create's request: the alias, and the effect key the paired device's gate reserved for its use (§15.8).
type mailRemoteAliasCreateRequest struct {
	LocalPart string `json:"local_part"`
	Group     string `json:"group,omitempty"`
	Agent     bool   `json:"agent,omitempty"`
	EffectKey []byte `json:"effect_key"`
}

// alias_record's request: the alias a removal would name, and for a group's address the group repo the paired device
// selected, which the record must still deliver to (MailClient.DeleteGroupAddress's check).
type mailRemoteAliasRecordRequest struct {
	LocalPart           string `json:"local_part"`
	ExpectedGroupRepoId *Id    `json:"expected_group_repo_id,omitempty"`
}

// alias_record's reply, which alias_delete's request carries back: the record as the receiver's mailcfg holds it, the
// fields a removal's action names (CanonicalAction's repo_id, path, alias and base_version), so the paired device's
// gate approves removing that version and the receiver removes no other (mailRemoteActGate).
type mailRemoteAliasRecord struct {
	RepoId      []byte `json:"repo_id"`
	Path        string `json:"path"`
	Alias       string `json:"alias"`
	BaseVersion uint64 `json:"base_version"`
}

// Whether the record names what a removal's action must: its repo, path and alias.
func (self *mailRemoteAliasRecord) complete() bool {
	return self != nil && len(self.RepoId) == len(Id{}) && self.Path != "" && self.Alias != ""
}

// Whether stored, an action's stored bytes, is an alias_delete of exactly this record: its repo, path, alias and head.
// A nil record names none.
func (self *mailRemoteAliasRecord) names(stored []byte) bool {
	if !self.complete() {
		return false
	}
	parsed, err := ParseStoredCanonicalAction(stored)
	if err != nil {
		return false
	}
	action := parsed.Action
	return SidecarActionKind(action.GetKind()) == SidecarActionAliasDelete && bytes.Equal(action.GetRepoId(), self.RepoId) &&
		action.GetPath() == self.Path && action.GetAlias() == self.Alias && action.GetBaseVersion() == self.BaseVersion
}

// The removal's action on the paired device: the record as alias_record read it.
func (self *mailRemoteAliasRecord) canonical() *protocol.CanonicalAction {
	return &protocol.CanonicalAction{
		Kind:        uint32(SidecarActionAliasDelete),
		RepoId:      bytes.Clone(self.RepoId),
		Path:        self.Path,
		Alias:       self.Alias,
		BaseVersion: self.BaseVersion,
	}
}

// alias_delete's request: the record the paired device's gate approved removing, as alias_record read it, and for a
// group's address the group repo alias_record checked, which the receiver checks again before it removes anything.
type mailRemoteAliasDeleteRequest struct {
	LocalPart           string                 `json:"local_part"`
	Record              *mailRemoteAliasRecord `json:"record"`
	ExpectedGroupRepoId *Id                    `json:"expected_group_repo_id,omitempty"`
	EffectKey           []byte                 `json:"effect_key"`
}

// Whether a request's expected group repo is usable: none, for an alias, or a group repo's id.
func mailRemoteExpectedGroupValid(expectedGroupRepoId *Id) bool {
	return expectedGroupRepoId == nil || *expectedGroupRepoId != (Id{})
}

// alias_create's and alias_delete's reply: the receiver's mailcfg's effect reference for the use, which its lookup
// answers alike, and a creation's address.
type mailRemoteAliasResult struct {
	Lookup    *MailAddressLookup `json:"lookup,omitempty"`
	EffectRef []byte             `json:"effect_ref"`
}

// send's, file_sent's and check_send's request: a send's fields (MailSendArgs less what the paired device's gate
// decided), and for an act its gate passed, the use's effect key and the approval's not_after.
type mailRemoteSendRequest struct {
	From      string   `json:"from"`
	To        []string `json:"to,omitempty"`
	Cc        []string `json:"cc,omitempty"`
	Bcc       []string `json:"bcc,omitempty"`
	Subject   string   `json:"subject"`
	Text      string   `json:"text"`
	InReplyTo string   `json:"in_reply_to,omitempty"`
	// The thread before it (MailSendArgs.References).
	References []string `json:"references,omitempty"`
	// What the approver was shown of it (MailSendArgs.ReplySubject).
	ReplySubject string `json:"reply_subject,omitempty"`
	// From a category's address (MailSendArgs.Category).
	Reply bool `json:"reply,omitempty"`
	// Its files, by the draft and the ids send_file brought them under (mail_remote_files.go).
	DraftId Id               `json:"draft_id,omitzero"`
	Files   []*MailDraftFile `json:"files,omitempty"`
	// MailSendArgs.AgainMillis.
	AgainMillis int64 `json:"again_ms,omitempty"`
	// The mail_send use's key the paired device's gate reserved; none for a send to members alone in a run that is not
	// tainted, which no gate holds (§15.10's step 1). check_send takes none.
	EffectKey []byte `json:"effect_key,omitempty"`
	// The latest not_after among the decisions the use spent, ms since the epoch, whence the o/ entry's retry window;
	// 0 for none (mailSendApprovalNotAfter).
	ApprovalNotAfterMillis int64 `json:"approval_not_after_ms,omitempty"`
}

// The request of args.
func mailRemoteSendRequestOf(args *MailSendArgs) *mailRemoteSendRequest {
	return &mailRemoteSendRequest{
		From:      args.From,
		To:        args.To,
		Cc:        args.Cc,
		Bcc:       args.Bcc,
		Subject:   args.Subject,
		Text:      args.Text,
		InReplyTo: args.InReplyTo, References: args.References, ReplySubject: args.ReplySubject,
		Reply: args.Category, DraftId: args.DraftId, Files: args.Files, AgainMillis: args.AgainMillis,
	}
}

// The args the request names, with no action: the act's approval is the paired device's.
func (self *mailRemoteSendRequest) args() *MailSendArgs {
	return &MailSendArgs{
		From:      self.From,
		To:        self.To,
		Cc:        self.Cc,
		Bcc:       self.Bcc,
		Subject:   self.Subject,
		Text:      self.Text,
		InReplyTo: self.InReplyTo, References: self.References, ReplySubject: self.ReplySubject,
		Category: self.Reply, DraftId: self.DraftId, Files: self.Files, AgainMillis: self.AgainMillis,
	}
}

// send's reply, and file_sent's beside its body: the send's result at the receiver. file_sent's adds what the paired
// device proves: the envelope sender, the internet recipients, the flags and the time the message names. Its body is
// the message as it leaves, Bcc gone, empty where the receiver filed nothing new, a retry's.
type mailRemoteSendResult struct {
	SendId     Id                   `json:"send_id"`
	Recipients []*MailSendRecipient `json:"recipients"`
	SentCopy   bool                 `json:"sent_copy"`
	EffectKey  []byte               `json:"effect_key,omitempty"`
	// file_sent's alone
	Sender           string   `json:"sender,omitempty"`
	Internet         []string `json:"internet,omitempty"`
	Flags            uint32   `json:"flags,omitempty"`
	CreateTimeMillis int64    `json:"create_time_ms,omitempty"`
	Filed            bool     `json:"filed,omitempty"`
}

// The result the reply names.
func (self *mailRemoteSendResult) result() *MailSendResult {
	return &MailSendResult{SendId: self.SendId, Recipients: self.Recipients, SentCopy: self.SentCopy, EffectKey: self.EffectKey}
}

// send_mode's request: whether the paired device proves its own sends, a desktop with a prover (remoteProves).
type mailRemoteSendModeRequest struct {
	Proves bool `json:"proves"`
}

// send_mode's reply: the route mailRemoteSendModeFor answered at the receiver.
type mailRemoteSendModeResult struct {
	Mode MailRemoteSendMode `json:"mode"`
}

// taken_back's reply: whether the person took the draft's very mail back, or nobody can tell, and when, 0 where that isn't
// known.
type mailRemoteTakenBackResult struct {
	TakenBack bool  `json:"taken_back,omitempty"`
	Millis    int64 `json:"taken_back_ms,omitempty"`
}

// send_result's request.
type mailRemoteSendResultRequest struct {
	SendId Id `json:"send_id"`
}

// outcomes', file_outcomes' and file_dsn's request: the proved send's effect key, file_outcomes' record as
// MailOutcomeRecord's proto bytes, and file_dsn's DSN.
type mailRemoteFilingRequest struct {
	EffectKey []byte `json:"effect_key"`
	Record    []byte `json:"record,omitempty"`
	Dsn       []byte `json:"dsn,omitempty"`
}

// outcomes' reply: the or/ record under the key as MailOutcomeRecord's proto bytes, found false where none stands.
type mailRemoteOutcomesResult struct {
	Found  bool   `json:"found"`
	Record []byte `json:"record,omitempty"`
}

// changes' reply: a revision that moves at each message the receiver's ingest writes, each flag change and erasure made
// there and each act it takes from a paired device, and at its restart: a poll compares it with the last it saw.
type mailRemoteChangesResult struct {
	Revision uint64 `json:"revision"`
}

// kept's request: the message reads the paired device keeps.
type mailRemoteKeptRequest struct {
	Messages []*mailRemoteKeptMessage `json:"messages"`
}

// One message as the paired device keeps it: its <yyyymm>/<id>, and the state it was read in.
type mailRemoteKeptMessage struct {
	Message string `json:"message"`
	State   string `json:"state"`
}

// kept's reply: the messages erased or no longer in the state they were read in, and the revision the receiver was at
// before it looked.
type mailRemoteKeptResult struct {
	Revision uint64   `json:"revision"`
	Gone     []string `json:"gone"`
}

// What a message's flags make of it, as a kept read shows it: seen, flagged, in Trash, spam and its labels, less the
// reports', which no reader of a kept message is shown. Both ends word it alike, and only equality is read.
func mailRemoteKeptState(flags *MailFlags, spam bool) string {
	if flags == nil {
		flags = &MailFlags{}
	}
	labels := slices.DeleteFunc(slices.Clone(flags.Labels), func(label string) bool {
		return label == MailLabelReported || label == MailLabelReportedProvider
	})
	hash := sha256.New()
	fmt.Fprintf(hash, "%t %t %t %t %q", flags.Seen, flags.Flagged, flags.Trash, spam, labels)
	return hex.EncodeToString(hash.Sum(nil)[:8])
}

// The state of a reply that shows no flags, a message as it was sent, its pictures and files: it stands as long as the
// message does.
const mailRemoteStateNone = "none"

// The state of the message in the reply to a read or a read_message; "" for a reply that does not read, which matches
// none.
func mailRemoteReplyState(call string, payload []byte) string {
	if call == MailRemoteCallReadSent || call == MailRemoteCallReadSentPicture || call == MailRemoteCallOpenFile {
		return mailRemoteStateNone
	}
	if call == MailRemoteCallRead {
		read := &mailRemoteReadResult{}
		if mailRemoteUnjsonReply(payload, read) != nil {
			return ""
		}
		return mailRemoteKeptState(read.Flags, read.Spam)
	}
	// MailInboxMessage's own fields, which the page Worker's leg lacks
	row := &struct {
		Seen    bool     `json:"seen"`
		Flagged bool     `json:"flagged"`
		Trash   bool     `json:"trash"`
		Labels  []string `json:"labels"`
		Spam    bool     `json:"spam"`
	}{}
	if mailRemoteUnjsonReply(payload, row) != nil {
		return ""
	}
	return mailRemoteKeptState(&MailFlags{Seen: row.Seen, Flagged: row.Flagged, Trash: row.Trash, Labels: row.Labels}, row.Spam)
}

// lookup's request: an act's kind and canonical bytes as the paired device's gate holds them, and the use's effect
// key, which the receiver's mailcfg finds a record created under (MailConfig.Lookup).
type mailRemoteLookupRequest struct {
	Kind      SidecarActionKind `json:"kind"`
	Canonical []byte            `json:"canonical"`
	EffectKey []byte            `json:"effect_key"`
}

// lookup's reply: the outcome's state and reference, nil state meaning nothing is known under the key.
type mailRemoteLookupResult struct {
	Found     bool                 `json:"found"`
	State     ApprovalOutcomeState `json:"state,omitempty"`
	EffectRef []byte               `json:"effect_ref,omitempty"`
}

// value as JSON, its own Marshal's error wrapped.
func mailRemoteJson(value any) ([]byte, error) {
	data, err := json.Marshal(value)
	if err != nil {
		return nil, fmt.Errorf("mail remote: %w", err)
	}
	return data, nil
}

// A request's data into value, ErrMailRemoteRefused for JSON out of shape or naming a field the call does not take:
// the receiver reads a call strictly.
func mailRemoteUnjsonRequest(data []byte, value any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		return fmt.Errorf("%w: JSON out of shape", ErrMailRemoteRefused)
	}
	return nil
}

// A reply's data into value, ErrMailRemoteRefused for JSON out of shape. A field this device does not know is passed
// over, so a receiver on a newer build still answers an older paired device.
func mailRemoteUnjsonReply(data []byte, value any) error {
	if err := json.Unmarshal(data, value); err != nil {
		return fmt.Errorf("%w: JSON out of shape", ErrMailRemoteRefused)
	}
	return nil
}

// burner_create's request: the site, and the effect key the paired device's gate reserved for the use, under which the
// receiver's mailcfg draws the label (MailConfig.CreateBurnerRecord), so a retry finds the burner it made.
type mailRemoteBurnerCreateRequest struct {
	Site string `json:"site"`
	// made ahead for the paired device (mail_burner_spare.go)
	Spare     bool   `json:"spare,omitempty"`
	EffectKey []byte `json:"effect_key"`
}

// burner_create's reply: what CreateBurner made on the receiver, the effect reference of the use, and whether its
// vault entry went unwritten (ErrMailBurnerNoVaultEntry) or its use's burner was burned since (ErrMailConfigBurned),
// each an answer the act ran to.
type mailRemoteBurnerCreated struct {
	Address      string          `json:"address"`
	Label        string          `json:"label"`
	EntryId      Id              `json:"entry_id"`
	CoverageCopy string          `json:"coverage_copy,omitempty"`
	Info         *MailBurnerInfo `json:"info,omitempty"`
	NoVaultEntry bool            `json:"no_vault_entry,omitempty"`
	Burned       bool            `json:"burned,omitempty"`
	EffectRef    []byte          `json:"effect_ref"`
}

// burn's and burner_pause's request: the burner by address or label, as the paired device's caller named it.
type mailRemoteBurnerRequest struct {
	Burner string `json:"burner"`
	Paused bool   `json:"paused,omitempty"`
}

// vault_entries' reply: each entry's proto bytes.
type mailRemoteVaultEntries struct {
	Entries [][]byte `json:"entries"`
}

// vault_entry's, vault_delete's and used_at's request.
type mailRemoteVaultEntryRequest struct {
	EntryId Id `json:"entry_id"`
}

// vault_entry's, vault_put's and vault_update's reply, and vault_put's request: one entry's proto bytes.
type mailRemoteVaultEntry struct {
	Entry []byte `json:"entry"`
}

// vault_update's request: MailVaultEntryUpdate, its one-time auth as proto bytes.
type mailRemoteVaultUpdateRequest struct {
	EntryId   Id        `json:"entry_id"`
	Address   *string   `json:"address,omitempty"`
	Title     *string   `json:"title,omitempty"`
	Username  *string   `json:"username,omitempty"`
	Password  *string   `json:"password,omitempty"`
	Rotate    bool      `json:"rotate,omitempty"`
	Notes     *string   `json:"notes,omitempty"`
	Urls      *[]string `json:"urls,omitempty"`
	Totp      []byte    `json:"totp,omitempty"`
	ClearTotp bool      `json:"clear_totp,omitempty"`
}

// The wire's request of update.
func mailRemoteVaultUpdateRequestOf(update *MailVaultEntryUpdate) (*mailRemoteVaultUpdateRequest, error) {
	request := &mailRemoteVaultUpdateRequest{
		EntryId:   update.EntryId,
		Address:   update.Address,
		Title:     update.Title,
		Username:  update.Username,
		Password:  update.Password,
		Rotate:    update.Rotate,
		Notes:     update.Notes,
		Urls:      update.Urls,
		ClearTotp: update.ClearTotp,
	}
	if update.Totp != nil {
		totpBytes, err := proto.Marshal(update.Totp)
		if err != nil {
			return nil, err
		}
		request.Totp = totpBytes
	}
	return request, nil
}

// The update the request names; ErrMailClientInvalid for a one-time auth that does not parse.
func (self *mailRemoteVaultUpdateRequest) update() (*MailVaultEntryUpdate, error) {
	update := &MailVaultEntryUpdate{
		EntryId:   self.EntryId,
		Address:   self.Address,
		Title:     self.Title,
		Username:  self.Username,
		Password:  self.Password,
		Rotate:    self.Rotate,
		Notes:     self.Notes,
		Urls:      self.Urls,
		ClearTotp: self.ClearTotp,
	}
	if self.Totp != nil {
		totp := &protocol.VaultTotp{}
		if err := proto.Unmarshal(self.Totp, totp); err != nil {
			return nil, fmt.Errorf("%w: a one-time auth that does not parse", ErrMailClientInvalid)
		}
		update.Totp = totp
	}
	return update, nil
}

// The wire's entries of entries.
func mailRemoteVaultEntriesOf(entries []*protocol.VaultEntry) (*mailRemoteVaultEntries, error) {
	wire := &mailRemoteVaultEntries{Entries: [][]byte{}}
	for _, entry := range entries {
		entryBytes, err := proto.Marshal(entry)
		if err != nil {
			return nil, err
		}
		wire.Entries = append(wire.Entries, entryBytes)
	}
	return wire, nil
}

// The entries the wire's names; ErrMailRemoteRefused for one that does not parse.
func (self *mailRemoteVaultEntries) entries() ([]*protocol.VaultEntry, error) {
	entries := []*protocol.VaultEntry{}
	for _, entryBytes := range self.Entries {
		entry := &protocol.VaultEntry{}
		if err := proto.Unmarshal(entryBytes, entry); err != nil {
			return nil, fmt.Errorf("%w: a vault entry that does not parse", ErrMailRemoteRefused)
		}
		entries = append(entries, entry)
	}
	return entries, nil
}

// The wire's entry of entry.
func mailRemoteVaultEntryOf(entry *protocol.VaultEntry) (*mailRemoteVaultEntry, error) {
	entryBytes, err := proto.Marshal(entry)
	if err != nil {
		return nil, err
	}
	return &mailRemoteVaultEntry{Entry: entryBytes}, nil
}

// The entry the wire's names; ErrMailRemoteRefused for one that does not parse, and for none.
func (self *mailRemoteVaultEntry) entry() (*protocol.VaultEntry, error) {
	entry := &protocol.VaultEntry{}
	if len(self.Entry) == 0 || proto.Unmarshal(self.Entry, entry) != nil {
		return nil, fmt.Errorf("%w: a vault entry that does not parse", ErrMailRemoteRefused)
	}
	return entry, nil
}

// used_at's reply: each domain's proto bytes.
type mailRemoteUsedAt struct {
	UsedAt [][]byte `json:"used_at"`
}

// The wire's reply of usedAt.
func mailRemoteUsedAtOf(usedAt []*protocol.VaultUsedAt) (*mailRemoteUsedAt, error) {
	wire := &mailRemoteUsedAt{UsedAt: [][]byte{}}
	for _, domain := range usedAt {
		domainBytes, err := proto.Marshal(domain)
		if err != nil {
			return nil, err
		}
		wire.UsedAt = append(wire.UsedAt, domainBytes)
	}
	return wire, nil
}

// The domains the wire's names; ErrMailRemoteRefused for one that does not parse.
func (self *mailRemoteUsedAt) usedAt() ([]*protocol.VaultUsedAt, error) {
	usedAt := []*protocol.VaultUsedAt{}
	for _, domainBytes := range self.UsedAt {
		domain := &protocol.VaultUsedAt{}
		if err := proto.Unmarshal(domainBytes, domain); err != nil {
			return nil, fmt.Errorf("%w: a Used at that does not parse", ErrMailRemoteRefused)
		}
		usedAt = append(usedAt, domain)
	}
	return usedAt, nil
}

// one_time_codes' request: the codes from since on, in ms since the epoch.
type mailRemoteCodesRequest struct {
	SinceMillis int64 `json:"since_ms"`
	// Only the codes that arrived by mail: the receiver leaves the vault closed.
	MailedOnly bool `json:"mailed_only,omitempty"`
}

// group_member_add's and group_member_remove's request: the group, the member, and the group's repo where the caller
// selected one (the *ForRepo calls), nil for the address-only call.
type mailRemoteGroupMemberRequest struct {
	Group          string `json:"group"`
	ExpectedRepoId *Id    `json:"expected_repo_id,omitempty"`
	MemberId       Id     `json:"member_id"`
}
