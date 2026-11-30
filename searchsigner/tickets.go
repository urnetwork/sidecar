// The signer's half of each authorization's ticket (DESIGN-COMPUTE §21.5's No shared key, §14.4, compute-10;
// SRCH-M13-03): the broker knows a search's network and never its nonce or payee, the signer knows the nonce and payee
// and never the network, and the one key between them, the 32-byte ticket the broker draws, lives only in the two
// services' memory. This is the signer's: its own Redis instance, persistence off and outside every backup (the signer
// refuses to start otherwise, engine.go), in two families under one hash tag:
//
//	{ssg}n:<nonce hex>   the authorization signed for the nonce: the ticket, the payee, the value and the minute, so a
//	                     retry under the same ticket re-signs to the same bytes, settlement checks the transfer's payee,
//	                     and a final authorization is reported by its ticket
//	{ssg}t:<ticket hex>  the nonce a ticket was signed for, so the broker's answer, which names the ticket alone, finds
//	                     its nonce, and a ticket is never bound to a second nonce
//	{ssg}x:<nonce hex>   an out-of-band settlement's transaction, from the finalized block that showed it until its
//	                     report is answered, for the broker's sanctions record (§21.5's Submitted around the
//	                     facilitator)
//
// Both are written before the nonce's row commits and dropped once the broker answers the authorization's report,
// each living at most TicketTtl. What a failover of this Redis loses is the ticket map: an issued nonce still refuses
// reuse, from search_signer_nonce, and an open authorization that then settles is charged to no network but counted,
// unattributed (D-SRCH-13). The payee goes into no log line. Safe for concurrent use.

package searchsigner

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/urnetwork/sidecar"
)

// The families' prefixes, under the instance's one tag (identifiers).
const (
	searchSignerNonceKeyPrefix       = "{ssg}n:"
	searchSignerTicketKeyPrefix      = "{ssg}t:"
	searchSignerTransactionKeyPrefix = "{ssg}x:"
)

// A transaction hash's size on Base (an identifier of the chain's format).
const searchSignerTransactionByteCount = 32

// The record's layout: its version, then the ticket, the payee, the value and the minute (identifiers of the format).
const (
	searchSignerTicketRecordVersion = 1
	searchSignerTicketRecordFixed   = 1 + 20 + 8 + 8
)

// An authorization's record in the signer's Redis.
type searchSignerTicketRecord struct {
	ticket  []byte
	payee   sidecar.WebSearchAddress
	value   uint64
	minuteS int64
}

// The record's bytes.
func (self *searchSignerTicketRecord) encode() []byte {
	out := make([]byte, 0, searchSignerTicketRecordFixed+len(self.ticket))
	out = append(out, searchSignerTicketRecordVersion)
	out = append(out, self.payee[:]...)
	out = binary.BigEndian.AppendUint64(out, self.value)
	out = binary.BigEndian.AppendUint64(out, uint64(self.minuteS))
	return append(out, self.ticket...)
}

// A record from its bytes, the ticket of ticketByteCount bytes.
func decodeSearchSignerTicketRecord(data []byte, ticketByteCount int) (*searchSignerTicketRecord, error) {
	if len(data) != searchSignerTicketRecordFixed+ticketByteCount || data[0] != searchSignerTicketRecordVersion {
		return nil, errors.New("searchsigner: a ticket record that does not read")
	}
	record := &searchSignerTicketRecord{}
	copy(record.payee[:], data[1:21])
	record.value = binary.BigEndian.Uint64(data[21:29])
	record.minuteS = int64(binary.BigEndian.Uint64(data[29:37]))
	record.ticket = bytes.Clone(data[37:])
	return record, nil
}

// Whether two records are one authorization's.
func (self *searchSignerTicketRecord) same(other *searchSignerTicketRecord) bool {
	return other != nil && bytes.Equal(self.ticket, other.ticket) && self.payee == other.payee && self.value == other.value &&
		self.minuteS == other.minuteS
}

// The two families over the signer's Redis.
type searchSignerTickets struct {
	redis    sidecar.Redis
	settings *SearchSignerSettings
}

func searchSignerNonceKey(nonce []byte) string {
	return searchSignerNonceKeyPrefix + hex.EncodeToString(nonce)
}

func searchSignerTicketKey(ticket []byte) string {
	return searchSignerTicketKeyPrefix + hex.EncodeToString(ticket)
}

func searchSignerTransactionKey(nonce []byte) string {
	return searchSignerTransactionKeyPrefix + hex.EncodeToString(nonce)
}

// Keeps an out-of-band settlement's transaction for nonce until its report is answered.
func (self *searchSignerTickets) keepTransaction(ctx context.Context, nonce []byte, transaction [searchSignerTransactionByteCount]byte) error {
	return self.redis.Set(ctx, searchSignerTransactionKey(nonce), transaction[:], self.settings.TicketTtl)
}

// The out-of-band settlement's transaction kept for nonce, nil where none is.
func (self *searchSignerTickets) transactionOf(ctx context.Context, nonce []byte) ([]byte, error) {
	data, found, err := self.redis.Get(ctx, searchSignerTransactionKey(nonce))
	if err != nil || !found {
		return nil, err
	}
	if len(data) != searchSignerTransactionByteCount {
		return nil, errors.New("searchsigner: a kept transaction that does not read")
	}
	return data, nil
}

// The record signed for nonce, nil where the map holds none.
func (self *searchSignerTickets) byNonce(ctx context.Context, nonce []byte) (*searchSignerTicketRecord, error) {
	data, found, err := self.redis.Get(ctx, searchSignerNonceKey(nonce))
	if err != nil || !found {
		return nil, err
	}
	return decodeSearchSignerTicketRecord(data, self.settings.TicketByteCount)
}

// The nonce ticket was signed for, nil where the map holds none.
func (self *searchSignerTickets) nonceOf(ctx context.Context, ticket []byte) ([]byte, error) {
	data, found, err := self.redis.Get(ctx, searchSignerTicketKey(ticket))
	if err != nil || !found {
		return nil, err
	}
	if len(data) != self.settings.webSearch().NonceByteCount {
		return nil, errors.New("searchsigner: a ticket's nonce that does not read")
	}
	return data, nil
}

// What a claim found.
type searchSignerClaim int

const (
	// Both families now hold this authorization: the first write, or the same authorization written before.
	searchSignerClaimed searchSignerClaim = iota
	// The ticket is bound to another nonce, or the nonce to another authorization.
	searchSignerClaimConflict
)

// Writes record for nonce into both families, each only where absent: claimed where they now hold it, a conflict
// where either holds another's. A conflict found at the second family leaves the first as it was written, for its
// ttl, which a later claim of the same authorization finds as its own.
func (self *searchSignerTickets) claim(ctx context.Context, nonce []byte, record *searchSignerTicketRecord) (searchSignerClaim, error) {
	ticketKey := searchSignerTicketKey(record.ticket)
	set, err := self.redis.SetIfAbsent(ctx, ticketKey, nonce, self.settings.TicketTtl)
	if err != nil {
		return 0, err
	}
	if !set {
		stood, found, err := self.redis.Get(ctx, ticketKey)
		if err != nil {
			return 0, err
		}
		if !found || !bytes.Equal(stood, nonce) {
			return searchSignerClaimConflict, nil
		}
	}
	nonceKey := searchSignerNonceKey(nonce)
	set, err = self.redis.SetIfAbsent(ctx, nonceKey, record.encode(), self.settings.TicketTtl)
	if err != nil {
		return 0, err
	}
	if !set {
		stood, err := self.byNonce(ctx, nonce)
		if err != nil {
			return 0, err
		}
		if !record.same(stood) {
			return searchSignerClaimConflict, nil
		}
	}
	return searchSignerClaimed, nil
}

// Drops nonce's authorization from every family, the first two only while they still hold this authorization's value.
func (self *searchSignerTickets) drop(ctx context.Context, nonce []byte, record *searchSignerTicketRecord) error {
	if err := self.redis.Delete(ctx, []string{searchSignerTransactionKey(nonce)}); err != nil {
		return err
	}
	if _, err := self.redis.CompareAndDelete(ctx, searchSignerNonceKey(nonce), record.encode()); err != nil {
		return err
	}
	if _, err := self.redis.CompareAndDelete(ctx, searchSignerTicketKey(record.ticket), nonce); err != nil {
		return fmt.Errorf("searchsigner: a ticket was not dropped: %w", err)
	}
	return nil
}
