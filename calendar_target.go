//go:build !ios_extension && !sidecar_http

// A calendar link's target (DESIGN-COMPUTE §23.6's Its identity, §23.9; MAILCAL-M13-01): where the link writes, as a
// SHA-256 that kind 25 binds beside the link's repo id (CanonicalAction field 55), and an approving device recomputes
// from its own copy of the link, signing nothing where the two differ (§23.9, D-MAILCAL-11). The repo id names the
// link and never changes; the target changes whenever the link points at another calendar or account, so an approval
// made for one calendar writes to no other.
//
//	target  SHA-256( "urnetwork-compute-v1/calendar-target"
//	                 || u16be(len salt)     || salt
//	                 || u16be(len form)     || form
//	                 || account
//	                 || u16be(len calendar) || calendar )
//	account caldav: u16be(len principal) || principal, the principal URL its discovery found
//	        google, microsoft: u16be(len iss) || iss || u16be(len sub) || sub, its connection's issuer and subject
//	calendar caldav: the collection's URL; google, microsoft: the provider's calendar id
//
// §23.6 names the inputs, not their bytes; each field is written after its u16be length, in the order §23.6 lists
// them, the label first and unprefixed (QD-1236, compute-plan-calendar-target-bytes, option 1). The form is among the
// inputs, so the account's one field (caldav) and two (the OAuth forms) never read as one another. The salt, which only
// a reader of the link holds, keeps the hash from naming a calendar to anyone who could guess its URL or id.
//
// An ics link writes nowhere, so it has no target: asking for one is refused.

package sidecar

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
)

// What every target hashes first: an identifier of the format.
const calendarLinkTargetLabel = "urnetwork-compute-v1/calendar-target"

// An ics link, which only reads, asked for a target.
var ErrCalendarLinkNoTarget = errors.New("an ics link writes nowhere and has no target")

// The account an OAuth form's target names: its connection's issuer and subject (§25.6), which a connection never
// changes (§25.7).
type CalendarConnectionAccount struct {
	Issuer  string
	Subject string
}

// The link's target, 32 bytes: see the file header. connection is required for the OAuth forms and must be nil for
// caldav, whose account is its own principal URL. A link without the fields its form names, a field past 65,535 bytes,
// or an ics link is refused.
func CalendarLinkTarget(link *CalendarLink, connection *CalendarConnectionAccount) ([]byte, error) {
	if link == nil || len(link.Salt) != calendarLinkSaltByteCount || link.Calendar == nil {
		return nil, fmt.Errorf("%w: a target needs the link's salt and calendar", ErrCalendarLinkInvalid)
	}
	var account []string
	var calendar string
	switch link.Form {
	case CalendarLinkFormCaldav:
		if connection != nil {
			return nil, fmt.Errorf("%w: a caldav link's account is its own principal", ErrCalendarLinkInvalid)
		}
		account = []string{link.Account}
		calendar = link.Url
	case CalendarLinkFormGoogle, CalendarLinkFormMicrosoft:
		if connection == nil || connection.Issuer == "" || connection.Subject == "" {
			return nil, fmt.Errorf("%w: an OAuth link's target needs its connection's issuer and subject", ErrCalendarLinkInvalid)
		}
		account = []string{connection.Issuer, connection.Subject}
		calendar = link.Calendar.Id
	case CalendarLinkFormIcs:
		return nil, ErrCalendarLinkNoTarget
	default:
		return nil, fmt.Errorf("%w: a form this build does not take", ErrCalendarLinkInvalid)
	}
	if account[0] == "" || calendar == "" {
		return nil, fmt.Errorf("%w: a target needs the link's account and calendar", ErrCalendarLinkInvalid)
	}
	fields := [][]byte{link.Salt, []byte(link.Form)}
	for _, part := range account {
		fields = append(fields, []byte(part))
	}
	fields = append(fields, []byte(calendar))
	hash := sha256.New()
	hash.Write([]byte(calendarLinkTargetLabel))
	for _, field := range fields {
		if math.MaxUint16 < len(field) {
			return nil, fmt.Errorf("%w: a target field of %d bytes", ErrCalendarLinkInvalid, len(field))
		}
		hash.Write(binary.BigEndian.AppendUint16(nil, uint16(len(field))))
		hash.Write(field)
	}
	return hash.Sum(nil), nil
}
