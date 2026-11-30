//go:build !ios_extension && !sidecar_http

// §27.7's new_destination (DESIGN-COMPUTE §27.7; SAFE-M13-07, D-SAFE-5): a taint-driven approval asks while its
// destination is new to the member. A destination is what an action reaches, keyed by its kind:
//
//	23 fetch_unlisted_url  the URL's registrable domain, by the Public Suffix List (x/net/publicsuffix), its host
//	                       lowercased in punycode; an IP literal is its own destination, and a public suffix, which
//	                       no one registers, is none, so it is never known
//	24 tainted_send        the enclave it reaches (field 42's enclave_id); a send into none has no destination
//	25 calendar_write      the calendar link (field 54's repo id)
//
// Kinds 26 and 27 have none: a connected service's writes reach the person's own account, and support is one fixed
// recipient (§28.8).
//
// Safe for concurrent use: nothing here holds state.

package sidecar

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"golang.org/x/net/publicsuffix"

	"github.com/urnetwork/sidecar/protocol"
)

// The action names no destination this rule can know: a public suffix, an empty host, a send into no enclave. Its
// new_destination holds.
var ErrSafetyNoDestination = errors.New("no destination the member could know")

// What an action reaches, as the member's record makes it known (see the file comment).
type SafetyDestination struct {
	// 23, 24 or 25.
	Kind SidecarActionKind
	// The registrable domain, the enclave's id or the calendar link's repo id, as the index keys it.
	Key string
}

// A registrable domain's destination: host's, lowercased, in punycode as field 4 carries it, by the Public Suffix List;
// an IP literal's own; ErrSafetyNoDestination for an empty host or a public suffix itself.
func SafetyFetchDestination(host string) (*SafetyDestination, error) {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if host == "" {
		return nil, fmt.Errorf("%w: an empty host", ErrSafetyNoDestination)
	}
	if address, err := netip.ParseAddr(host); err == nil {
		return &SafetyDestination{Kind: SidecarActionFetchUnlistedUrl, Key: address.Unmap().String()}, nil
	}
	domain, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrSafetyNoDestination, err)
	}
	return &SafetyDestination{Kind: SidecarActionFetchUnlistedUrl, Key: domain}, nil
}

// An enclave's destination.
func SafetyEnclaveDestination(enclaveId Id) *SafetyDestination {
	return &SafetyDestination{Kind: SidecarActionTaintedSend, Key: enclaveId.String()}
}

// A calendar link's destination.
func SafetyCalendarDestination(linkRepoId Id) *SafetyDestination {
	return &SafetyDestination{Kind: SidecarActionCalendarWrite, Key: linkRepoId.String()}
}

// The destination action reaches (see the file comment): nil with no error for a kind that has none, 26, 27 and every
// kind outside §27.4's; ErrSafetyNoDestination where a kind that has one names none it can know.
func SafetyDestinationOf(action *protocol.CanonicalAction) (*SafetyDestination, error) {
	switch SidecarActionKind(action.GetKind()) {
	case SidecarActionFetchUnlistedUrl:
		return SafetyFetchDestination(action.GetHost())
	case SidecarActionTaintedSend:
		enclaveId := action.GetEnclave().GetEnclaveId()
		if len(enclaveId) != recordIdByteCount {
			return nil, fmt.Errorf("%w: a send into no enclave", ErrSafetyNoDestination)
		}
		return SafetyEnclaveDestination(recordIdOf(enclaveId)), nil
	case SidecarActionCalendarWrite:
		link := action.GetCalendarLink()
		if len(link) != recordIdByteCount {
			return nil, fmt.Errorf("%w: a write naming no calendar link", ErrSafetyNoDestination)
		}
		return SafetyCalendarDestination(recordIdOf(link)), nil
	}
	return nil, nil
}
