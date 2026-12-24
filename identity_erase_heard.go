//go:build !ios_extension

// Whether a network's account is gone, asked of the server by this computer itself, before ur's daemon erases what it keeps
// of it (identity_erase.go). An app that deleted the account says so too, but its word alone erases nothing: any program
// that passed for the app could say it.
//
// api answers a token that it signed for a deleted network with network_deleted, on every route, and tells nobody else. So
// a read with the network's own token is the question: this device's, else the sign-in the app deleted the account with,
// which the daemon keeps nowhere. A token up to 180 days past its exp still gets the answer. Any other answer erases
// nothing, and neither does none.

package sidecar

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"time"
)

var (
	// The server was asked and didn't say that the account is gone.
	ErrSidecarAccountStands = errors.New("the server doesn't say that this network's account was deleted, so nothing was erased: ur logout signs this computer out")
	// The server didn't answer.
	ErrSidecarDeletionUnheard = errors.New("the server couldn't be asked whether this network's account was deleted, so nothing was erased: try again once this computer is online")
	// Neither this computer nor the caller has a token of the network.
	ErrSidecarDeletionNoSignIn = errors.New("this computer has no sign-in to ask the server with whether this network's account was deleted, so nothing was erased")
)

// The refusals' fixed ids, for a host that words them itself.
const (
	SidecarAccountStands         = "account_stands"
	SidecarDeletionUnheard       = "deletion_unheard"
	SidecarDeletionWithoutSignIn = "deletion_no_sign_in"
)

// The fixed id of HearNetworkDeleted's refusal, "" for any other error.
func SidecarDeletionRefusalReason(err error) string {
	switch {
	case errors.Is(err, ErrSidecarAccountStands):
		return SidecarAccountStands
	case errors.Is(err, ErrSidecarDeletionUnheard):
		return SidecarDeletionUnheard
	case errors.Is(err, ErrSidecarDeletionNoSignIn):
		return SidecarDeletionWithoutSignIn
	}
	return ""
}

// How long the server's answer is waited for.
const sidecarDeletionHeardTimeout = 20 * time.Second

// A backend that keeps directories of a network outside net/ (sidecarEraseBackend) and can say whether it has any.
type sidecarKeptBackend interface {
	keepsNetworkDirectory(networkId Id) (bool, error)
}

// nil where the server told this computer that networkId's account is gone, now or before, or where the computer keeps
// nothing of it. byJwt is a sign-in to the network that the caller has, "" for none. ErrSidecarEraseOtherNetwork for one
// that another Sidecar of the instance is in, else one of the errors above.
func (self *Sidecar) HearNetworkDeleted(ctx context.Context, networkId Id, byJwt string) error {
	if self.instance == nil {
		return ErrSidecarClosed
	}
	enrolledId := self.enrolledNetworkId()
	enrolled := enrolledId != nil && *enrolledId == networkId
	if enrolled && self.Status().Reason == SidecarReasonNetworkDeleted {
		return nil
	}
	if !enrolled {
		if document := self.instance.currentDocument(); document != nil && document.recordsNetwork(networkId) {
			return ErrSidecarEraseOtherNetwork
		}
		if kept, err := self.instance.keepsNetwork(networkId); err != nil || !kept {
			return err
		}
	}
	tokens := []string{}
	if enrolled {
		tokens = append(tokens, self.ownByJwt())
	}
	tokens = slices.DeleteFunc(append(tokens, byJwt), func(token string) bool { return sidecarJwtNetwork(token) != networkId })
	if len(tokens) == 0 {
		return ErrSidecarDeletionNoSignIn
	}
	if self.sidecarApi == nil {
		return ErrSidecarDeletionUnheard
	}
	ctx, cancel := context.WithTimeout(ctx, sidecarDeletionHeardTimeout)
	defer cancel()
	for _, token := range tokens {
		if err := self.askNetworkDeleted(ctx, token); !errors.Is(err, ErrSidecarAccountStands) {
			return err
		}
	}
	return ErrSidecarAccountStands
}

// One question, over an api client of its own: it changes nothing of the generation that runs.
func (self *Sidecar) askNetworkDeleted(ctx context.Context, byJwt string) error {
	api, err := newSidecarApi(self.settings, self.sidecarApi.Transport(), self.clock.Now)
	if err != nil {
		return err
	}
	api.SetByJwt(byJwt)
	defer api.SetByJwt("")
	_, err = api.GetSidecarLabel(ctx)
	refusal := &SidecarApiError{}
	switch {
	case err == nil:
		return ErrSidecarAccountStands
	case !errors.As(err, &refusal), http.StatusInternalServerError <= refusal.Status, refusal.Status == http.StatusTooManyRequests:
		// the transport's error may name a host
		self.log.Infof("[identity]the server didn't say whether a network's account was deleted: %s", err)
		return ErrSidecarDeletionUnheard
	case refusal.Status == http.StatusUnauthorized && refusal.Code == SidecarApiCodeNetworkDeleted:
		return nil
	}
	return ErrSidecarAccountStands
}

// This device's token, also of a generation that ended, "" for none that reads.
func (self *Sidecar) ownByJwt() string {
	if self.sidecarApi != nil {
		if byJwt := self.sidecarApi.currentByJwt(); byJwt != "" {
			return byJwt
		}
	}
	secrets := self.currentCoreSecrets()
	if secrets == nil {
		return ""
	}
	byJwt, err := loadSidecarByJwt(secrets)
	if err != nil {
		return ""
	}
	return byJwt
}

// The network byJwt names, the zero Id for none. Nothing is verified: the server judges the token.
func sidecarJwtNetwork(byJwt string) Id {
	parse := parseSidecarJwt(byJwt)
	if !parse.ok {
		return Id{}
	}
	networkId, err := ParseId(parse.stringClaim("network_id"))
	if err != nil {
		return Id{}
	}
	return networkId
}

// Whether this instance keeps anything of a network it isn't in: what a start over or a login that was cut off left, a
// store that a sign-out left, a session's folder of an earlier device, or what an erase still has to take.
func (self *SidecarInstance) keepsNetwork(networkId Id) (bool, error) {
	if document := self.currentDocument(); document != nil &&
		(document.erasesNetwork(networkId) || 0 <= document.retainedNetworkIndex(networkId) || 0 <= document.leftStoresIndex(networkId) ||
			0 < len(self.workspaceDevicesStanding(document, networkId))) {
		return true, nil
	}
	entries, err := self.backend.List(networkDirectoryPath(networkId) + "/")
	if err != nil || 0 < len(entries) {
		return true, err
	}
	if backend, ok := self.backend.(sidecarKeptBackend); ok {
		return backend.keepsNetworkDirectory(networkId)
	}
	return false, nil
}
