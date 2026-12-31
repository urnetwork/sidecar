//go:build !ios_extension && !sidecar_http

// A pre-approved auth key made from a browser (DESIGN 7.8, 7.9; decision 1441): this device holds no sign-in to ask the
// server with, and the page that has one gets no secret that lets a device in.
//
//	may      who may make one for the role is the log's word (PreApprovalRefusal), and the server decides again
//	yes      the browser's key signs what lets the devices in, before anything is asked of the server, and its sheet says the
//	         role, how many devices, until when, the name and the network. It is asked once, and a browser without a key makes
//	         none
//	ask      the caller's page asks the server for the key, whose answer lets no device in without a person's yes. This
//	         device made the seeds, and joins the key's #<bundle> to the answer, which the caller shows in the key origin's
//	         own sheet alone
//	exactly  the Delegation says what was confirmed and nothing that the page answers
//	fails    a statement whose key didn't come is taken back, and a key that couldn't be joined is ended at the server,
//	         both best effort: neither lets anybody in by itself

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
	"time"
)

// A pre-approved key as it is asked for.
type AuthKeyAsk struct {
	// What the Team calls it, "" for nothing.
	Name string
	// The role that its devices take, by its tag, and its name for the question.
	TagId Id
	Role  string
	// How many devices it lets in, and for how many days.
	MaxUses    int
	ExpireDays int
}

// What the server answered: the key, which has no bundle, its id there, and its end.
type AuthKeyMinted struct {
	AuthKeyId Id
	AuthKey   string
	NotAfter  time.Time
}

// A pre-approved key, a secret for the person who made it alone.
type PreApprovedAuthKey struct {
	AuthKeyId Id
	AuthKey   string
	NotAfter  time.Time
	// The name that was asked for isn't in the network's config: the key is good, and nobody sees what it is for.
	NameUnsaved bool
}

// Refuses an ask that this device's person may not make, or that no question could show as it is: ErrPreApprovalRefused,
// ErrPreApprovalStorage, ErrPreApprovalUnavailable or ErrConfigAuthKeyNameInvalid.
func (self *Sidecar) CheckAuthKeyAsk(ask *AuthKeyAsk) error {
	if ask == nil || ask.TagId == (Id{}) || ask.Role == "" || ask.MaxUses < 1 || int64(math.MaxUint32) < int64(ask.MaxUses) || ask.ExpireDays < 1 {
		return fmt.Errorf("%w: a key names a role, how many devices and how many days", ErrPreApprovalRefused)
	}
	if name, err := ConfigAuthKeyNameOf(ask.Name, nil); err != nil {
		return err
	} else if name != ask.Name {
		return ErrConfigAuthKeyNameInvalid
	}
	_, identity, state, err := self.preApprovalSources()
	if err != nil {
		return err
	}
	if state.delegationMaxLifetime() < time.Duration(ask.ExpireDays)*24*time.Hour {
		return fmt.Errorf("%w: a key lets devices in for %d days at the most", ErrPreApprovalRefused, int(state.delegationMaxLifetime()/(24*time.Hour)))
	}
	return preApprovalRefusal(state, identity.SidecarId, []Id{ask.TagId}, self.statementTime())
}

// The whole of the ask, for the person's yes.
func (self *AuthKeyAsk) content() []byte {
	content := []byte("ur auth key that lets devices in 1 ")
	content = append(content, self.TagId.Bytes()...)
	content = binary.BigEndian.AppendUint32(content, uint32(self.MaxUses))
	content = binary.BigEndian.AppendUint32(content, uint32(self.ExpireDays))
	content = binary.BigEndian.AppendUint32(content, uint32(len(self.Role)))
	content = append(content, self.Role...)
	return append(content, self.Name...)
}

// SHA-256 of the whole ask, in hex, for a sheet that says what it confirms.
func (self *AuthKeyAsk) Digest() string {
	digest := sha256.Sum256(self.content())
	return hex.EncodeToString(digest[:])
}

// Makes the key of ask: the browser's key signs what lets its devices in by check, request has the server make the key, and
// end has the server end a key that couldn't be joined to it. ErrSidecarActPresence, with nothing asked of the server,
// where the person said no or there is nobody to ask. An error of request comes back as it is.
func (self *Sidecar) MakePreApprovedAuthKey(ctx context.Context, ask *AuthKeyAsk, request func(ctx context.Context) (*AuthKeyMinted, error), end func(ctx context.Context, authKeyId Id) error, check SidecarPresenceCheck) (*PreApprovedAuthKey, error) {
	if err := self.CheckAuthKeyAsk(ask); err != nil {
		return nil, err
	}
	asked := *ask
	latest := self.clock.Now().Add(time.Duration(asked.ExpireDays) * 24 * time.Hour)
	approval, err := newPreApproval(&PreApprovalArgs{TagIds: []Id{asked.TagId}, MaxUses: asked.MaxUses, NotAfter: latest})
	if err != nil {
		return nil, err
	}
	defer approval.Erase()
	statement := approval.Statement()
	statement.facts = harnessSaveFact(func(facts *harnessSaveFacts) {
		if asked.Name != "" {
			facts.name(HarnessSaveFactKeyName, asked.Name)
		}
		self.networkFact(facts)
	})
	signed, err := self.SignPreApproval(ctx, statement, SidecarActConfirmed, check)
	if err != nil {
		return nil, err
	}
	minted, err := request(ctx)
	if err == nil && (minted == nil || minted.AuthKeyId == (Id{})) {
		err = fmt.Errorf("%w: the answer held no key", ErrPreApprovalUnavailable)
	}
	made := &PreApprovedAuthKey{NotAfter: latest}
	if err == nil {
		made.AuthKeyId = minted.AuthKeyId
		made.AuthKey, err = approval.authKeyFor(minted.AuthKey, signed)
	}
	if err != nil {
		// the person may have left, and a statement with no key is taken back all the same
		undoCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), preApprovalUndoTimeout)
		defer cancel()
		if endErr := self.endPreApproval(undoCtx, signed.DelegationId, check); endErr != nil {
			self.log.Infof("[identity]what lets in the devices of a key that nobody has stays until its end: %s", endErr)
		}
		if minted != nil && minted.AuthKeyId != (Id{}) && end != nil {
			if endErr := end(undoCtx, minted.AuthKeyId); endErr != nil {
				self.log.Infof("[identity]an auth key that lets nobody in stays at the server until its end: %s", endErr)
			}
		}
		return nil, err
	}
	if !minted.NotAfter.IsZero() && minted.NotAfter.Before(latest) {
		made.NotAfter = minted.NotAfter
	}
	if asked.Name != "" {
		if err := self.SetPreApprovedAuthKeyName(ctx, minted.AuthKeyId, signed.DelegationId, asked.Name, SidecarActConfirmed); err != nil {
			made.NameUnsaved = true
			self.log.Infof("[identity]a new auth key's name wasn't saved: %s", err)
		}
	}
	return made, nil
}

// How long taking back what was made for a key that didn't come may take.
const preApprovalUndoTimeout = 30 * time.Second

// Ends a Delegation whose key nobody was given.
func (self *Sidecar) endPreApproval(ctx context.Context, delegationId []byte, check SidecarPresenceCheck) error {
	_, err := self.SignDelegationRevoke(ctx, delegationId, false, 0, time.Time{}, SidecarActConfirmed, check)
	return err
}
