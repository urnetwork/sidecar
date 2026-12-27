//go:build !ios_extension && !sidecar_http

// A pre-approved auth key made from a browser (DESIGN 7.8, 7.9; decision 1441): this device holds no sign-in to ask the
// server with, and the page that has one gets no secret that lets a device in.
//
//	may      who may make one for the role is the log's word (PreApprovalRefusal), and the server decides again
//	yes      the browser's key confirms the role, how many devices, the days and the name, each time, before anything is
//	         asked of the server. The log itself asks no key for a Delegation, so this question is the browser's only one
//	ask      the caller's page asks the server for the key, whose answer lets no device in without a person's yes. This
//	         device makes the seeds, signs their public halves and joins the key's #<bundle> to the answer, which the
//	         caller shows in the key origin's own sheet alone
//	exactly  the Delegation says what was confirmed and nothing that the page answered: the role's tag, the count, and an
//	         end that is never later than the days confirmed
//	fails    a key whose Delegation was not signed is ended at the server, best effort: it admits nobody by itself

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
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

// What the browser's key confirms, line by line.
func (self *Sidecar) authKeyFacts(ask *AuthKeyAsk) []*ApprovalLine {
	return harnessSaveFact(func(facts *harnessSaveFacts) {
		facts.part(HarnessSaveWordKeyLetsIn, "devices that show a new auth key are let in without a question").names(ApprovalLineTag, []string{ask.Role})
		facts.number(HarnessSaveFactKeyDevices, HarnessSaveFactKeyDevices, int64(ask.MaxUses))
		facts.number(HarnessSaveFactDays, HarnessSaveFactDays, int64(ask.ExpireDays))
		if ask.Name != "" {
			facts.name(HarnessSaveFactKeyName, ask.Name)
		}
		self.networkFact(facts)
	})
}

// Makes the key of ask: the browser's key confirms it, request has the server make the key, and this device signs what
// lets its devices in. end has the server end the key where that failed. check is for a log that asks the person's key
// for the Delegation too. An error of request comes back as it is, and nothing was signed then.
func (self *Sidecar) MakePreApprovedAuthKey(ctx context.Context, ask *AuthKeyAsk, request func(ctx context.Context) (*AuthKeyMinted, error), end func(ctx context.Context, authKeyId Id) error, check SidecarPresenceCheck) (*PreApprovedAuthKey, error) {
	if err := self.CheckAuthKeyAsk(ask); err != nil {
		return nil, err
	}
	asked := *ask
	gate, err := self.openHarnessSave(&harnessSaving{save: HarnessSaveTeamAuthKey, content: asked.content(), facts: self.authKeyFacts(&asked)})
	if err != nil {
		return nil, err
	}
	if gate.waits(nil) {
		if err := gate.confirm(ctx, Id{}); err != nil {
			return nil, err
		}
	}
	// their role can move while they are asked, and a device that could sign nothing asks for no key
	if err := self.CheckAuthKeyAsk(&asked); err != nil {
		return nil, err
	}
	latest := self.clock.Now().Add(time.Duration(asked.ExpireDays) * 24 * time.Hour)
	minted, err := request(ctx)
	if err != nil {
		return nil, err
	}
	made, err := self.joinPreApproval(ctx, &asked, minted, latest, check)
	if err != nil {
		if minted != nil && minted.AuthKeyId != (Id{}) && end != nil {
			if endErr := end(ctx, minted.AuthKeyId); endErr != nil {
				self.log.Infof("[identity]an auth key that lets nobody in stays at the server until its end: %s", endErr)
			}
		}
		return nil, err
	}
	return made, nil
}

// The key with its bundle, once the Delegation for it landed, and its name in the config.
func (self *Sidecar) joinPreApproval(ctx context.Context, asked *AuthKeyAsk, minted *AuthKeyMinted, latest time.Time, check SidecarPresenceCheck) (*PreApprovedAuthKey, error) {
	if minted == nil || minted.AuthKeyId == (Id{}) {
		return nil, fmt.Errorf("%w: the answer held no key", ErrPreApprovalUnavailable)
	}
	notAfter := latest
	if !minted.NotAfter.IsZero() && minted.NotAfter.Before(notAfter) {
		notAfter = minted.NotAfter
	}
	approval, err := NewPreApproval(&PreApprovalArgs{AuthKey: minted.AuthKey, TagIds: []Id{asked.TagId}, MaxUses: asked.MaxUses, NotAfter: notAfter})
	if err != nil {
		return nil, err
	}
	defer approval.Erase()
	signed, err := self.SignPreApproval(ctx, approval.Statement(), SidecarActConfirmed, check)
	if err != nil {
		return nil, err
	}
	authKey, err := approval.AuthKey(signed)
	if err != nil {
		return nil, errors.Join(err, self.endPreApproval(ctx, signed.DelegationId, check))
	}
	made := &PreApprovedAuthKey{AuthKeyId: minted.AuthKeyId, AuthKey: authKey, NotAfter: notAfter}
	if asked.Name != "" {
		if err := self.SetPreApprovedAuthKeyName(ctx, minted.AuthKeyId, signed.DelegationId, asked.Name, SidecarActConfirmed); err != nil {
			made.NameUnsaved = true
			self.log.Infof("[identity]a new auth key's name wasn't saved: %s", err)
		}
	}
	return made, nil
}

// Ends a Delegation whose key nobody was given.
func (self *Sidecar) endPreApproval(ctx context.Context, delegationId []byte, check SidecarPresenceCheck) error {
	_, err := self.SignDelegationRevoke(ctx, delegationId, false, 0, time.Time{}, SidecarActConfirmed, check)
	return err
}
