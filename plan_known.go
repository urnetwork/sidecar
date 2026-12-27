//go:build !ios_extension && !sidecar_http

// What this device knows of its plan sign-ins beside the logins (DESIGN-COMPUTE §30.5), in its own sealed state. None
// of it opens an account.
//
//	host id   a UUID this device makes once, sent to a company that asks which install is signing in, and kept when the
//	          person signs out, as OpenAI asks
//	accounts  for each account that signed in here, the client id the company issued for it, so that a later sign-in is
//	          the same app to the company, and until when that account is at its limit. They stay when the login ends
//
// One account per plan and device. Another one can take its place, but not while an account of that plan is at its
// limit: spreading work over accounts is what the companies forbid, and nothing here offers it. With no reset time from
// the company the hold lasts until the account answers again, at most PlanSettings.AccountHoldMax.

package sidecar

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// The note's name and format, and a UUID URN's start (RFC 9562 section 4): identifiers.
const (
	planKnownNoteName          = "plan-known"
	planKnownNoteFormat uint32 = 1
	planHostIdUrnPrefix        = "urn:uuid:"
)

var (
	// Another account of the plan is asked for while one known here is at its limit.
	ErrPlanAnotherAtLimit = errors.New("plans: an account of this plan is at its limit, so no other can be used in its place")
	errPlanKnownNote      = errors.New("plans: this device's note about its sign-ins does not read")
)

// One account that signed in to a plan on this device.
type planKnownAccount struct {
	PlanId   string `json:"plan"`
	Iss      string `json:"iss"`
	Subject  string `json:"subject"`
	Name     string `json:"name"`
	ClientId string `json:"client_id"`
	// at its limit until then, 0 for not known to be
	HeldUntilMs int64 `json:"held_until_ms,omitempty"`
}

// See the file header.
type planKnownNote struct {
	Format uint32 `json:"format"`
	// 32 lowercase hex, "" before the first sign-in
	HostId string `json:"host_id,omitempty"`
	// the last to sign in first
	Accounts []*planKnownAccount `json:"accounts,omitempty"`
}

// This device's note about its sign-ins. Safe for concurrent use.
type planKnown struct {
	notes    func() (SidecarStore, error)
	settings *PlanSettings

	// whether the note was seen to hold no account at a limit, so that a call needs not read it
	free atomic.Bool

	// held across the note's I/O
	noteLock sync.Mutex
}

// Whether an account may be held at its limit.
func (self *planKnown) mayHold() bool {
	return !self.free.Load()
}

// The note as it stands, empty for none. Call it with noteLock held.
func (self *planKnown) readWithLock() (*planKnownNote, SidecarStore, error) {
	if self.notes == nil {
		return nil, nil, errPlanKnownNote
	}
	store, err := self.notes()
	if err != nil {
		return nil, nil, err
	}
	if store == nil {
		return nil, nil, errPlanKnownNote
	}
	note := &planKnownNote{Format: planKnownNoteFormat}
	reader, err := store.Open(planKnownNoteName)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return note, store, nil
	}
	if err != nil {
		return nil, nil, err
	}
	defer reader.Close()
	content, err := io.ReadAll(io.LimitReader(reader, int64(self.settings.SignInResponseMaxByteCount)+1))
	if err != nil {
		return nil, nil, err
	}
	if self.settings.SignInResponseMaxByteCount < len(content) || json.Unmarshal(content, note) != nil || note.Format != planKnownNoteFormat ||
		note.HostId != "" && (len(note.HostId) != 2*self.settings.HostIdByteCount || !planHexValid(note.HostId, 2*self.settings.HostIdByteCount)) ||
		slices.Contains(note.Accounts, nil) {
		// one that doesn't read says nothing: the next sign-in is a first one, as on a new device
		return &planKnownNote{Format: planKnownNoteFormat}, store, nil
	}
	return note, store, nil
}

// Changes the note by change, which answers whether it did, and writes it whole.
func (self *planKnown) change(change func(note *planKnownNote) (bool, error)) error {
	self.noteLock.Lock()
	defer self.noteLock.Unlock()
	note, store, err := self.readWithLock()
	if err != nil {
		return err
	}
	changed, err := change(note)
	if err != nil {
		return err
	}
	self.free.Store(!slices.ContainsFunc(note.Accounts, func(account *planKnownAccount) bool { return account.HeldUntilMs != 0 }))
	if !changed {
		return nil
	}
	content, err := json.Marshal(note)
	if err != nil {
		return err
	}
	writer, err := store.Create(planKnownNoteName)
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(content); err != nil {
		return err
	}
	return writer.Commit()
}

// This device's host id, made and kept at the first call.
func (self *planKnown) hostId() (string, error) {
	hostId := ""
	err := self.change(func(note *planKnownNote) (bool, error) {
		if hostId = note.HostId; hostId != "" {
			return false, nil
		}
		value := make([]byte, self.settings.HostIdByteCount)
		if _, err := rand.Read(value); err != nil {
			return false, err
		}
		if len(value) == 16 {
			// a version 4 UUID (RFC 9562 section 5.4)
			value[6], value[8] = value[6]&0x0f|0x40, value[8]&0x3f|0x80
		}
		note.HostId = hex.EncodeToString(value)
		hostId = note.HostId
		return true, nil
	})
	return hostId, err
}

// hostId as a company is told it: urn:uuid:<the UUID>.
func planHostIdUrn(hostId string) string {
	if len(hostId) != 32 {
		return planHostIdUrnPrefix + hostId
	}
	return planHostIdUrnPrefix + strings.Join([]string{hostId[:8], hostId[8:12], hostId[12:16], hostId[16:20], hostId[20:]}, "-")
}

// The accounts of planId that signed in here, the last to sign in first.
func (self *planKnown) accounts(planId string) ([]*planKnownAccount, error) {
	self.noteLock.Lock()
	defer self.noteLock.Unlock()
	note, _, err := self.readWithLock()
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(note.Accounts, func(account *planKnownAccount) bool { return account.PlanId != planId }), nil
}

// Keeps account as the last to sign in to its plan, with the hold it had.
func (self *planKnown) remember(account *planKnownAccount) error {
	return self.change(func(note *planKnownNote) (bool, error) {
		kept := *account
		note.Accounts = slices.DeleteFunc(note.Accounts, func(known *planKnownAccount) bool {
			if !known.is(account.PlanId, account.Iss, account.Subject) {
				return false
			}
			kept.HeldUntilMs = known.HeldUntilMs
			return true
		})
		note.Accounts = slices.Insert(note.Accounts, 0, &kept)
		if self.settings.KnownAccountMaxCount < len(note.Accounts) {
			// one at its limit is dropped last, so that no number of sign-ins clears a hold
			last := len(note.Accounts) - 1
			for index := last; 0 < index; index -= 1 {
				if note.Accounts[index].HeldUntilMs == 0 {
					last = index
					break
				}
			}
			note.Accounts = slices.Delete(note.Accounts, last, last+1)
		}
		return true, nil
	})
}

// Whether the account is planId's subject at iss.
func (self *planKnownAccount) is(planId string, iss string, subject string) bool {
	return self.PlanId == planId && self.Iss == iss && self.Subject == subject
}

// Holds connection's account at its limit until untilMs, 0 for a limit that ended.
func (self *planKnown) hold(connection *Connection, untilMs int64) error {
	if connection == nil || connection.Plan == nil || connection.Issuer == nil {
		return errPlanKnownNote
	}
	return self.change(func(note *planKnownNote) (bool, error) {
		for _, known := range note.Accounts {
			if known.is(connection.Plan.Id, connection.Issuer.Iss, connection.Subject) {
				if known.HeldUntilMs == untilMs {
					return false, nil
				}
				known.HeldUntilMs = untilMs
				return true, nil
			}
		}
		if untilMs == 0 {
			return false, nil
		}
		account := &planKnownAccount{PlanId: connection.Plan.Id, Iss: connection.Issuer.Iss, Subject: connection.Subject, HeldUntilMs: untilMs}
		if connection.Account != nil {
			account.Name = connection.Account.Name
		}
		if len(connection.Tokens) != 0 {
			account.ClientId = connection.Tokens[0].ClientId
		}
		note.Accounts = append(note.Accounts, account)
		return true, nil
	})
}

// ErrPlanAnotherAtLimit while an account of planId other than subject's at iss is at its limit at now. An empty subject
// is no known account.
func (self *planKnown) checkAnother(planId string, iss string, subject string, now time.Time) error {
	accounts, err := self.accounts(planId)
	if err != nil {
		return err
	}
	for _, account := range accounts {
		if now.UnixMilli() < account.HeldUntilMs && !(subject != "" && account.is(planId, iss, subject)) {
			return ErrPlanAnotherAtLimit
		}
	}
	return nil
}

// Forgets clientId as the one issued for an account of planId here, so that its next sign-in asks for a new one.
func (self *PlanStore) forgetClient(planId string, clientId string) {
	if clientId == "" {
		return
	}
	if err := self.known.change(func(note *planKnownNote) (bool, error) {
		changed := false
		for _, account := range note.Accounts {
			if account.PlanId == planId && account.ClientId == clientId {
				account.ClientId, changed = "", true
			}
		}
		return changed, nil
	}); err != nil {
		self.connections.log.Warningf("[plans]a dropped client was not noted: %v", err)
	}
}
