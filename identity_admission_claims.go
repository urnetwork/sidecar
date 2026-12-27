//go:build !ios_extension && !sidecar_http

// What the request to let a device in says of that device, for the person who decides it (Settings > Approvals; owner
// decision 1190): the name the device gave itself, as api holds it, and whose device it is said to be, by the address
// the config's head resolves the member to. Neither is a fact about the device: a page shows them as the request's own
// words beside the safety number, which stays what the person compares and what an approval rests on. So they are apart
// from SidecarApprovalItem: nothing signs them, checks them, or takes them into what a decision names, and one that was
// not read is no error, only a row that isn't shown.

package sidecar

import (
	"context"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

// The longest texts the claims hold, in characters. A longer one is cut, with a mark at its end: an address only past
// the longest one mail allows, since what is cut off is its domain.
const (
	sidecarAdmissionNameCharacterCount  = 100
	sidecarAdmissionEmailCharacterCount = 254
)

// What an admission's request says of its device. Untrusted text on one line, with no control or direction character.
type SidecarAdmissionClaims struct {
	// The name the device gave itself; empty for none, or for one that could not be read.
	DeviceName string
	// The address of the member it is said to be a device of; empty for one the config doesn't resolve, and for this
	// device's own member, whom MemberMine says.
	MemberEmail string
	// It is said to be a device of this device's own member.
	MemberMine bool
}

// A waiting device's name as api last answered it.
type sidecarAdmissionName struct {
	name    string
	askedAt time.Time
}

// Whether an item names a device that says something of itself: an admission's, its alarm's and a waiting recovery's,
// whose person the others can still ask.
func sidecarApprovalClaims(kind string) bool {
	return kind == SidecarApprovalAdmission || kind == SidecarApprovalAdmissionAlarm || kind == SidecarApprovalRecoveryWindow
}

// What the open admissions and recoveries among items say of their devices, by approval id: those of
// sidecarApprovalClaims' kinds, others are left out. It waits for a name it hasn't read, all of them side by side and no longer than
// SidecarAlarmSettings.AdmissionNameTimeout; one that didn't come, or is empty, is asked for again once
// AdmissionNameRetryTimeout passed, and one that came is kept while its device waits.
func (self *Sidecar) AdmissionClaims(ctx context.Context, items []*SidecarApprovalItem) map[Id]SidecarAdmissionClaims {
	claims := map[Id]SidecarAdmissionClaims{}
	waiting := map[Id]bool{}
	admissions := []*SidecarApprovalItem{}
	for _, item := range items {
		if item == nil || !sidecarApprovalClaims(item.Kind) {
			continue
		}
		admissions = append(admissions, item)
		if item.SidecarId != nil {
			waiting[*item.SidecarId] = true
		}
	}
	names := self.admissionNamesOf(ctx, waiting)
	if len(admissions) == 0 {
		return claims
	}
	ownMemberId, _ := self.OwnMemberId()
	emails := self.computeConfigMemberEmails()
	for _, item := range admissions {
		claim := SidecarAdmissionClaims{}
		if item.SidecarId != nil {
			claim.DeviceName = names[*item.SidecarId]
		}
		if item.MemberId != nil && *item.MemberId != (Id{}) {
			claim.MemberMine = *item.MemberId == ownMemberId
			if !claim.MemberMine {
				claim.MemberEmail = sidecarClaimText(emails[*item.MemberId], sidecarAdmissionEmailCharacterCount)
			}
		}
		claims[item.ApprovalId] = claim
	}
	return claims
}

// The names of the devices in waiting, asking api for those it hasn't, and forgetting every other device's.
func (self *Sidecar) admissionNamesOf(ctx context.Context, waiting map[Id]bool) map[Id]string {
	self.admissionNames.Range(func(sidecarId any, _ any) bool {
		if !waiting[sidecarId.(Id)] {
			self.admissionNames.Delete(sidecarId)
		}
		return true
	})
	settings := self.settings.alarmSettings()
	readCtx, cancel := context.WithTimeout(ctx, settings.AdmissionNameTimeout)
	defer cancel()
	var reads sync.WaitGroup
	for sidecarId := range waiting {
		now := self.clock.Now()
		if held, ok := self.admissionNames.Load(sidecarId); ok {
			if name := held.(*sidecarAdmissionName); name.name != "" || now.Sub(name.askedAt) < settings.AdmissionNameRetryTimeout {
				continue
			}
		}
		if self.sidecarApi == nil {
			continue
		}
		reads.Add(1)
		go func() {
			defer reads.Done()
			read := &sidecarAdmissionName{askedAt: now}
			record, err := self.sidecarApi.GetIdentity(readCtx, sidecarId, 0)
			if err == nil {
				read.name = sidecarClaimText(record.DeviceName, sidecarAdmissionNameCharacterCount)
			} else if ctx.Err() != nil {
				// whoever asked is gone, which says nothing of the name
				return
			}
			self.admissionNames.Store(sidecarId, read)
		}()
	}
	reads.Wait()
	names := map[Id]string{}
	for sidecarId := range waiting {
		if held, ok := self.admissionNames.Load(sidecarId); ok {
			names[sidecarId] = held.(*sidecarAdmissionName).name
		}
	}
	return names
}

// A text that another device wrote, on one line: every space and control character in a row as one space, with nothing
// that isn't seen or that turns the direction of what stands after it, cut to characterCount with a mark where it was
// longer.
func sidecarClaimText(text string, characterCount int) string {
	text = strings.Map(func(character rune) rune {
		switch {
		case unicode.IsSpace(character), unicode.IsControl(character):
			return ' '
		case character == utf8.RuneError, unicode.Is(unicode.Cf, character), unicode.Is(unicode.Other_Default_Ignorable_Code_Point, character):
			return -1
		}
		return character
	}, text)
	text = strings.Join(strings.Fields(text), " ")
	if characters := []rune(text); characterCount < len(characters) {
		return strings.TrimSpace(string(characters[:characterCount-1])) + "\u2026"
	}
	return text
}
