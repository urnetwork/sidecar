//go:build !ios_extension && !sidecar_http

// The settings of a member whose newest versions a device wrote that counts no longer (owner decisions 1125 and 1135;
// QD-1392). Such a version starts nothing and allows nothing. What it limited stays limited all the same, so that no
// model, mail or decision opens because the device that closed it is gone.
//
//	counts     each setting below at the strictest of its default, the newest version that counts and every version
//	           passed over above that one: a thief who writes a loose version over the person's strict one hides nothing,
//	           and can only make things stricter
//	names      the page lists each such setting with the device that wrote its value, until the person answers
//	answer     a version of the person's own that says the setting's value, the same or another. The others stay open,
//	           written into that version ("unconfirmed"), so neither it nor older versions nobody read settle them
//	unread     where the versions weren't read to a counting one, a stricter value may stand below. What was read counts at
//	           its strictest, and the models wait for the person's answer: none counts as allowed before it
//	egress     the narrower of the counting version's and each one's passed over, the default taking no part: another
//	           exit is not a narrower one. Where two can't be held against each other, no text leaves for a model until
//	           the person says how, and a model on this device goes on
//	unreadable a passed-over value that doesn't read counts as nothing, not as a refusal of everything
//
// An acknowledgment or a grant has no default to fall back to: it counts where the newest counting version and every one
// passed over hold it, so a device that took it back is still heard.
//
// What a browser wrote of automatic approvals with nobody behind it waits in the same way (safety_modes_proof.go).
//
// What the person said should have been asked (safety_marks.go) counts from every version alike, and asks nothing: each
// only narrows, and has its own way to end.
//
// The standing instructions limit nothing this file could compare: the newest text that counts is used, and another one
// of a device passed over is only shown beside it until the person says which they want. A choice that limits nothing,
// the default model, a pick or a tier's, is passed over with the version that holds it, and the page names it as not used
// any more until the person writes their settings next.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
)

const memberHarnessConfigUnconfirmedKey = "unconfirmed"

// A setting the person has yet to say, and what counts until then.
type MemberHarnessConfigUnconfirmed struct {
	// The setting's path in the file, joined by dots.
	Name string `json:"name"`
	// The value that counts, none for the default.
	Value json.RawMessage `json:"value,omitempty"`
	// The device that wrote it and when. None where no device's version made it stricter.
	SidecarId  *Id   `json:"sidecar_id,omitempty"`
	TimeMillis int64 `json:"time_ms,omitempty"`
	// No value is known to be strict enough, so what the setting limits waits for the answer.
	Ask bool `json:"ask,omitempty"`
	// What that device wrote where neither value is clearly the stricter, or a text it wrote in place of Value: for the
	// page alone, nothing uses it, and no write keeps a text.
	Theirs json.RawMessage `json:"theirs,omitempty"`
	// Why the person is asked, for the page to say in one sentence (Why).
	Reason MemberSettingReason `json:"reason,omitempty"`
}

// Why a setting waits for the person.
type MemberSettingReason string

const (
	// The device wrote the value that counts.
	MemberSettingWritten MemberSettingReason = "written"
	// The newest settings came from a device that counts no longer, so it is back at its strict value, also where that
	// device never changed it.
	MemberSettingReset MemberSettingReason = "reset"
	// Older versions weren't all read, so a stricter value may be missing.
	MemberSettingUnread MemberSettingReason = "unread"
	// The device had set it differently, and neither value is clearly the stricter.
	MemberSettingUnclear MemberSettingReason = "unclear"
	// The device wrote another text, which isn't used.
	MemberSettingOther MemberSettingReason = "other"
	// A browser turned it on, and nothing shows that the person confirmed it with their passkey.
	MemberSettingUnproven MemberSettingReason = "unproven"
)

// The reason in one sentence, device naming the one it came from.
func (self MemberSettingReason) Why(device string) string {
	switch self {
	case MemberSettingWritten:
		return "Set on " + device + ", which was removed. It holds until you confirm it."
	case MemberSettingReset:
		return "Your settings were last saved on " + device + ", which was removed, so this is back at its strict value, even if it wasn't changed there."
	case MemberSettingUnread:
		return "Not all older versions of your settings could be read, so a stricter value may be missing here."
	case MemberSettingUnclear:
		return "Set differently on " + device + ", which was removed, and neither value is clearly the stricter one."
	case MemberSettingOther:
		return "Written differently on " + device + ", which was removed."
	case MemberSettingUnproven:
		return "Turned on in a browser, " + device + ", without your passkey. It stays off until you turn it on yourself."
	}
	return ""
}

// The settings for a terminal: under each reason, said once, the names and the values that count, with the other value
// where neither is clearly the stricter. device is the one whose settings aren't used, nil for one not known.
func MemberSettingsLines(settings []*MemberHarnessConfigUnconfirmed, device *Id) []string {
	groups := map[string][]string{}
	whys := []string{}
	for _, entry := range settings {
		if entry == nil {
			continue
		}
		name := "a device that was removed"
		if writer := cmp.Or(entry.SidecarId, device); writer != nil {
			name = writer.String()
		}
		value := func(raw json.RawMessage) string {
			compact := &bytes.Buffer{}
			if len(raw) == 0 || json.Compact(compact, raw) != nil {
				return "the default"
			}
			return HarnessSanitizeLine(compact.String())
		}
		line := "  " + HarnessSanitizeLine(entry.Name) + "  " + value(entry.Value)
		if setting := memberSettingOf(entry.Name); setting != nil && setting.isText {
			line = "  " + entry.Name + "  yours stay in use, and the ones written there are in the history"
		} else if entry.Reason == MemberSettingUnclear {
			line += ", there " + value(entry.Theirs)
		}
		why := entry.Reason.Why(name)
		if groups[why] == nil {
			whys = append(whys, why)
		}
		groups[why] = append(groups[why], line)
	}
	lines := []string{}
	for _, why := range whys {
		if why != "" {
			lines = append(lines, why)
		}
		lines = append(lines, groups[why]...)
	}
	return lines
}

// A choice that limits nothing, as the newest version passed over held it: not used any more.
type MemberSettingNotUsed struct {
	Name string `json:"name"`
	// None where that version had taken the person's away.
	Value      json.RawMessage `json:"value,omitempty"`
	SidecarId  Id              `json:"sidecar_id"`
	TimeMillis int64           `json:"time_ms"`
}

// A device whose versions of a file count no longer, and when it wrote its newest.
type MemberHarnessConfigPassedOver struct {
	SidecarId  Id    `json:"sidecar_id"`
	TimeMillis int64 `json:"time_ms"`
	// whether memory is off in that version, for the memory's file alone
	isMemoryOff bool
}

// How one setting's values are held against each other.
type memberSetting struct {
	path []string
	// what counts at most once a version was passed over, nil for the default
	floor json.RawMessage
	// the stricter of two values, nil being one left out, and the first where both are as strict. false where no value is
	// known to be as strict as both. A value that doesn't read is an error
	stricter func(a json.RawMessage, b json.RawMessage) (json.RawMessage, bool, error)
	// whether it is a grant or an acknowledgment, which is only kept or taken back here
	isGrant bool
	// whether the default takes no part in the comparison, for a grant as well
	isBare bool
	// whether what it limits waits for the person while older versions are unread
	isAsked bool
	// whether it is a text, of which the counting one is used whatever a version passed over says
	isText bool
	// for things the person said once each, which only narrow, nil for any other setting: what every version says counts
	// with nothing to answer, and the person's next version, made at millis, takes it in as this gives it
	keep func(value json.RawMessage, millis int64) json.RawMessage
}

// The setting's path joined with dots.
func (self *memberSetting) name() string {
	return strings.Join(self.path, ".")
}

// The settings that limit what runs, what leaves the device or what passes unasked, by name.
var memberSettings = func() []*memberSetting {
	settings := []*memberSetting{
		{path: []string{harnessAutoMarksKey}, stricter: bothSafetyMarks, keep: keepSafetyMarks},
		{path: []string{harnessApprovalsKey}, floor: harnessModelsJson(map[string]string{"mode": safetyApprovalModeAsk}), stricter: stricterApprovals},
		{path: []string{harnessModelsKeyName, harnessModelsFieldAllow}, stricter: stricterAllow, isAsked: true},
		{path: []string{harnessModelsKeyName, harnessModelsFieldTiers}, stricter: stricterTiers, isAsked: true},
		{path: []string{harnessModelsKeyName, harnessModelsFieldTeeOnly}, stricter: stricterFlag(true, false), isAsked: true},
		{path: []string{harnessModelsKeyName, harnessModelsFieldResidency}, stricter: stricterResidency, isAsked: true},
		{path: []string{harnessModelsKeyName, harnessModelsFieldEgress}, stricter: stricterEgress, isAsked: true, isBare: true},
		{path: []string{harnessModelsKeyName, harnessModelsFieldAnySeller}, stricter: stricterSellers},
		{path: []string{harnessModelsKeyName, harnessModelsFieldMcpMail}, stricter: stricterFlag(false, true)},
		{path: []string{harnessModelsKeyName, harnessModelsFieldSignInMail}, stricter: stricterFlag(HarnessSignInMailWithhold, HarnessSignInMailWithhold)},
		{path: []string{harnessModelsKeyName, harnessModelsFieldSearch}, stricter: stricterSearchEngine},
		{path: []string{"harness", harnessCacheLongerKey}, floor: harnessModelsJson(HarnessCacheLongerOff), stricter: stricterFlag(HarnessCacheLongerOff, HarnessCacheLongerAuto)},
		{path: []string{harnessDeadlineDefaultsKey}, stricter: stricterDeadlines},
		{path: []string{computeDisclosureAckKeyCompute, computeDisclosureAckKeyDisclosures}, stricter: stricterAcknowledgments, isGrant: true, isBare: true},
		{path: []string{computeDisclosureAckKeyCompute, "indexer_grant"}, stricter: stricterGrant, isGrant: true, isBare: true},
		{path: []string{"programs"}, stricter: stricterRefinements, isGrant: true, isBare: true},
		{path: []string{harnessInstructionsKey}, stricter: sameText, isText: true},
	}
	slices.SortFunc(settings, func(a *memberSetting, b *memberSetting) int { return cmp.Compare(a.name(), b.name()) })
	return settings
}()

// The setting of that name, or nil.
func memberSettingOf(name string) *memberSetting {
	for _, setting := range memberSettings {
		if setting.name() == name {
			return setting
		}
	}
	return nil
}

// A value of a setting held against the ones before it.
type memberSettingFold struct {
	value      json.RawMessage
	sidecarId  *Id
	timeMillis int64
	ask        bool
	// the newest value that couldn't be held against the one before it, nil for none
	unclear *memberSettingFold
}

// What the versions passed over so far say of the settings. One kept or answered never changes.
type memberSettingsFold struct {
	// the devices that wrote them, newest first
	passedOver []*MemberHarnessConfigPassedOver
	settings   map[string]*memberSettingFold
	// the newest of them that reads, and what wrote it
	newest        *MemberHarnessConfigRead
	newestVersion *EvsHistoryVersion
	// the bytes of one are gone, so what it limited isn't known
	isUnread bool
}

// The fold, with a version whose bytes are gone where isUnread.
func (self *memberSettingsFold) unread(isUnread bool) *memberSettingsFold {
	if !isUnread || self != nil && self.isUnread {
		return self
	}
	fold := &memberSettingsFold{settings: map[string]*memberSettingFold{}, isUnread: true}
	if self != nil {
		fold.passedOver, fold.settings, fold.newest, fold.newestVersion = self.passedOver, self.settings, self.newest, self.newestVersion
	}
	return fold
}

// Whether a version of that device's was passed over already.
func (self *memberSettingsFold) passes(sidecarId Id) bool {
	return self != nil && slices.ContainsFunc(self.passedOver, func(named *MemberHarnessConfigPassedOver) bool { return named.SidecarId == sidecarId })
}

// The fold with one more version of a device of the member's own, whose settings read as read, nil where they don't.
func (self *memberSettingsFold) with(version *EvsHistoryVersion, read *MemberHarnessConfigRead) *memberSettingsFold {
	fold := &memberSettingsFold{settings: map[string]*memberSettingFold{}}
	if self != nil {
		fold.passedOver, fold.isUnread = slices.Clone(self.passedOver), self.isUnread
		fold.newest, fold.newestVersion = self.newest, self.newestVersion
	}
	if fold.newest == nil && read != nil {
		fold.newest, fold.newestVersion = read, version
	}
	if !self.passes(version.SignerSidecarId) {
		fold.passedOver = append(fold.passedOver, &MemberHarnessConfigPassedOver{SidecarId: version.SignerSidecarId, TimeMillis: version.Time.UnixMilli()})
	}
	for _, setting := range memberSettings {
		var held *memberSettingFold
		if self != nil {
			held = self.settings[setting.name()]
		}
		if read != nil {
			held = held.with(setting, read, version)
		}
		if held != nil {
			fold.settings[setting.name()] = held
		}
	}
	return fold
}

// The stricter of what is held, nil for nothing yet, and what read says of the setting, written by version.
func (self *memberSettingFold) with(setting *memberSetting, read *MemberHarnessConfigRead, version *EvsHistoryVersion) *memberSettingFold {
	value, _ := read.Key(setting.path...)
	held := self
	if setting.isText {
		if _, _, err := setting.stricter(nil, value); held != nil || err != nil {
			return held
		}
		return &memberSettingFold{value: value, sidecarId: &version.SignerSidecarId, timeMillis: version.Time.UnixMilli()}
	}
	if held == nil {
		held = &memberSettingFold{value: setting.floor}
		if setting.isBare {
			held.value = value
		}
	}
	stricter, comparable, err := setting.stricter(held.value, value)
	if err != nil {
		return self
	}
	fold := &memberSettingFold{value: stricter, sidecarId: held.sidecarId, timeMillis: held.timeMillis, ask: held.ask || !comparable || read.isAsked(setting.path...), unclear: held.unclear}
	if !comparable && fold.unclear == nil {
		fold.unclear = &memberSettingFold{value: value, sidecarId: &version.SignerSidecarId, timeMillis: version.Time.UnixMilli()}
	}
	if self == nil && setting.isBare || !harnessJsonSame(held.value, stricter) {
		fold.sidecarId, fold.timeMillis = &version.SignerSidecarId, version.Time.UnixMilli()
	}
	return fold
}

// The fold with what older, a fold of the versions right below its own, says.
func (self *memberSettingsFold) join(older *memberSettingsFold) *memberSettingsFold {
	if self == nil || older == nil {
		return cmp.Or(self, older)
	}
	fold := &memberSettingsFold{passedOver: slices.Clone(self.passedOver), settings: maps.Clone(self.settings), isUnread: self.isUnread || older.isUnread}
	for _, passedOver := range older.passedOver {
		if !slices.ContainsFunc(fold.passedOver, func(named *MemberHarnessConfigPassedOver) bool { return named.SidecarId == passedOver.SidecarId }) {
			fold.passedOver = append(fold.passedOver, passedOver)
		}
	}
	if fold.newest, fold.newestVersion = self.newest, self.newestVersion; fold.newest == nil {
		fold.newest, fold.newestVersion = older.newest, older.newestVersion
	}
	for _, setting := range memberSettings {
		if held := older.settings[setting.name()]; held != nil {
			fold.settings[setting.name()] = fold.settings[setting.name()].join(setting, held)
		}
	}
	return fold
}

// The stricter of what is held, nil for nothing yet, and what older versions said of the setting.
func (self *memberSettingFold) join(setting *memberSetting, older *memberSettingFold) *memberSettingFold {
	if self == nil {
		return older
	}
	if setting.isText {
		return self
	}
	stricter, comparable, err := setting.stricter(self.value, older.value)
	if err != nil {
		stricter, comparable = self.value, false
	}
	fold := &memberSettingFold{value: stricter, sidecarId: self.sidecarId, timeMillis: self.timeMillis, ask: self.ask || older.ask || !comparable, unclear: self.unclear}
	if fold.unclear == nil && !comparable {
		fold.unclear = &memberSettingFold{value: older.value, sidecarId: older.sidecarId, timeMillis: older.timeMillis}
	} else if fold.unclear == nil {
		fold.unclear = older.unclear
	}
	if !harnessJsonSame(self.value, stricter) {
		fold.sidecarId, fold.timeMillis = older.sidecarId, older.timeMillis
	}
	return fold
}

// Makes read say of each setting what counts: fold's value where that is stricter than the file's own, and the ones the
// file still holds as unconfirmed. isUnread says that older versions weren't read.
func (self *MemberHarnessConfigRead) limit(fold *memberSettingsFold, isUnread bool) {
	if fold == nil && !isUnread {
		return
	}
	if fold == nil {
		fold = &memberSettingsFold{}
	}
	for _, passedOver := range fold.passedOver {
		self.namePassedOver(passedOver)
	}
	held := self.Unconfirmed
	self.Unconfirmed, self.kept = nil, nil
	for _, setting := range memberSettings {
		name := setting.name()
		own, _ := self.Key(setting.path...)
		folded := fold.settings[name]
		if setting.isText {
			if folded != nil && !harnessJsonSame(own, folded.value) {
				self.Unconfirmed = append(self.Unconfirmed, &MemberHarnessConfigUnconfirmed{
					Name: name, Value: own, SidecarId: folded.sidecarId, TimeMillis: folded.timeMillis, Theirs: folded.value, Reason: MemberSettingOther,
				})
			} else if index := slices.IndexFunc(held, func(entry *MemberHarnessConfigUnconfirmed) bool { return entry.Name == name }); 0 <= index {
				self.Unconfirmed = append(self.Unconfirmed, held[index])
			}
			continue
		}
		if folded == nil {
			folded = &memberSettingFold{value: setting.floor}
			if setting.isBare {
				folded.value = own
			}
		}
		value, comparable, err := setting.stricter(own, folded.value)
		if err != nil {
			// the file's own value doesn't read, which refuses by itself
			continue
		}
		isOwn := harnessJsonSame(own, value)
		if setting.keep != nil {
			if !isOwn {
				self.kept = append(self.kept, &MemberHarnessConfigEdit{Path: setting.path, Value: value})
			}
			continue
		}
		entry := &MemberHarnessConfigUnconfirmed{Name: name, Value: value, Ask: folded.ask || !comparable || isUnread && setting.isAsked}
		if !isOwn {
			entry.SidecarId, entry.TimeMillis = folded.sidecarId, folded.timeMillis
		}
		unclear := folded.unclear
		if !comparable {
			unclear = folded
		}
		if index := slices.IndexFunc(held, func(entry *MemberHarnessConfigUnconfirmed) bool { return entry.Name == name }); 0 <= index {
			entry.Ask = entry.Ask || held[index].Ask
			if isOwn {
				entry.SidecarId, entry.TimeMillis = held[index].SidecarId, held[index].TimeMillis
				entry.Reason, entry.Theirs = held[index].Reason, held[index].Theirs
			}
		} else if isOwn && !entry.Ask {
			continue
		}
		switch {
		case unclear != nil:
			entry.Reason, entry.Theirs, entry.SidecarId, entry.TimeMillis = MemberSettingUnclear, unclear.value, unclear.sidecarId, unclear.timeMillis
		case entry.Reason != "":
		case entry.Ask:
			entry.Reason = MemberSettingUnread
		case entry.SidecarId != nil:
			entry.Reason = MemberSettingWritten
		default:
			entry.Reason = MemberSettingReset
		}
		self.Unconfirmed = append(self.Unconfirmed, entry)
	}
	self.NotUsed = fold.notUsed(self)
	// a setting of a later version of this program stays as it is
	for _, entry := range held {
		if memberSettingOf(entry.Name) == nil {
			self.Unconfirmed = append(self.Unconfirmed, entry)
		}
	}
	self.show()
}

// The choices that limit nothing and that the newest version passed over held otherwise than read, by name.
func (self *memberSettingsFold) notUsed(read *MemberHarnessConfigRead) []*MemberSettingNotUsed {
	if self.newest == nil {
		return nil
	}
	notUsed := []*MemberSettingNotUsed{}
	for _, path := range memberOtherSettings(self.newest, read) {
		value, _ := self.newest.Key(path...)
		if own, _ := read.Key(path...); !harnessJsonSame(own, value) {
			notUsed = append(notUsed, &MemberSettingNotUsed{Name: strings.Join(path, "."), Value: value,
				SidecarId: self.newestVersion.SignerSidecarId, TimeMillis: self.newestVersion.Time.UnixMilli()})
		}
	}
	return notUsed
}

// The paths in reads of everything the person sets that memberSettings has no comparison for, by name: a key of the file,
// or a field of the keys that hold several settings.
func memberOtherSettings(reads ...*MemberHarnessConfigRead) [][]string {
	paths := [][]string{}
	for _, name := range harnessJsonNames(nil, reads...) {
		switch name {
		case memberHarnessConfigVersionKey, memberHarnessConfigPassedOverKey, memberHarnessConfigUnconfirmedKey, memberHarnessConfigOlderBelowKey, safetyApprovalProofKey:
		case harnessModelsKeyName, "harness", computeDisclosureAckKeyCompute:
			for _, nested := range harnessJsonNames([]string{name}, reads...) {
				if memberSettingOf(name+"."+nested) == nil {
					paths = append(paths, []string{name, nested})
				}
			}
		default:
			if memberSettingOf(name) == nil {
				paths = append(paths, []string{name})
			}
		}
	}
	return paths
}

// The names in the object at path in any of reads, in order. An object that isn't one names nothing.
func harnessJsonNames(path []string, reads ...*MemberHarnessConfigRead) []string {
	names := map[string]bool{}
	for _, read := range reads {
		object := read.object
		data := read.data
		if len(path) != 0 {
			data, _ = read.Key(path...)
			object, _ = parseHarnessJsonObject(data, 0, len(data))
		}
		if object == nil {
			continue
		}
		for _, member := range object.members {
			names[member.key] = true
		}
	}
	return slices.Sorted(maps.Keys(names))
}

// Names a device once, by its newest version.
func (self *MemberHarnessConfigRead) namePassedOver(passedOver *MemberHarnessConfigPassedOver) {
	if !slices.ContainsFunc(self.PassedOverDevices, func(named *MemberHarnessConfigPassedOver) bool { return named.SidecarId == passedOver.SidecarId }) {
		self.PassedOverDevices = append(self.PassedOverDevices, passedOver)
	}
}

// Takes what the file itself still holds of devices passed over and settings unconfirmed. One that doesn't read holds
// none.
func (self *MemberHarnessConfigRead) loadUnconfirmed() {
	passedOver := []*MemberHarnessConfigPassedOver{}
	if raw, held := self.Key(memberHarnessConfigPassedOverKey); held && json.Unmarshal(raw, &passedOver) == nil {
		for _, named := range passedOver {
			if named != nil && named.SidecarId != (Id{}) {
				self.namePassedOver(named)
			}
		}
	}
	entries := []*MemberHarnessConfigUnconfirmed{}
	if raw, held := self.Key(memberHarnessConfigUnconfirmedKey); !held || json.Unmarshal(raw, &entries) != nil {
		return
	}
	for _, entry := range entries {
		if entry == nil || entry.Name == "" {
			continue
		}
		if setting := memberSettingOf(entry.Name); setting != nil && setting.keep != nil {
			// never one to answer
			continue
		} else if setting != nil && setting.isText {
			entry.Value, _ = self.Key(setting.path...)
			entry.Theirs, entry.Ask = nil, false
		} else if setting != nil {
			// it may only be stricter than the file's own value
			own, _ := self.Key(setting.path...)
			value, comparable, err := setting.stricter(own, entry.Value)
			if err != nil {
				value, comparable = own, false
			} else if !comparable {
				entry.Reason, entry.Theirs = MemberSettingUnclear, entry.Value
			}
			entry.Value, entry.Ask = value, entry.Ask || !comparable
		}
		self.Unconfirmed = append(self.Unconfirmed, entry)
	}
	self.show()
}

// Makes Key answer with what counts of each unconfirmed setting in place of the file's own value.
func (self *MemberHarnessConfigRead) show() {
	data := self.fileBytes()
	if data == nil {
		data = memberHarnessConfigEmpty()
	}
	for _, entry := range self.Unconfirmed {
		setting := memberSettingOf(entry.Name)
		if setting == nil {
			continue
		}
		if edited, err := applyHarnessConfigEdit(data, &MemberHarnessConfigEdit{Path: setting.path, Value: entry.Value}); err == nil {
			data = edited
		}
		// where a parent is no object the key it would stand in doesn't read, which refuses by itself
	}
	for _, edit := range self.kept {
		if edited, err := applyHarnessConfigEdit(data, edit); err == nil {
			data = edited
		}
	}
	object, err := parseHarnessJsonObject(data, 0, len(data))
	if err != nil {
		return
	}
	if self.stored == nil {
		self.stored = self.data
	}
	self.data, self.object, self.isShown = data, object, true
}

// The read as the file itself says it, with nothing limited and nothing to confirm.
func (self *MemberHarnessConfigRead) file() *MemberHarnessConfigRead {
	data := self.fileBytes()
	object, err := parseHarnessJsonObject(data, 0, len(data))
	if err != nil {
		data, object = nil, nil
	}
	return &MemberHarnessConfigRead{Source: self.Source, Version: self.Version, WriterSidecarId: self.WriterSidecarId, data: data, object: object}
}

// The file's own bytes, nil for none.
func (self *MemberHarnessConfigRead) fileBytes() []byte {
	if self.isShown {
		return self.stored
	}
	return self.data
}

// Whether what the setting at path limits waits for the person's answer: no value is known to be strict enough.
func (self *MemberHarnessConfigRead) isAsked(path ...string) bool {
	return slices.ContainsFunc(self.Unconfirmed, func(entry *MemberHarnessConfigUnconfirmed) bool {
		return entry.Ask && isPathWithin(strings.Split(entry.Name, "."), path)
	})
}

// Whether path is prefix or stands under it.
func isPathWithin(path []string, prefix []string) bool {
	return len(prefix) <= len(path) && slices.Equal(path[:len(prefix)], prefix)
}

// The edits that make one write of edits: each setting they touch first at the value that counts, so that an edit within
// one starts from what the person saw, and with it answered; and what stays unconfirmed, and the devices passed over,
// kept in the file. millis is the time of the write.
func (self *MemberHarnessConfigRead) editsWithAnswers(path string, edits []*MemberHarnessConfigEdit, maxCount int, millis int64) ([]*MemberHarnessConfigEdit, error) {
	first, rest := []*MemberHarnessConfigEdit{}, []*MemberHarnessConfigUnconfirmed{}
	for _, entry := range self.Unconfirmed {
		path := strings.Split(entry.Name, ".")
		if !slices.ContainsFunc(edits, func(edit *MemberHarnessConfigEdit) bool {
			return edit != nil && (isPathWithin(path, edit.Path) || isPathWithin(edit.Path, path))
		}) {
			if memberSettingOf(entry.Name) != nil && memberSettingOf(entry.Name).isText {
				// the text is in the file already, and the other one in its history
				entry = &MemberHarnessConfigUnconfirmed{Name: entry.Name, SidecarId: entry.SidecarId, TimeMillis: entry.TimeMillis, Reason: entry.Reason}
			}
			rest = append(rest, entry)
		} else if memberSettingOf(entry.Name) != nil {
			first = append(first, &MemberHarnessConfigEdit{Path: path, Value: entry.Value})
		}
	}
	// what is kept is written into the person's own version, before an edit that starts from it
	for _, edit := range self.kept {
		setting := memberSettingOf((&memberSetting{path: edit.Path}).name())
		first = append(first, &MemberHarnessConfigEdit{Path: edit.Path, Value: setting.keep(edit.Value, millis)})
	}
	all := append(first, edits...)
	if len(self.PassedOverDevices) == 0 && len(self.Unconfirmed) == 0 {
		return all, nil
	}
	kept := func(key string, value any, count int) error {
		edit := &MemberHarnessConfigEdit{Path: []string{key}}
		if count != 0 {
			raw, err := json.Marshal(value)
			if err != nil {
				return err
			}
			edit.Value = raw
		}
		all = append(all, edit)
		return nil
	}
	if err := kept(memberHarnessConfigUnconfirmedKey, rest, len(rest)); err != nil {
		return nil, err
	}
	devices := self.PassedOverDevices[:min(len(self.PassedOverDevices), maxCount)]
	if path == MemberHarnessConfigPath && len(rest) == 0 {
		// nothing of theirs is left to ask about, where notes stay to be read
		devices = nil
	}
	return all, kept(memberHarnessConfigPassedOverKey, devices, len(devices))
}

// The change with an edit for each named setting that is unconfirmed and that it leaves as it is: the value that counts,
// now the person's own.
func (self MemberHarnessConfigChange) withAnswers(names []string) MemberHarnessConfigChange {
	return func(read *MemberHarnessConfigRead) ([]*MemberHarnessConfigEdit, error) {
		edits, err := self(read)
		if err != nil {
			return nil, err
		}
		answers := []*MemberHarnessConfigEdit{}
		for _, name := range names {
			entry, setting := read.unconfirmed(name), memberSettingOf(name)
			if entry == nil || setting == nil || slices.ContainsFunc(edits, func(edit *MemberHarnessConfigEdit) bool {
				return edit != nil && (isPathWithin(setting.path, edit.Path) || isPathWithin(edit.Path, setting.path))
			}) {
				continue
			}
			answers = append(answers, &MemberHarnessConfigEdit{Path: setting.path, Value: entry.Value})
		}
		return append(answers, edits...), nil
	}
}

// What the pages say of settings and notes whose devices count no longer.
type MemberSettingsReview struct {
	// The devices whose settings aren't used, newest first.
	PassedOver []*MemberHarnessConfigPassedOver `json:"passed_over"`
	// The settings that wait for the person, by name.
	Unconfirmed []*MemberHarnessConfigUnconfirmed `json:"unconfirmed"`
	// The choices those devices made that limit nothing and aren't used any more, until the person writes next.
	NotUsed []*MemberSettingNotUsed `json:"not_used,omitempty"`
}

// The person's answer about one setting: the value they were shown or the one they put in its place, none for the
// default.
type MemberSettingAnswer struct {
	Name  string          `json:"name"`
	Value json.RawMessage `json:"value,omitempty"`
}

// A setting this version doesn't know, a value that isn't one of its, or a grant that doesn't count now.
var ErrMemberSettingAnswer = errors.New("no such setting to confirm")

// The settings that wait for the person's answer, as this device reads them now.
func (self *Sidecar) MemberSettingsReview(ctx context.Context) (*MemberSettingsReview, error) {
	store, err := self.MemberHarnessConfig()
	if err != nil {
		return nil, err
	}
	read, err := store.Read(ctx)
	if err != nil {
		return nil, err
	}
	return read.review(), nil
}

// A copy of what a read passed over, left unconfirmed or didn't use.
func (self *MemberHarnessConfigRead) review() *MemberSettingsReview {
	return &MemberSettingsReview{PassedOver: slices.Clone(self.PassedOverDevices), Unconfirmed: slices.Clone(self.Unconfirmed), NotUsed: slices.Clone(self.NotUsed)}
}

// Writes the person's answers as their own version, which ends the questions about those settings for good. The others
// stay open. A grant or an acknowledgment is kept as it counts or taken back here, never given or widened, and a text is
// kept as it is, since the page of each shows what it says.
func (self *Sidecar) ConfirmMemberSettings(ctx context.Context, args *MemberHarnessConfigUpdateArgs, answers []MemberSettingAnswer) (*MemberSettingsReview, error) {
	store, err := self.MemberHarnessConfig()
	if err != nil {
		return nil, err
	}
	change, err := memberSettingsAnswerChange(answers)
	if err != nil {
		return nil, err
	}
	content, err := json.Marshal(answers)
	if err != nil {
		return nil, err
	}
	// models run again on the answer, so a browser always asks for the person's key
	read, err := store.Update(ctx, args.of(&harnessSaving{save: HarnessSaveSettings, content: content, facts: memberSettingsFacts(answers)}), change)
	if err != nil {
		return nil, err
	}
	return read.review(), nil
}

// Turns the person's answers into edits of the config, refusing unknown names and bad values.
func memberSettingsAnswerChange(answers []MemberSettingAnswer) (MemberHarnessConfigChange, error) {
	edits := []*MemberHarnessConfigEdit{}
	for _, answer := range answers {
		setting := memberSettingOf(answer.Name)
		value := answer.Value
		if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			value = nil
		}
		if setting == nil || setting.keep != nil {
			return nil, fmt.Errorf("%w: %s", ErrMemberSettingAnswer, answer.Name)
		}
		if _, _, err := setting.stricter(setting.floor, value); err != nil {
			return nil, fmt.Errorf("%w: %s: %v", ErrMemberSettingAnswer, answer.Name, err)
		}
		edits = append(edits, &MemberHarnessConfigEdit{Path: setting.path, Value: value})
	}
	if len(edits) == 0 {
		return nil, fmt.Errorf("%w: no answer", ErrMemberSettingAnswer)
	}
	return func(read *MemberHarnessConfigRead) ([]*MemberHarnessConfigEdit, error) {
		for _, edit := range edits {
			name := strings.Join(edit.Path, ".")
			setting := memberSettingOf(name)
			if !setting.isText && (edit.Value == nil || !setting.isGrant) {
				continue
			}
			if entry := read.unconfirmed(name); entry == nil || !harnessJsonSame(entry.Value, edit.Value) {
				return nil, fmt.Errorf("%w: %s is set on its own page", ErrMemberSettingAnswer, name)
			}
		}
		return edits, nil
	}, nil
}

// The open question about the setting of that name, nil for none.
func (self *MemberHarnessConfigRead) unconfirmed(name string) *MemberHarnessConfigUnconfirmed {
	for _, entry := range self.Unconfirmed {
		if entry.Name == name {
			return entry
		}
	}
	return nil
}

// The stricter of two approvals settings: only asking tightens what is held.
func stricterApprovals(a json.RawMessage, b json.RawMessage) (json.RawMessage, bool, error) {
	if b == nil {
		return a, true, nil
	}
	mode, err := parseSafetyApprovalMode(b)
	if err != nil || mode != safetyApprovalModeAsk {
		return a, true, err
	}
	if a != nil {
		if held, err := parseSafetyApprovalMode(a); err != nil || held == safetyApprovalModeAsk {
			return a, true, err
		}
	}
	return b, true, nil
}

// Of two values of a flag the strict one.
func stricterFlag[T comparable](strict T, unset T) func(json.RawMessage, json.RawMessage) (json.RawMessage, bool, error) {
	return func(a json.RawMessage, b json.RawMessage) (json.RawMessage, bool, error) {
		read := func(raw json.RawMessage) (T, error) {
			value := unset
			if raw == nil {
				return value, nil
			}
			return value, json.Unmarshal(raw, &value)
		}
		value, err := read(b)
		if err != nil {
			return a, true, err
		}
		held, err := read(a)
		if err != nil || held == strict || value != strict {
			return a, true, err
		}
		return b, true, nil
	}
}

// The one engine of two choices, since the other leaves the question to any. Two engines have no stricter one.
func stricterSearchEngine(a json.RawMessage, b json.RawMessage) (json.RawMessage, bool, error) {
	wanted, err := harnessModelsFieldOf(harnessModelsFieldSearch, b)
	if err != nil {
		return a, true, err
	}
	held, err := harnessModelsFieldOf(harnessModelsFieldSearch, a)
	if err != nil {
		return a, true, err
	}
	switch {
	case wanted.SearchEngine == "" || wanted.SearchEngine == held.SearchEngine:
		return a, true, nil
	case held.SearchEngine == "":
		return b, true, nil
	}
	return nil, false, nil
}

// The tiers both have on. Two that share none have no stricter one, since one always stays on.
func stricterTiers(a json.RawMessage, b json.RawMessage) (json.RawMessage, bool, error) {
	wanted, err := harnessModelsFieldOf(harnessModelsFieldTiers, b)
	if err != nil {
		return a, true, err
	}
	held, err := harnessModelsFieldOf(harnessModelsFieldTiers, a)
	if err != nil {
		return a, true, err
	}
	on := modelTiersOnOf(held.Tiers, wanted.Tiers)
	switch len(on) {
	case 0:
		return nil, false, nil
	case len(held.TiersOn()):
		return a, true, nil
	case len(wanted.TiersOn()):
		return b, true, nil
	}
	return harnessModelsJson(on), true, nil
}

// A field of the models key that reads as one, empty for one left out.
func harnessModelsFieldOf(field string, raw json.RawMessage) (*HarnessModelsKey, error) {
	if len(raw) == 0 {
		return &HarnessModelsKey{}, nil
	}
	key, _, err := ParseHarnessModelsKey(harnessModelsJson(map[string]json.RawMessage{field: raw}), true, DefaultModelsKeySettings(), DefaultInferSettings())
	return key, err
}

// The globs both lists allow, each list's own where the other covers it.
func stricterAllow(a json.RawMessage, b json.RawMessage) (json.RawMessage, bool, error) {
	allowed, err := harnessModelsFieldOf(harnessModelsFieldAllow, b)
	if err != nil {
		return a, true, err
	}
	held, err := harnessModelsFieldOf(harnessModelsFieldAllow, a)
	switch {
	case err != nil:
		return a, true, err
	case allowed.Allow == nil:
		return a, true, nil
	case held.Allow == nil:
		return b, true, nil
	}
	globs := []string{}
	keep := func(globs *[]string, from []string, other []string) {
		for _, glob := range from {
			if !slices.Contains(*globs, glob) && slices.ContainsFunc(other, func(wide string) bool { return harnessModelsGlobMatch(wide, glob) }) {
				*globs = append(*globs, glob)
			}
		}
	}
	keep(&globs, held.Allow, allowed.Allow)
	if len(globs) == len(held.Allow) {
		return a, true, nil
	}
	keep(&globs, allowed.Allow, held.Allow)
	// fewer is stricter, and the key takes no more
	return harnessModelsJson(globs[:min(len(globs), DefaultModelsKeySettings().AllowMaxCount)]), true, nil
}

// The narrower choice for the default and for each provider either names. One country's exits are narrower than any
// exit's; this device, a named exit, an enclave and a country don't lie within each other, nor does a provider left out,
// whose choice depends on the call.
func stricterEgress(a json.RawMessage, b json.RawMessage) (json.RawMessage, bool, error) {
	wanted, err := harnessModelsFieldOf(harnessModelsFieldEgress, b)
	if err != nil {
		return a, true, err
	}
	held, err := harnessModelsFieldOf(harnessModelsFieldEgress, a)
	if err != nil {
		return a, true, err
	}
	narrower := func(one ModelEgress, other ModelEgress) (ModelEgress, bool) {
		oneKind, _, _ := one.parts()
		otherKind, _, _ := other.parts()
		switch {
		case one == other:
			return one, true
		case one == ModelEgressAuto && otherKind == string(ModelEgressAuto):
			return other, true
		case other == ModelEgressAuto && oneKind == string(ModelEgressAuto):
			return one, true
		}
		return one, false
	}
	both, isHeld, comparable := map[string]ModelEgress{}, true, true
	for _, egress := range []map[string]ModelEgress{held.Egress, wanted.Egress} {
		for provider := range egress {
			if _, done := both[provider]; done {
				continue
			}
			own := held.modelEgressOverride(provider)
			choice, ok := narrower(own, wanted.modelEgressOverride(provider))
			both[provider] = choice
			isHeld, comparable = isHeld && choice == held.Egress[provider], comparable && ok
		}
	}
	if isHeld || !comparable {
		return a, comparable, nil
	}
	return harnessModelsJson(both), true, nil
}

// The sellers both open, none being the default.
func stricterSellers(a json.RawMessage, b json.RawMessage) (json.RawMessage, bool, error) {
	opened, err := harnessModelsFieldOf(harnessModelsFieldAnySeller, b)
	if err != nil {
		return a, true, err
	}
	held, err := harnessModelsFieldOf(harnessModelsFieldAnySeller, a)
	if err != nil {
		return a, true, err
	}
	both := slices.DeleteFunc(slices.Clone(held.AnySeller), func(name string) bool { return !slices.Contains(opened.AnySeller, name) })
	switch len(both) {
	case len(held.AnySeller):
		return a, true, nil
	case 0:
		return nil, true, nil
	}
	return harnessModelsJson(both), true, nil
}

// What both restrictions let run. Two whose places this device can't hold against each other, a bloc and a country, or
// that leave none, are no value.
func stricterResidency(a json.RawMessage, b json.RawMessage) (json.RawMessage, bool, error) {
	wanted, err := harnessModelsFieldOf(harnessModelsFieldResidency, b)
	if err != nil {
		return a, true, err
	}
	held, err := harnessModelsFieldOf(harnessModelsFieldResidency, a)
	if err != nil {
		return a, true, err
	}
	anyCustodian := ComputeResidency(`"custodian"`)
	switch {
	case wanted.Residency == "" || wanted.Residency == held.Residency || wanted.Residency == anyCustodian && held.Residency != "":
		return a, true, nil
	case held.Residency == "" || held.Residency == anyCustodian:
		return b, true, nil
	}
	var left, right map[string][]string
	if json.Unmarshal([]byte(held.Residency), &left) != nil || json.Unmarshal([]byte(wanted.Residency), &right) != nil {
		return a, false, nil
	}
	hasBloc := func(places []string) bool { return slices.Contains(places, "EU/EEA") }
	result := map[string][]string{}
	switch {
	case left["deny"] != nil && right["deny"] != nil:
		denied := append(slices.Clone(left["deny"]), right["deny"]...)
		slices.Sort(denied)
		result["deny"] = slices.Compact(denied)
	default:
		allow, other, denies := left["allow"], right, right["deny"] != nil
		if allow == nil {
			allow, other, denies = right["allow"], left, true
		}
		places := other["allow"]
		if denies {
			places = other["deny"]
		}
		if hasBloc(allow) != hasBloc(places) {
			return a, false, nil
		}
		result["allow"] = slices.DeleteFunc(slices.Clone(allow), func(place string) bool { return slices.Contains(places, place) == denies })
		if len(result["allow"]) == 0 {
			return a, false, nil
		}
	}
	return harnessModelsJson(result), true, nil
}

// The shorter of each time, and a notice at the first pass where either wants one.
func stricterDeadlines(a json.RawMessage, b json.RawMessage) (json.RawMessage, bool, error) {
	read := func(raw json.RawMessage) (HarnessDeadlineDefaults, error) {
		if raw == nil {
			settings := DefaultHarnessSettings().Deadline
			return HarnessDeadlineDefaults{DefaultMinutes: int64(settings.Default / time.Minute), ProposalCapMinutes: int64(settings.ProposalCap / time.Minute), NotifyFirstPass: settings.NotifyFirstPass}, nil
		}
		var value HarnessDeadlineDefaults
		return value, json.Unmarshal(raw, &value)
	}
	wanted, err := read(b)
	if err != nil {
		return a, true, err
	}
	held, err := read(a)
	if err != nil {
		return a, true, err
	}
	both := HarnessDeadlineDefaults{
		DefaultMinutes: min(held.DefaultMinutes, wanted.DefaultMinutes), ProposalCapMinutes: min(held.ProposalCapMinutes, wanted.ProposalCapMinutes),
		NotifyFirstPass: held.NotifyFirstPass || wanted.NotifyFirstPass,
	}
	switch both {
	case held:
		return a, true, nil
	case wanted:
		return b, true, nil
	}
	return harnessModelsJson(both), true, nil
}

// The disclosures both acknowledge, each at the older version.
func stricterAcknowledgments(a json.RawMessage, b json.RawMessage) (json.RawMessage, bool, error) {
	var held, wanted map[string]uint32
	if b != nil {
		if err := json.Unmarshal(b, &wanted); err != nil {
			return a, true, err
		}
	}
	if a != nil {
		if err := json.Unmarshal(a, &held); err != nil {
			return a, true, err
		}
	}
	both := map[string]uint32{}
	for id, version := range held {
		if other := wanted[id]; 0 < version && 0 < other {
			both[id] = min(version, other)
		}
	}
	if maps.Equal(both, held) {
		return a, true, nil
	}
	if len(both) == 0 {
		return nil, true, nil
	}
	return harnessModelsJson(both), true, nil
}

// A grant both hold alike.
func stricterGrant(a json.RawMessage, b json.RawMessage) (json.RawMessage, bool, error) {
	if a == nil || b == nil || !harnessJsonSame(a, b) {
		return nil, true, nil
	}
	return a, true, nil
}

// The programs both have refined by the same model.
func stricterRefinements(a json.RawMessage, b json.RawMessage) (json.RawMessage, bool, error) {
	var held, wanted map[string]map[string]json.RawMessage
	if a != nil {
		if err := json.Unmarshal(a, &held); err != nil {
			return a, true, err
		}
	}
	if b != nil {
		if err := json.Unmarshal(b, &wanted); err != nil {
			return a, true, err
		}
	}
	isSame := true
	for id, program := range held {
		if refinement := program["refine"]; refinement != nil && !harnessJsonSame(refinement, wanted[id]["refine"]) {
			delete(program, "refine")
			isSame = false
		}
		if len(program) == 0 {
			delete(held, id)
		}
	}
	switch {
	case isSame:
		return a, true, nil
	case len(held) == 0:
		return nil, true, nil
	}
	return harnessModelsJson(held), true, nil
}

// The first text, where the second reads as one.
func sameText(a json.RawMessage, b json.RawMessage) (json.RawMessage, bool, error) {
	if b == nil {
		return a, true, nil
	}
	var text string
	return a, true, json.Unmarshal(b, &text)
}

// Whether two values are the same but for the space in them, nil being none.
func harnessJsonSame(a json.RawMessage, b json.RawMessage) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	left, right := &bytes.Buffer{}, &bytes.Buffer{}
	return json.Compact(left, a) == nil && json.Compact(right, b) == nil && bytes.Equal(left.Bytes(), right.Bytes())
}
