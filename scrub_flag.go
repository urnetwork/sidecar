//go:build !ios_extension

// The flags on a Team's record (DESIGN-COMPUTE §37.21; D-SCRUB-11, QD-2051; INTEGRATION.md SCRUB-14): an author cannot
// erase an entry of the Team's record, so where a member's device reads one that holds a value the member redacted, it
// tells the Team's Owners and Admins, who can, and the entry's own author.
//
//	holds     the entry's id and the names of its fields that hold a value, the record's own message field names: never
//	          the value, its hash, its rule, a count of it or any text of the entry
//	notice    everything one member's device has to say to another now, whole: the newest from a device stands for all of
//	          it, so a flag closes by being left out, and a notice that never came is made good by the next
//	route     sealed to each device of its recipient and signed as a statement of the network's log
//	          (scrub_flag_deliver.go). It goes in no record: a reader of the Team's record who is no admin, an auditor
//	          among them, learns nothing of who redacts what
//	taken     from a member's device that reads the Team's record itself, since no other can know. A reader of that record
//	          shows a flag only while the entry stands there with its words, so an erasure closes it at once; the author,
//	          who does not read it, has it until the flagging device says less
//
// Pure functions of what they are given.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// A notice's format. A format value.
const scrubFlagNoticeVersion = 1

// A notice that does not read, or names a field in no message's words.
var errScrubFlagNotice = errors.New("redaction: a Team notice that does not read")

// One entry of the Team's record that holds a value a member redacted, as the person it is flagged to reads it.
type RedactionTeamFlag struct {
	LogId   Id `json:"log_id"`
	EntryId Id `json:"entry_id"`
	// the fields that hold it, as ContextBody.project
	Fields []string `json:"fields"`
	// who redacted a value in it, this person among them where they are an admin themselves
	MemberIds []Id `json:"member_ids"`
	// this person may erase it there: an Owner or Admin. Its author alone may not
	Erases bool `json:"erases,omitempty"`
}

// What one device tells another of the Team's record: every flag it has for that person.
type scrubFlagNotice struct {
	Version int               `json:"v"`
	LogId   Id                `json:"log"`
	Entries []*scrubFlagEntry `json:"entries"`
	// the flagged entries past the notice's count, which follow once some of these are erased
	MoreCount int `json:"more,omitempty"`
}

// One flagged entry of a notice.
type scrubFlagEntry struct {
	EntryId Id       `json:"entry"`
	Fields  []string `json:"fields"`
}

// The bytes of the notice that recipient is to have of flags, as many entries of it as one takes, in one order, so the
// same flags have the same bytes.
func scrubFlagNoticeFor(logId Id, recipient Id, flags map[scrubTeamFlag]bool, settings *ScrubSettings) ([]byte, error) {
	fields := map[Id][]string{}
	for flag := range flags {
		if flag.recipient == recipient {
			fields[flag.entry] = append(fields[flag.entry], flag.field)
		}
	}
	notice := &scrubFlagNotice{Version: scrubFlagNoticeVersion, LogId: logId, Entries: []*scrubFlagEntry{}}
	for entryId, names := range fields {
		slices.Sort(names)
		notice.Entries = append(notice.Entries, &scrubFlagEntry{EntryId: entryId, Fields: names})
	}
	slices.SortFunc(notice.Entries, func(a *scrubFlagEntry, b *scrubFlagEntry) int { return a.EntryId.Cmp(b.EntryId) })
	for count := settings.TeamFlagEntryCount; ; count = 3 * count / 4 {
		if over := len(notice.Entries) - count; 0 < over {
			notice.Entries, notice.MoreCount = notice.Entries[:count], notice.MoreCount+over
		}
		encoded, err := json.Marshal(notice)
		if err != nil || len(encoded) <= settings.TeamFlagByteCount || count == 0 {
			return encoded, err
		}
	}
}

// The notice encoded holds, held to its format, so nothing another member's device wrote reaches a screen but ids and
// field names.
func parseScrubFlagNotice(encoded []byte, count int) (*scrubFlagNotice, error) {
	notice := &scrubFlagNotice{}
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(notice); err != nil {
		return nil, fmt.Errorf("%w: %v", errScrubFlagNotice, err)
	}
	if decoder.More() || notice.Version != scrubFlagNoticeVersion || notice.LogId == (Id{}) || count < len(notice.Entries) || notice.MoreCount < 0 {
		return nil, errScrubFlagNotice
	}
	for i, entry := range notice.Entries {
		if entry == nil || entry.EntryId == (Id{}) || 0 < i && notice.Entries[i-1].EntryId.Cmp(entry.EntryId) >= 0 || len(entry.Fields) == 0 {
			return nil, errScrubFlagNotice
		}
		for j, field := range entry.Fields {
			if !scrubFlagField(field) || 0 < j && entry.Fields[j-1] >= field {
				return nil, errScrubFlagNotice
			}
		}
	}
	return notice, nil
}

// The longest name of a message field a notice may hold.
const scrubFlagFieldMaxByteCount = 128

// Whether field is a message field's full name: letters, digits, underscores and dots alone.
func scrubFlagField(field string) bool {
	return field != "" && len(field) <= scrubFlagFieldMaxByteCount && !strings.ContainsFunc(field, func(r rune) bool {
		return !('a' <= r && r <= 'z' || 'A' <= r && r <= 'Z' || '0' <= r && r <= '9' || r == '_' || r == '.')
	})
}

// A field's name as a person reads it: its message and itself, without the package.
func scrubFlagFieldShown(field string) string {
	parts := strings.Split(field, ".")
	return strings.Join(parts[max(0, len(parts)-2):], ".")
}

// The newest notice one device sent this one.
type scrubFlagReceived struct {
	signerId Id
	notice   *scrubFlagNotice
}

// The flags of received that stand for this device's person on the Team's record logId, and how many more their senders
// have to tell (the file header's taken row). member is the person; stands says, for a reader of the record, whether an
// entry there still holds words, and is nil for one who does not read it.
func scrubFlagsOf(auth RecordAuthView, logId Id, member Id, erases bool, received []*scrubFlagReceived, stands func(entryId Id) bool) ([]*RedactionTeamFlag, int) {
	flags, more := map[Id]*RedactionTeamFlag{}, 0
	for _, from := range received {
		sender, ok := auth.Member(from.signerId)
		if !ok || sender == member || from.notice.LogId != logId || !auth.Reads(logId, from.signerId) {
			// left the Team, lost the record since, or is this person's own other device, which says it here itself
			continue
		}
		more += from.notice.MoreCount
		for _, entry := range from.notice.Entries {
			if stands != nil && !stands(entry.EntryId) {
				continue
			}
			scrubFlagAdd(flags, logId, entry.EntryId, sender, entry.Fields, erases)
		}
	}
	return scrubFlagsSorted(flags), more
}

// The flags of the person's own review that are for themselves, as an Owner or Admin who redacted a value.
func scrubFlagsOwn(logId Id, member Id, flags map[scrubTeamFlag]bool) []*RedactionTeamFlag {
	own := map[Id]*RedactionTeamFlag{}
	for flag := range flags {
		if flag.recipient == member {
			scrubFlagAdd(own, logId, flag.entry, member, []string{flag.field}, true)
		}
	}
	return scrubFlagsSorted(own)
}

// Adds what sender says of one entry to flags.
func scrubFlagAdd(flags map[Id]*RedactionTeamFlag, logId Id, entryId Id, sender Id, fields []string, erases bool) {
	flag := flags[entryId]
	if flag == nil {
		flag = &RedactionTeamFlag{LogId: logId, EntryId: entryId, Fields: []string{}, MemberIds: []Id{}, Erases: erases}
		flags[entryId] = flag
	}
	flag.Erases = flag.Erases || erases
	for _, field := range fields {
		if shown := scrubFlagFieldShown(field); !slices.Contains(flag.Fields, shown) {
			flag.Fields = append(flag.Fields, shown)
		}
	}
	if !slices.Contains(flag.MemberIds, sender) {
		flag.MemberIds = append(flag.MemberIds, sender)
	}
}

// flags in the entries' order, each one's fields and members in theirs.
func scrubFlagsSorted(flags map[Id]*RedactionTeamFlag) []*RedactionTeamFlag {
	sorted := []*RedactionTeamFlag{}
	for _, flag := range flags {
		slices.Sort(flag.Fields)
		slices.SortFunc(flag.MemberIds, Id.Cmp)
		sorted = append(sorted, flag)
	}
	slices.SortFunc(sorted, func(a *RedactionTeamFlag, b *RedactionTeamFlag) int { return a.EntryId.Cmp(b.EntryId) })
	return sorted
}

// The flags of own and received as one list: an entry both name is one flag.
func scrubFlagsMerged(own []*RedactionTeamFlag, received []*RedactionTeamFlag) []*RedactionTeamFlag {
	if len(own)+len(received) == 0 {
		return nil
	}
	merged := map[Id]*RedactionTeamFlag{}
	for _, flag := range slices.Concat(own, received) {
		for _, member := range flag.MemberIds {
			scrubFlagAdd(merged, flag.LogId, flag.EntryId, member, flag.Fields, flag.Erases)
		}
	}
	return scrubFlagsSorted(merged)
}

// How many entries flags name for others than member.
func scrubFlagEntryCount(flags map[scrubTeamFlag]bool, member Id) int {
	entryIds := map[Id]bool{}
	for flag := range flags {
		if flag.recipient != member {
			entryIds[flag.entry] = true
		}
	}
	return len(entryIds)
}

// The line a person reads for one flag: the entry and its fields, who redacted a value in it, and who can erase it.
func (self *RedactionTeamFlag) Text() string {
	members := []string{}
	for _, member := range self.MemberIds {
		members = append(members, member.String())
	}
	act := "An Owner or Admin of the Team can erase it."
	if self.Erases {
		act = fmt.Sprintf("Erase it with ur record erase --log=%s --entry=%s.", self.LogId, self.EntryId)
	}
	return fmt.Sprintf("Team record entry %s holds a value that %s redacted, in %s. %s", self.EntryId,
		cmp.Or(strings.Join(members, ", "), "a member"), strings.Join(self.Fields, ", "), act)
}

// What one device of memberId's is to have been told: a notice's bytes (scrubFlagNoticeFor).
type scrubFlagTold struct {
	memberId Id
	text     []byte
}

// What carries this device's flags to others and theirs to it: scrub_flag_deliver.go's on a leg with a network's log,
// none elsewhere, where the flags stay pending on the device. Called from the record loop, never with a lock held.
type scrubFlagRoute interface {
	// Has every notice of notices, by the device it is for, delivered, in place of what was asked before. pending is
	// told at once whether somebody with an entry to be told of has it on none of their devices yet, and again as that
	// changes. A device with nothing to be told, and told nothing before, is owed none. logId is the Team's record.
	send(logId Id, notices map[Id]*scrubFlagTold, pending func(waits bool))
	// The newest notice of each device that sent this one any and has not taken all of it back.
	received(ctx context.Context) []*scrubFlagReceived
}

// Installed by scrub_flag_deliver.go: what a record's review sends its flags by.
var recordSidecarFlags func(*Sidecar, *SidecarRecord) scrubFlagRoute
