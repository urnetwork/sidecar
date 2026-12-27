// The flags of a person's redaction list (scrub_flag.go): every build reads the list, the iOS extension's too.

package sidecar

import (
	"slices"
	"strings"
)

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

// A field's name as a person reads it: its message and itself, without the package.
func scrubFlagFieldShown(field string) string {
	parts := strings.Split(field, ".")
	return strings.Join(parts[max(0, len(parts)-2):], ".")
}
