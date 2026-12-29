package skillpack

import (
	"fmt"
	"slices"
	"strings"
)

// What a new pack changes of the one in force.
type Change struct {
	// Names, sorted.
	Added   []string `json:"added"`
	Changed []string `json:"changed"`
	Removed []string `json:"removed"`
	// Of the new and changed ones, how many a scanner flagged. Those are left out and counted in none of the above, but
	// for one that was in force, which is removed.
	FlaggedCount int `json:"flagged_count"`
	// How many skills there were.
	StandingCount int `json:"standing_count"`
	// Names this change alone: what a rerun gives to accept it.
	Id string `json:"id"`
}

// The change from the pack in force, nil for none, to the next.
func Compare(standing *Catalog, next *Catalog, flaggedCount int) *Change {
	change := &Change{Added: []string{}, Changed: []string{}, Removed: []string{}, FlaggedCount: flaggedCount}
	before := ""
	if standing != nil {
		before, change.StandingCount = standing.Digest(), len(standing.Skills)
		for _, skill := range standing.Skills {
			if next.Skill(skill.Name) == nil {
				change.Removed = append(change.Removed, skill.Name)
			}
		}
	}
	for _, skill := range next.Skills {
		var old *Skill
		if standing != nil {
			old = standing.Skill(skill.Name)
		}
		switch {
		case old == nil:
			change.Added = append(change.Added, skill.Name)
		case old.Digest != skill.Digest:
			change.Changed = append(change.Changed, skill.Name)
		}
	}
	change.Id = hexDigest([]byte(before + "\n" + next.Digest() + "\n"))[:12]
	return change
}

// Whether the two packs hold the same skills, so that there is nothing to publish.
func (self *Change) IsNothing() bool { return len(self.Added)+len(self.Changed)+len(self.Removed) == 0 }

// Why a person has to accept the change before it is published, "" where they don't. A first pack has nothing to be
// compared with, so a person accepts it.
func (self *Change) Held(settings *Settings) string {
	if self.StandingCount == 0 {
		return "it is the first pack"
	}
	count := len(self.Added) + len(self.Changed) + len(self.Removed)
	if share := float64(count) / float64(self.StandingCount); settings.ChangedShare < share {
		return fmt.Sprintf("%d of %d skills were added, changed or removed (%.1f%%, at most %.0f%%)", count, self.StandingCount, 100*share, 100*settings.ChangedShare)
	}
	judged := len(self.Added) + len(self.Changed) + self.FlaggedCount
	if share := float64(self.FlaggedCount) / float64(max(1, judged)); settings.FlaggedCount <= self.FlaggedCount && settings.FlaggedShare < share {
		return fmt.Sprintf("%d of %d new and changed skills were flagged (%.1f%%, at most %.0f%%)", self.FlaggedCount, judged, 100*share, 100*settings.FlaggedShare)
	}
	return ""
}

// The change in a line for the release's message.
func (self *Change) String() string {
	parts := []string{fmt.Sprintf("%d added", len(self.Added)), fmt.Sprintf("%d changed", len(self.Changed)), fmt.Sprintf("%d removed", len(self.Removed)), fmt.Sprintf("%d flagged", self.FlaggedCount)}
	return strings.Join(slices.DeleteFunc(parts, func(part string) bool { return strings.HasPrefix(part, "0 ") }), ", ")
}
