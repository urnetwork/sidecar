// What a move of the storage leaves where it is, since it is another member's: said before the yes, while it moves and at
// its end, with the same words (owner decision 1619).

package cli

import (
	"fmt"
	"slices"

	"github.com/urnetwork/sidecar"
)

// Whether the migration is what this person's own device brings after the storage by itself.
func urStorageOwnPart(migration *sidecar.DaemonStorageMigration) bool {
	return migration.Direction == string(sidecar.StorageHomeOwnPart)
}

// Whose folders stay where migration takes the storage from, a line for each kind of what helps; nil where all of it moves.
// here is this computer where it is the one that has the storage, "" for a source that is named by itself.
func urStorageStaysLines(migration *sidecar.DaemonStorageMigration, stays []*sidecar.StorageStaysMember, here string) []string {
	source := migration.Source
	where, device := "with URnetwork", ""
	if here != "" {
		where, device = "on "+here, here
	} else if source.Mode != string(sidecar.StorageModeHosted) && source.Mode != "" {
		device = urStorageMoveNamed(source.Name)
		where = "on " + device
	}
	people, gone, devices, unnamed := []string{}, []string{}, []string{}, false
	for _, who := range stays {
		names := &people
		switch {
		case who.NoDevice:
			names = &gone
		case who.Device:
			names = &devices
		}
		name := who.Name
		if urLastingName(name) == "" {
			if who.NoDevice {
				unnamed = true
				continue
			}
			name = "another member"
			if who.Device {
				name = "another device of yours"
			}
		}
		if !slices.Contains(*names, name) {
			*names = append(*names, name)
		}
	}
	lines := []string{}
	if len(people) != 0 {
		lines = append(lines, fmt.Sprintf("What only its owner can move stays %s: passwords, mail, sessions and folders of %s. It follows by itself once they open URnetwork on a device of theirs.",
			where, urStorageMoveNames(people)))
	}
	if len(devices) != 0 {
		lines = append(lines, fmt.Sprintf("Some of your own folders stay %s until %s has moved them. Open URnetwork there.", where, urStorageMoveNames(devices)))
	}
	if device != "" && len(people)+len(devices) != 0 {
		lines = append(lines, fmt.Sprintf("Keep %s on until then.", device))
	}
	if len(gone) != 0 {
		lines = append(lines, fmt.Sprintf("Some folders of %s stay %s, since no device that's left can open or move them.", urStorageMoveNames(gone), where))
	}
	if unnamed {
		lines = append(lines, fmt.Sprintf("No person's device can open or move some folders any more. They stay %s.", where))
	}
	if deleteTime := migration.StaysDeleteTime; deleteTime != nil && len(lines) != 0 {
		lines = append(lines, fmt.Sprintf("URnetwork deletes what's still there on %s.", deleteTime.UTC().Format("Jan 2, 2006")))
	}
	return lines
}
