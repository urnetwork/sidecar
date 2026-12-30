package cli

// What the disk that has the storage didn't give any more, as ur says it of an export, of a full copy and before a copy takes a lost
// device's place: how much it is, then what, by kind and repository. Nothing of the content is in it.

import (
	"fmt"

	"github.com/urnetwork/sidecar"
)

// What an object is, in words.
var urStorageLeftOutKinds = map[string]string{
	sidecar.StorageLeftOutContent: "contents of files",
	sidecar.StorageLeftOutHistory: "history",
	sidecar.StorageLeftOutIndex:   "lists of files",
	sidecar.StorageLeftOutRecord:  "messages, settings or other records",
	sidecar.StorageLeftOutRepo:    "the state of the repository",
	sidecar.StorageLeftOutKeys:    "keys",
	sidecar.StorageLeftOutOther:   "something else",
}

// The sentence said, whose %s is how much it is, and a line for each of leftOut; none for a count of 0.
func urStorageLeftOutLines(said string, count int64, leftOut []*sidecar.StorageLeftOut) []string {
	if count <= 0 {
		return nil
	}
	parts := "1 part of the storage"
	if count != 1 {
		parts = fmt.Sprintf("%d parts of the storage", count)
	}
	lines, more := []string{fmt.Sprintf(said, parts)}, count
	for _, each := range leftOut {
		kind := urStorageLeftOutKinds[each.Kind]
		if kind == "" {
			kind = urStorageLeftOutKinds[sidecar.StorageLeftOutOther]
		}
		of := ", of several repositories or none"
		if name := urSearchSafe(each.Name); name != "" {
			of = " of " + name
		} else if each.RepoId != nil {
			of = " of a repository without a name here, " + each.RepoId.String()
		}
		lines = append(lines, fmt.Sprintf("  %s%s: %d", kind, of, each.Count))
		more -= each.Count
	}
	if 0 < more {
		lines = append(lines, fmt.Sprintf("  %d more", more))
	}
	return lines
}
