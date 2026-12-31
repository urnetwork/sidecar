//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// evs_find's answer in the forms that every tool has (DESIGN-COMPUTE §31.5's table; CO-253).

package mcp

import (
	"time"

	"github.com/urnetwork/sidecar"
)

// The email that a file was found by. See sidecar.FileFindMailMatch.
type mcpFindMailOut struct {
	Repo string `json:"repo"`
	// As mail_list has it.
	Id    string `json:"id"`
	From  string `json:"from,omitempty"`
	Own   bool   `json:"own,omitempty"`
	Words string `json:"words"`
	Time  string `json:"time,omitempty"`
}

// One file or folder. See sidecar.FileFindMatch.
type mcpFindFileOut struct {
	Path string `json:"path"`
	Kind string `json:"kind"`
	Why  string `json:"why,omitempty"`
	// Of its last change.
	Time   string          `json:"time,omitempty"`
	Mail   *mcpFindMailOut `json:"mail,omitempty"`
	Folded bool            `json:"folded,omitempty"`
}

// See sidecar.FileFindResult.
type mcpFindOut struct {
	Files        []*mcpFindFileOut `json:"files"`
	Deleted      []*mcpFindFileOut `json:"deleted,omitempty"`
	DeletedCount int               `json:"deleted_count,omitempty"`
	Remaining    int               `json:"remaining,omitempty"`
	Hidden       int               `json:"hidden,omitempty"`
	Ignored      int               `json:"ignored,omitempty"`
	Withheld     int               `json:"withheld,omitempty"`
	Coverage     []string          `json:"coverage,omitempty"`
	// The repos among it whose names this device put away.
	Away    *sidecar.FileReposAway `json:"away,omitempty"`
	Private bool                   `json:"private,omitempty"`
}

// fence puts what others wrote between the markers.
func mcpFindOutOf(places *sidecar.EvsPlaces, zone *sidecar.TimeZone, found *sidecar.FileFindResult, fence func(text string) string) *mcpFindOut {
	files := func(matches []*sidecar.FileFindMatch) []*mcpFindFileOut {
		listed := []*mcpFindFileOut{}
		for _, match := range matches {
			file := &mcpFindFileOut{Path: fence(match.Path), Kind: match.Kind, Folded: match.Folded}
			if match.Why != "" {
				file.Why = fence(match.Why)
			}
			if match.ChangedSeconds != 0 {
				file.Time = zone.TimeText(time.Unix(match.ChangedSeconds, 0))
			}
			if mail := match.Mail; mail != nil {
				file.Mail = &mcpFindMailOut{Repo: places.Repo(mail.RepoId), Id: mail.Id, From: fence(mail.From), Own: mail.Own, Words: fence(mail.Words),
					Time: zone.MillisText(mail.TimeMillis)}
			}
			listed = append(listed, file)
		}
		return listed
	}
	return &mcpFindOut{
		Files: files(found.Files), Deleted: files(found.Deleted), DeletedCount: found.DeletedCount, Remaining: found.Remaining, Hidden: found.Hidden,
		Ignored: found.Ignored, Withheld: found.Withheld, Coverage: found.Coverage, Away: found.Away, Private: found.Private,
	}
}
