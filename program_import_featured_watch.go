//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The daily offline review of a release's featured list (DESIGN-COMPUTE §43.14's pinned gate, CO-102; IMP-13, IMP-23),
// which `sidecarctl compute policy review-skills` runs. The release job supplies today's default-branch inventory of each
// pinned repository and the release scanners' reports for the pinned tree. Nothing here reads a member's imports, signs a
// policy, fetches a repository, or executes any file in an inventory.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strings"
	"time"
	"unicode"
)

// A bad input never identifies a file, a path, or a value in diagnostics.
var ErrProgramFeaturedScan = errors.New("incomplete or invalid daily Featured review")

// The canonical leaf format used by the installed reader, with paths
// relative to the exact revision. No repository bytes need be executed.
type ProgramFeaturedLeaf struct {
	Path   string `json:"path"`
	Mode   string `json:"mode"`
	Sha256 string `json:"sha256"`
}

// Public evidence, one row for each repository, even a repository that has
// since disappeared. A disappeared branch still requires both pin scans, each
// bound to this pin, date and input tree. Results never change a release pin
// or an installed skill.
type ProgramFeaturedObservation struct {
	Name          string                `json:"name"`
	Repository    string                `json:"repository"`
	Date          string                `json:"date"`
	Pinned        []ProgramFeaturedLeaf `json:"pinned"`
	Scans         []ProgramFeaturedScan `json:"scans"`
	DefaultCommit string                `json:"default_commit"`
	Current       []ProgramFeaturedLeaf `json:"current"`
	Signals       []string              `json:"signals"`
}

// The queue contains just the public paths, hashes, changed default-branch
// commit and a suggested category. A maintainer reviews evidence and writes
// the actual explanation and advice through the separate signing pipeline.
type ProgramFeaturedReviewItem struct {
	Name           string   `json:"name"`
	Pin            string   `json:"pin"`
	Date           string   `json:"date"`
	DefaultCommit  string   `json:"default_commit"`
	Changed        []string `json:"changed"`
	LicenceChanged bool     `json:"licence_changed"`
	Reason         string   `json:"reason,omitempty"`
}

// Read a complete bundle of today's observations, one for each pin. A round
// trip refuses unknown keys, duplicate or missing fields and substitutions of
// absent evidence with null. The answer is what a person is to review.
func ReviewProgramFeaturedSkills(data []byte, pins []ProgramFeaturedSource, now time.Time) ([]ProgramFeaturedReviewItem, error) {
	canonical, err := CanonicalJson(data)
	var observations []ProgramFeaturedObservation
	if err != nil || json.Unmarshal(canonical, &observations) != nil || observations == nil || len(observations) != len(pins) {
		return nil, ErrProgramFeaturedScan
	}
	typed, err := json.Marshal(observations)
	if err != nil {
		return nil, ErrProgramFeaturedScan
	}
	check, err := CanonicalJson(typed)
	if err != nil || !bytes.Equal(canonical, check) {
		return nil, ErrProgramFeaturedScan
	}
	pending := map[string]ProgramFeaturedObservation{}
	for _, observation := range observations {
		if _, ok := pending[observation.Name]; ok {
			return nil, ErrProgramFeaturedScan
		}
		pending[observation.Name] = observation
	}
	queue := make([]ProgramFeaturedReviewItem, 0, len(pins))
	for _, pin := range pins {
		observation, ok := pending[pin.Name]
		if !ok {
			return nil, ErrProgramFeaturedScan
		}
		delete(pending, pin.Name)
		item, err := observation.compare(pin, now.UTC().Format(time.DateOnly))
		if err != nil {
			return nil, err
		}
		if len(item.Changed) > 0 || item.Reason != "" || item.DefaultCommit != item.Pin {
			queue = append(queue, item)
		}
	}
	return queue, nil
}

// The leaf order is part of the imported tree's lock. A malicious path
// cannot inject a line in a maintainer's review.
func featuredInventory(leaves []ProgramFeaturedLeaf) (map[string]ProgramFeaturedLeaf, string, error) {
	if leaves == nil {
		return nil, "", ErrProgramFeaturedScan
	}
	byPath := map[string]ProgramFeaturedLeaf{}
	for i, leaf := range leaves {
		if !fs.ValidPath(leaf.Path) || leaf.Path == "." || strings.ContainsAny(leaf.Path, "\\:") || strings.IndexFunc(leaf.Path, unicode.IsControl) >= 0 ||
			(i > 0 && leaves[i-1].Path >= leaf.Path) || (leaf.Mode != "100644" && leaf.Mode != "100755") || !featuredDigest(leaf.Sha256, 32) {
			return nil, "", ErrProgramFeaturedScan
		}
		for dir := path.Dir(leaf.Path); dir != "."; dir = path.Dir(dir) {
			if _, ok := byPath[dir]; ok {
				return nil, "", ErrProgramFeaturedScan
			}
		}
		byPath[leaf.Path] = leaf
	}
	data, err := json.Marshal(leaves)
	if err != nil {
		return nil, "", ErrProgramFeaturedScan
	}
	canonical, err := CanonicalJson(data)
	if err != nil {
		return nil, "", ErrProgramFeaturedScan
	}
	digest := sha256.Sum256(canonical)
	return byPath, hex.EncodeToString(digest[:]), nil
}

// Licence edits inform the next candidate pin only. A separate security
// result or ownership change still triggers a review on that same day.
func (self ProgramFeaturedObservation) compare(pin ProgramFeaturedSource, date string) (ProgramFeaturedReviewItem, error) {
	item := ProgramFeaturedReviewItem{Name: pin.Name, Pin: pin.Commit, Date: date, DefaultCommit: self.DefaultCommit, Changed: []string{}}
	if pin.Name != self.Name || pin.Repository != self.Repository || self.Date != date || len(self.Scans) != 2 || self.Signals == nil || len(self.Pinned) == 0 {
		return item, ErrProgramFeaturedScan
	}
	before, digest, err := featuredInventory(self.Pinned)
	if err != nil || digest != pin.TreeSha256 {
		return item, ErrProgramFeaturedScan
	}
	missing := map[string]bool{"skills": true, "mcp": true}
	for _, finding := range self.Scans {
		if !missing[finding.Scanner] || finding.Version == "" || finding.Date != date || finding.Commit != pin.Commit || finding.TreeSha256 != digest {
			return item, ErrProgramFeaturedScan
		}
		delete(missing, finding.Scanner)
		if finding.Security {
			item.Reason = "security"
		}
	}
	seen := map[string]bool{}
	for _, signal := range self.Signals {
		if seen[signal] {
			return item, ErrProgramFeaturedScan
		}
		seen[signal] = true
		switch signal {
		case "dead-repository":
		case "owner-changed", "renamed":
			if item.Reason == "" {
				item.Reason = "ownership"
			}
		case "new-binary", "new-install-script", "advisory", "popularity-jump", "look-alikes", "directory-removal":
			item.Reason = "security"
		default:
			return item, ErrProgramFeaturedScan
		}
	}
	if seen["dead-repository"] {
		if self.DefaultCommit != "" || self.Current == nil || len(self.Current) != 0 {
			return item, ErrProgramFeaturedScan
		}
		if item.Reason == "" {
			item.Reason = "dead-repository"
		}
		return item, nil
	}
	if !featuredDigest(self.DefaultCommit, 20) {
		return item, ErrProgramFeaturedScan
	}
	current, headDigest, err := featuredInventory(self.Current)
	if err != nil || self.DefaultCommit == pin.Commit && headDigest != digest {
		return item, ErrProgramFeaturedScan
	}
	changes := map[string]bool{}
	for name, leaf := range before {
		if current[name] != leaf {
			changes[name] = true
		}
	}
	for name, leaf := range current {
		if before[name] != leaf {
			changes[name] = true
		}
	}
	item.Changed = slices.Sorted(maps.Keys(changes))
	for _, name := range item.Changed {
		base := strings.ToLower(path.Base(name))
		if strings.HasPrefix(base, "license") || strings.HasPrefix(base, "licence") || base == "copying" {
			item.LicenceChanged = true
		}
	}
	return item, nil
}
