// Package skillpack is the library of public skills that agents search on the device (DESIGN-COMPUTE §60.4): what the
// release's build makes of SkillHub, and what a device reads of it. Nothing here asks the network anything.
//
//	words.go      a text's words, the same for the build and the device, so that a search fits the index
//	index.go      the word index, and the search over it
//	source.go     SkillHub's folder as skills, and which are left out
//	pack.go       a pack's file: the catalog, the index and the skills' files, each held to its digest as it is read
//	change.go     what changed since the pack in force, and whether that is held for a person
//	statement.go  what the release keys sign of a pack, which only ever goes forward
package skillpack

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"time"
)

// The kinds of a pack's file.
const (
	// Every file of every skill, for desktops and enclaves.
	KindFull = "full"
	// SKILL.md files and licences alone, for phones and pages.
	KindText = "text"
)

// The name of a skill's own text.
const SkillFileName = "SKILL.md"

// A pack's contents, without its files' bytes.
type Catalog struct {
	Format int `json:"format"`
	// Goes up by one with each pack that is published.
	Counter uint64 `json:"counter"`
	// The commit of SkillHub's repository it was made from.
	Commit string `json:"commit"`
	// Sorted by name.
	Skills []*Skill `json:"skills"`
}

type Skill struct {
	// In lower case with dashes, its own in the pack.
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	// Where its author publishes it.
	Repository string `json:"repository,omitempty"`
	License    string `json:"license,omitempty"`
	// Over its files' names and digests, and so the same for the same skill in any pack.
	Digest string `json:"digest"`
	// Sorted by path, SKILL.md among them.
	Files []*File `json:"files,omitempty"`
}

type File struct {
	// Within the skill's folder, with slashes.
	Path      string `json:"path"`
	ByteCount int64  `json:"byte_count"`
	Sha256    string `json:"sha256"`
}

func (self *Skill) digest() string {
	sum := sha256.New()
	for _, file := range self.Files {
		fmt.Fprintf(sum, "%s\n%s\n", file.Path, file.Sha256)
	}
	return hex.EncodeToString(sum.Sum(nil))
}

// The file of a skill by its path, nil for none.
func (self *Skill) File(path string) *File {
	for _, file := range self.Files {
		if file.Path == path {
			return file
		}
	}
	return nil
}

// The skill of a name, nil for none.
func (self *Catalog) Skill(name string) *Skill {
	at, ok := slices.BinarySearchFunc(self.Skills, name, func(skill *Skill, name string) int { return cmp.Compare(skill.Name, name) })
	if !ok {
		return nil
	}
	return self.Skills[at]
}

// Over the skills' names and digests: two catalogs with the same skills have the same, whenever they were made.
func (self *Catalog) Digest() string {
	sum := sha256.New()
	for _, skill := range self.Skills {
		fmt.Fprintf(sum, "%s\n%s\n", skill.Name, skill.Digest)
	}
	return hex.EncodeToString(sum.Sum(nil))
}

// A name in lower case with dashes, as a pack has it.
func NormalName(name string) string {
	normal := strings.Builder{}
	for _, c := range strings.ToLower(name) {
		switch {
		case 'a' <= c && c <= 'z' || '0' <= c && c <= '9':
			normal.WriteRune(c)
		case 0 < normal.Len() && !strings.HasSuffix(normal.String(), "-"):
			normal.WriteByte('-')
		}
	}
	return strings.TrimSuffix(normal.String(), "-")
}

func hexDigest(content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])
}

// The build's rules and a device's limits.
type Settings struct {
	// The licences whose skills may be passed on.
	Licenses []string
	// Repositories left out whole, by a part of their address.
	LeftOutRepositories []string
	// The most one file, one skill and one whole pack hold, in bytes, and the most files of a skill.
	FileByteCount  int64
	SkillByteCount int64
	PackByteCount  int64
	SkillFileCount int
	// How long a description may be, in characters. A longer one is cut.
	DescriptionLength int
	// A pack is held where more than this share of the skills were added, changed or removed, or more than this share of
	// the new and changed ones was flagged, of at least so many flagged.
	ChangedShare float64
	FlaggedShare float64
	FlaggedCount int
	// BM25's two constants: how fast a word's repeats stop counting, and how much a text's length does.
	WordSaturation float64
	LengthWeight   float64
	// How long a statement of the future is still taken, for a device whose clock is behind.
	ClockSkew time.Duration
}

func DefaultSettings() *Settings {
	return &Settings{
		Licenses:            []string{"MIT", "MIT-0", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "CC0-1.0", "CC-BY-4.0", "Unlicense", "0BSD"},
		LeftOutRepositories: []string{"github.com/garrytan/gstack"},
		FileByteCount:       8 * 1024 * 1024,
		SkillByteCount:      32 * 1024 * 1024,
		PackByteCount:       512 * 1024 * 1024,
		SkillFileCount:      2000,
		DescriptionLength:   400,
		ChangedShare:        0.05,
		FlaggedShare:        0.10,
		FlaggedCount:        3,
		WordSaturation:      1.2,
		LengthWeight:        0.75,
		ClockSkew:           48 * time.Hour,
	}
}
