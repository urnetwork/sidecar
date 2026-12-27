//go:build !js

// A site that lists its skills at /.well-known/agent-skills/index.json (INTEGRATION.md §10.8 item 15; IMP-2, IMP-17), on
// a FakeFileSite: each entry with its URL and SHA-256, whole, or wrong in the one way a test chooses. A site that lists
// none is a host with Absent alone.

package computetest

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path"
)

// Where a site's index is, below its host.
const FakeSkillsIndexPath = "/.well-known/agent-skills/index.json"

// One skill a site lists.
type FakeSiteSkill struct {
	// The name its index entry has.
	Name string
	// A folder with its SKILL.md at the top. A folder of one file is served as that file, a larger one as a .skill
	// archive.
	Files FakePackFiles
	// The digest its entry gives in place of its bytes' own, for a skill whose bytes don't match.
	Sha256 string
}

// Serves origin (https://skills.example) with those skills, answering their addresses in order.
func (self *FakeFileSite) PutSkills(origin string, skills ...*FakeSiteSkill) ([]string, error) {
	type entry struct {
		Name   string `json:"name"`
		Url    string `json:"url"`
		Sha256 string `json:"sha256"`
	}
	if err := self.Absent(origin + "/"); err != nil {
		return nil, err
	}
	entries, addresses := []entry{}, []string{}
	for _, skill := range skills {
		body, name := skill.Files["SKILL.md"].Data, "SKILL.md"
		if len(body) == 0 {
			return nil, fmt.Errorf("%w: the skill %q has no SKILL.md", ErrFakePackArgs, skill.Name)
		}
		if 1 < len(skill.Files) {
			var err error
			if body, err = skill.Files.Zip(""); err != nil {
				return nil, err
			}
			name = path.Base(skill.Name) + ".skill"
		}
		digest := sha256.Sum256(body)
		named := hex.EncodeToString(digest[:])
		if skill.Sha256 != "" {
			named = skill.Sha256
		}
		// relative to the index, as a site writes them
		relative := path.Join(path.Base(skill.Name), name)
		address := origin + path.Join(path.Dir(FakeSkillsIndexPath), relative)
		if err := self.PutBytes(address, body); err != nil {
			return nil, err
		}
		entries, addresses = append(entries, entry{Name: skill.Name, Url: relative, Sha256: named}), append(addresses, address)
	}
	index, err := json.Marshal(map[string]any{"skills": entries})
	if err != nil {
		return nil, err
	}
	return addresses, self.Put(origin+FakeSkillsIndexPath, &FakeFile{Body: index, ContentType: "application/json"})
}
