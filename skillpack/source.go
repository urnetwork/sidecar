package skillpack

import (
	"encoding/csv"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"
)

// Why a skill isn't in the pack.
const (
	LeftOutRepository = "its repository is left out"
	LeftOutLicense    = "its licence isn't on the list"
	LeftOutText       = "its SKILL.md doesn't read"
	LeftOutAccount    = "it needs an account"
	LeftOutTwin       = "another has its name"
	LeftOutSize       = "it is too large"
	LeftOutWithdrawn  = "it was withdrawn"
	LeftOutFlagged    = "a scanner flagged it"
)

type LeftOut struct {
	Name       string `json:"name"`
	Repository string `json:"repository"`
	Reason     string `json:"reason"`
	// What a scanner said.
	Detail string `json:"detail,omitempty"`
	Digest string `json:"digest,omitempty"`
}

// SkillHub's table of its skills, beside its skills folder.
const sourceTableName = "skillhub_source_licenses.csv"

// A skill with its files' bytes.
type SourceSkill struct {
	*Skill
	PathContents map[string][]byte
}

// The words with which a skill says that it can't work without an account of somebody's.
var accountMark = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`(?i)\b(requires?|needs?|must have|you'll need|you need|set|export)\b[^\n.]{0,60}\b(api[ _-]?keys?|access[ _-]?tokens?|[A-Z]{2,}_(API_)?KEY|paid (plan|account)|subscription)\b`)
})

// Reads the skills of SkillHub's folder and leaves out those that the pack may not hold: see the reasons above. The
// order is by name, and of two with one name the first by its path stays.
func ReadSource(source fs.FS, settings *Settings, withdrawn []string) (skills []*SourceSkill, leftOut []*LeftOut, err error) {
	table, err := source.Open(sourceTableName)
	if err != nil {
		return nil, nil, err
	}
	defer table.Close()
	reader := csv.NewReader(table)
	header, err := reader.Read()
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", sourceTableName, err)
	}
	columns := map[string]int{}
	for i, name := range header {
		columns[strings.TrimPrefix(name, "\ufeff")] = i
	}
	for _, name := range []string{"skill_id", "license", "source_link", "local_path"} {
		if _, ok := columns[name]; !ok {
			return nil, nil, fmt.Errorf("%s has no column %s", sourceTableName, name)
		}
	}
	rows, err := reader.ReadAll()
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", sourceTableName, err)
	}
	slices.SortStableFunc(rows, func(a []string, b []string) int {
		return strings.Compare(a[columns["local_path"]], b[columns["local_path"]])
	})
	folders := map[string]bool{}
	for _, row := range rows {
		folders[sourceFolder(row[columns["local_path"]])] = true
	}
	names := map[string]bool{}
	for _, row := range rows {
		name, repository, license := NormalName(row[columns["skill_id"]]), row[columns["source_link"]], row[columns["license"]]
		skill, reason, err := readSourceSkill(source, sourceFolder(row[columns["local_path"]]), folders, name, repository, license, settings)
		if err != nil {
			return nil, nil, err
		}
		switch {
		case reason != "":
		case slices.Contains(withdrawn, name) || slices.Contains(withdrawn, skill.Digest):
			reason = LeftOutWithdrawn
		case names[name]:
			reason = LeftOutTwin
		}
		if reason != "" {
			leftOut = append(leftOut, &LeftOut{Name: name, Repository: repository, Reason: reason})
			continue
		}
		names[name] = true
		skills = append(skills, skill)
	}
	slices.SortFunc(skills, func(a *SourceSkill, b *SourceSkill) int { return strings.Compare(a.Name, b.Name) })
	return skills, leftOut, nil
}

// The folder of a skill within SkillHub's own, from the table's path of its SKILL.md.
func sourceFolder(localPath string) string {
	return path.Dir(strings.TrimPrefix(path.Clean(localPath), "SkillHub/"))
}

var errSkillTooLarge = errors.New("a skill that is too large")

func readSourceSkill(source fs.FS, folder string, folders map[string]bool, name string, repository string, license string, settings *Settings) (skill *SourceSkill, reason string, err error) {
	if slices.ContainsFunc(settings.LeftOutRepositories, func(part string) bool { return strings.Contains(repository, part) }) {
		return nil, LeftOutRepository, nil
	}
	if !licensed(license, settings.Licenses) {
		return nil, LeftOutLicense, nil
	}
	if !fs.ValidPath(folder) || name == "" {
		return nil, LeftOutText, nil
	}
	skill = &SourceSkill{Skill: &Skill{Name: name, Repository: repository, License: license}, PathContents: map[string][]byte{}}
	byteCount := int64(0)
	err = fs.WalkDir(source, folder, func(full string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			// a skill below this one is one of its own
			if full != folder && folders[full] || entry.Name() == ".git" {
				return fs.SkipDir
			}
			return nil
		}
		if !entry.Type().IsRegular() {
			// a link leads elsewhere, and is no file of the skill
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if byteCount += info.Size(); settings.FileByteCount < info.Size() || settings.SkillByteCount < byteCount || settings.SkillFileCount <= len(skill.Files) {
			return errSkillTooLarge
		}
		content, err := fs.ReadFile(source, full)
		if err != nil {
			return err
		}
		inner := strings.TrimPrefix(full, folder+"/")
		skill.PathContents[inner] = content
		skill.Files = append(skill.Files, &File{Path: inner, ByteCount: int64(len(content)), Sha256: hexDigest(content)})
		return nil
	})
	switch {
	case errors.Is(err, errSkillTooLarge):
		return nil, LeftOutSize, nil
	case errors.Is(err, fs.ErrNotExist):
		return nil, LeftOutText, nil
	case err != nil:
		return nil, "", err
	}
	text := string(skill.PathContents[SkillFileName])
	description, ok := frontDescription(text)
	if !ok {
		return nil, LeftOutText, nil
	}
	if accountMark().MatchString(text) {
		return nil, LeftOutAccount, nil
	}
	if runes := []rune(description); settings.DescriptionLength < len(runes) {
		description = strings.TrimSpace(string(runes[:settings.DescriptionLength])) + "…"
	}
	skill.Description = description
	slices.SortFunc(skill.Files, func(a *File, b *File) int { return strings.Compare(a.Path, b.Path) })
	skill.Skill.Digest = skill.Skill.digest()
	return skill, "", nil
}

// Whether every licence a skill names is on the list. "MIT AND EPL-2.0" is two.
func licensed(license string, licenses []string) bool {
	named := regexp.MustCompile(`(?i)\s+and\s+|\s*[,;/+]\s*`).Split(strings.Trim(license, " ()"), -1)
	for _, one := range named {
		if !slices.ContainsFunc(licenses, func(allowed string) bool { return strings.EqualFold(allowed, strings.Trim(one, " ()")) }) {
			return false
		}
	}
	return true
}

// The description in a SKILL.md's front matter, on one line or folded over some. ok is false for a text without one.
func frontDescription(text string) (description string, ok bool) {
	if !utf8.ValidString(text) {
		return "", false
	}
	text = strings.TrimPrefix(strings.ReplaceAll(text, "\r\n", "\n"), "\ufeff")
	front, found := strings.CutPrefix(text, "---\n")
	if !found {
		return "", false
	}
	front, _, found = strings.Cut(front, "\n---")
	if !found {
		return "", false
	}
	words, inside := []string{}, false
	for _, line := range strings.Split(front, "\n") {
		if rest, begins := strings.CutPrefix(line, "description:"); begins {
			inside = true
			rest = strings.TrimSpace(rest)
			if rest != "" && !regexp.MustCompile(`^[>|][-+0-9]*$`).MatchString(rest) {
				words = append(words, rest)
			}
			continue
		}
		if inside && (strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") || strings.TrimSpace(line) == "") {
			words = append(words, strings.TrimSpace(line))
			continue
		}
		inside = false
	}
	description = strings.Join(strings.Fields(strings.Join(words, " ")), " ")
	if 1 < len(description) && (description[0] == '"' || description[0] == '\'') && description[len(description)-1] == description[0] {
		description = description[1 : len(description)-1]
	}
	return description, description != ""
}
