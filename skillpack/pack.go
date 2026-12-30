package skillpack

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"slices"
	"strings"
	"time"
)

// A pack's file is a zip:
//
//	catalog.json                 Catalog
//	index                        Index.Encode over every SKILL.md, in the catalog's order
//	licenses/<repository>/...    the licences and notices of the skills' repositories
//	skills/<name>/<path>         each skill's files, in the text pack its SKILL.md alone
//
// A device trusts none of it but what the signed statement says of the whole, and holds each file to the catalog's
// digest as it reads it, so that a file changed on the disk is refused.
const (
	catalogName    = "catalog.json"
	indexName      = "index"
	licensesFolder = "licenses"
	skillsFolder   = "skills"
	catalogFormat  = 1
)

var (
	errPack    = errors.New("the skill library's file doesn't read")
	ErrAltered = errors.New("this skill's file isn't what the library was signed with, so it isn't opened")
)

// Every file of a pack has one time, so that the same skills make the same bytes.
var packTime = time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)

// Writes a pack of skills, whose licences' texts are the licenses folder of SkillHub's.
func Write(out io.Writer, catalog *Catalog, skills []*SourceSkill, licenses fs.FS, kind string, settings *Settings) error {
	writer := zip.NewWriter(out)
	put := func(name string, content []byte) error {
		file, err := writer.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Deflate, Modified: packTime})
		if err != nil {
			return err
		}
		_, err = file.Write(content)
		return err
	}
	encoded, err := json.Marshal(catalog)
	if err != nil {
		return err
	}
	texts := []string{}
	for _, skill := range skills {
		texts = append(texts, string(skill.PathContents[SkillFileName]))
	}
	if err := errors.Join(put(catalogName, encoded), put(indexName, NewIndex(texts, settings).Encode())); err != nil {
		return err
	}
	if licenses != nil {
		err := fs.WalkDir(licenses, ".", func(name string, entry fs.DirEntry, err error) error {
			if err != nil || !entry.Type().IsRegular() {
				return err
			}
			content, err := fs.ReadFile(licenses, name)
			if err != nil {
				return err
			}
			return put(path.Join(licensesFolder, name), content)
		})
		if err != nil {
			return err
		}
	}
	for _, skill := range skills {
		for _, file := range skill.Files {
			if kind == KindText && file.Path != SkillFileName {
				continue
			}
			if err := put(path.Join(skillsFolder, skill.Name, file.Path), skill.PathContents[file.Path]); err != nil {
				return err
			}
		}
	}
	return writer.Close()
}

// The catalog of skills for a pack.
func NewCatalog(skills []*SourceSkill, counter uint64, commit string) *Catalog {
	catalog := &Catalog{Format: catalogFormat, Counter: counter, Commit: commit, Skills: []*Skill{}}
	for _, skill := range skills {
		catalog.Skills = append(catalog.Skills, skill.Skill)
	}
	return catalog
}

// A pack open to read. Safe for concurrent use.
type Pack struct {
	Catalog  *Catalog
	settings *Settings
	index    *Index
	archive  *zip.Reader
}

// Opens a pack's file of byteCount bytes, whose digest the caller has checked against its statement.
func Open(file io.ReaderAt, byteCount int64, settings *Settings) (*Pack, error) {
	archive, err := zip.NewReader(file, byteCount)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errPack, err)
	}
	pack := &Pack{settings: settings, archive: archive}
	encoded, err := pack.read(catalogName, settings.PackByteCount)
	if err != nil {
		return nil, err
	}
	pack.Catalog = &Catalog{}
	if err := json.Unmarshal(encoded, pack.Catalog); err != nil || pack.Catalog.Format != catalogFormat {
		return nil, errPack
	}
	for i, skill := range pack.Catalog.Skills {
		if skill == nil || skill.Name != NormalName(skill.Name) || 0 < i && skill.Name <= pack.Catalog.Skills[i-1].Name || slices.Contains(skill.Files, nil) {
			return nil, errPack
		}
	}
	encoded, err = pack.read(indexName, settings.PackByteCount)
	if err != nil {
		return nil, err
	}
	if pack.index, err = DecodeIndex(encoded, settings); err != nil {
		return nil, err
	}
	if len(pack.index.lengths) != len(pack.Catalog.Skills) {
		return nil, errPack
	}
	return pack, nil
}

func (self *Pack) read(name string, most int64) ([]byte, error) {
	file, err := self.archive.Open(name)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errPack, err)
	}
	defer file.Close()
	content, err := io.ReadAll(io.LimitReader(file, most+1))
	if err != nil || most < int64(len(content)) {
		return nil, errPack
	}
	return content, nil
}

// The skills that fit what is needed best, at most count, the best first.
func (self *Pack) Search(words string, count int) []*Skill {
	skills := []*Skill{}
	for _, hit := range self.index.Search(words, count) {
		skills = append(skills, self.Catalog.Skills[hit.Number])
	}
	return skills
}

// Whether this kind of pack holds the file of a skill.
func (self *Pack) Has(skill *Skill, name string) bool {
	_, err := fs.Stat(self.archive, path.Join(skillsFolder, skill.Name, name))
	return err == nil
}

// One file of a skill, held to its digest. fs.ErrNotExist for one the skill doesn't have, or that this kind of pack
// leaves out.
func (self *Pack) ReadFile(skill *Skill, name string) ([]byte, error) {
	file := skill.File(name)
	if file == nil {
		return nil, fs.ErrNotExist
	}
	stored := path.Join(skillsFolder, skill.Name, file.Path)
	if !strings.HasPrefix(stored, path.Join(skillsFolder, skill.Name)+"/") {
		return nil, errPack
	}
	if !self.Has(skill, name) {
		return nil, fs.ErrNotExist
	}
	content, err := self.read(stored, self.settings.FileByteCount)
	if err != nil || int64(len(content)) != file.ByteCount || hexDigest(content) != file.Sha256 {
		return nil, ErrAltered
	}
	return content, nil
}

// A skill's own text.
func (self *Pack) Text(skill *Skill) (string, error) {
	content, err := self.ReadFile(skill, SkillFileName)
	return string(content), err
}

// The whole pack in memory, for a build that has just made it.
func openBytes(content []byte, settings *Settings) (*Pack, error) {
	return Open(bytes.NewReader(content), int64(len(content)), settings)
}
