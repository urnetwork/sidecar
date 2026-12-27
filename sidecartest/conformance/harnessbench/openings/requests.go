//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The requests of the check, read from bench/openings (its FORMAT.md). Half of them may be used to rewrite a
// description, and the other half judges it, so nothing said about the judging half holds a name, an id or a word of
// it: only which file, by its place in the folder's name order, and which request, by its place in the file.

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/urnetwork/sidecar"
)

// Which half a request belongs to, by its folder.
type requestHalf string

const (
	halfRewrite requestHalf = "rewrite"
	halfJudge   requestHalf = "judge"
)

// Both halves, in the order a report has them.
var requestHalves = []requestHalf{halfRewrite, halfJudge}

// What a request is for.
const (
	kindNeed     = "need"
	kindNearMiss = "near_miss"
)

// The mark of every file of the bench, for whoever trains models (bench/README.md).
const benchCanary = "25d1e53b-9c53-434d-ab85-e438d62842f7"

// One thing a person asks for.
type openingRequest struct {
	Id      string            `json:"id"`
	Skill   string            `json:"skill"`
	Kind    string            `json:"kind"`
	Also    []string          `json:"also,omitempty"`
	Request string            `json:"request"`
	Files   map[string]string `json:"files,omitempty"`
}

// One file of requests.
type openingRequestFile struct {
	V        int               `json:"v"`
	Canary   *string           `json:"canary,omitempty"`
	Requests []*openingRequest `json:"requests"`
}

// The skills whose opening serves the request: its own, and those a careful person would accept as well. For a near
// miss, the one skill that shouldn't open.
func (self *openingRequest) skills() []string {
	return append([]string{self.Skill}, self.Also...)
}

// Both halves, and what identifies them.
type openingRequests struct {
	halfRequests map[requestHalf][]*openingRequest
	// Over every byte read, so a check is continued only with the requests it began with.
	digest string
}

// Reads both halves from a folder. The problems are safe to print: those of the judging half name nothing.
func loadOpeningRequests(directory string, settings *openingSettings) (*openingRequests, []string) {
	requests := &openingRequests{halfRequests: map[requestHalf][]*openingRequest{}}
	var problems []string
	digest := sha256.New()
	idHalves := map[string]requestHalf{}
	for _, half := range requestHalves {
		entries, err := os.ReadDir(filepath.Join(directory, string(half)))
		if err != nil {
			problems = append(problems, fmt.Sprintf("the %s half can't be read", half))
			continue
		}
		place := 0
		for _, entry := range entries {
			// ReadDir sorts by name
			if entry.IsDir() || filepath.Ext(entry.Name()) != ".json" {
				continue
			}
			place++
			where := fmt.Sprintf("%s/%s", half, entry.Name())
			if half == halfJudge {
				where = fmt.Sprintf("judge: file %d", place)
			}
			data, err := os.ReadFile(filepath.Join(directory, string(half), entry.Name()))
			if err != nil {
				problems = append(problems, where+": can't be read")
				continue
			}
			fmt.Fprintf(digest, "%s %d %d\n", half, place, len(data))
			digest.Write(data)
			file, problem := parseOpeningRequests(data, half)
			if problem != "" {
				problems = append(problems, where+": "+problem)
				continue
			}
			for i, request := range file.Requests {
				if problem := checkOpeningRequest(request, settings); problem != "" {
					problems = append(problems, fmt.Sprintf("%s: request %d: %s", where, i+1, problem))
					continue
				}
				if other, used := idHalves[request.Id]; used {
					problems = append(problems, fmt.Sprintf("%s: request %d: its id is used twice, first in the %s half", where, i+1, other))
					continue
				}
				idHalves[request.Id] = half
				requests.halfRequests[half] = append(requests.halfRequests[half], request)
			}
		}
	}
	requests.digest = hex.EncodeToString(digest.Sum(nil))
	return requests, problems
}

// One file's requests. A decoder's own error can quote what it read, so for the judging half it is left out.
func parseOpeningRequests(data []byte, half requestHalf) (*openingRequestFile, string) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	file := &openingRequestFile{}
	err := decoder.Decode(file)
	if err == nil {
		if _, err = decoder.Token(); errors.Is(err, io.EOF) {
			err = nil
		} else {
			err = errors.New("something follows the one JSON value")
		}
	}
	if err != nil {
		if half == halfJudge {
			return nil, "not in the format: a misspelled field, or broken JSON"
		}
		return nil, "not in the format: " + err.Error()
	}
	if file.V != 1 {
		return nil, "v isn't 1"
	}
	if file.Canary != nil && *file.Canary != benchCanary {
		return nil, "its canary isn't the one of bench/README.md"
	}
	if slices.Contains(file.Requests, nil) {
		return nil, "a request is null"
	}
	return file, ""
}

var (
	requestIdForm = regexp.MustCompile(`^[a-z0-9-]+$`)
	// words that would name what is under test
	requestOwnWord = regexp.MustCompile(`(?i)sidecar|\bskills?\b`)
	// a name with an underscore is a tool's; a single word such as search is also a person's
	requestToolWord = regexp.MustCompile(`\b[a-z]+(?:_[a-z]+)+\b`)
	requestUrWord   = regexp.MustCompile(`\bur ([a-z][a-z-]*)`)
)

// What is wrong with one request, without quoting it.
func checkOpeningRequest(request *openingRequest, settings *openingSettings) string {
	switch {
	case !requestIdForm.MatchString(request.Id) || settings.IdCharCount < len(request.Id):
		return "its id isn't lower-case letters, digits and hyphens, or is too long"
	case !slices.Contains(areaSkillNames(), request.Skill):
		return "its skill isn't one of the area skills"
	case request.Kind != kindNeed && request.Kind != kindNearMiss:
		return "its kind is neither need nor near_miss"
	case request.Kind == kindNearMiss && 0 < len(request.Also):
		return "a near miss has no also"
	case strings.TrimSpace(request.Request) == "" || settings.RequestCharCount < utf8.RuneCountInString(request.Request):
		return "its request is empty or too long"
	case settings.FileCount < len(request.Files):
		return "it has too many files"
	}
	for i, name := range request.Also {
		if !slices.Contains(areaSkillNames(), name) || name == request.Skill || slices.Contains(request.Also[:i], name) {
			return "its also names something that isn't another area skill"
		}
	}
	texts := []string{request.Request}
	byteCount := 0
	for name, text := range request.Files {
		if name != path.Clean(name) || !filepath.IsLocal(name) || strings.Contains(name, `\`) ||
			name == "." || name == ".git" || strings.HasPrefix(name, ".git/") {
			return "a file's path isn't a plain one inside the project"
		}
		byteCount += len(text)
		texts = append(texts, name, text)
	}
	if settings.FileByteCount < byteCount {
		return "its files are too large"
	}
	for _, text := range texts {
		if requestOwnWord.MatchString(text) {
			return `it holds the word "sidecar" or "skill"`
		}
		for _, word := range requestToolWord.FindAllString(text, -1) {
			if slices.Contains(ownToolNames(), word) {
				return "it names one of our tools"
			}
		}
		for _, words := range requestUrWord.FindAllStringSubmatch(text, -1) {
			if slices.Contains(urCommandNames, words[1]) {
				return "it holds a ur command"
			}
		}
	}
	return ""
}

// What is missing for a real check: every area skill has the same number of each kind in each half.
func (self *openingRequests) incomplete(settings *openingSettings) []string {
	var problems []string
	for _, half := range requestHalves {
		skillKindCounts := map[string]int{}
		for _, request := range self.halfRequests[half] {
			skillKindCounts[request.Skill+" "+request.Kind]++
		}
		for _, name := range areaSkillNames() {
			for _, want := range []struct {
				kind  string
				count int
			}{{kindNeed, settings.NeedCount}, {kindNearMiss, settings.NearMissCount}} {
				if count := skillKindCounts[name+" "+want.kind]; count != want.count {
					problems = append(problems, fmt.Sprintf("the %s half has %d %s requests for %s, not %d", half, count, want.kind, name, want.count))
				}
			}
		}
	}
	return problems
}

// Refuses a folder for runs that a harness could find the requests from: one inside a tree that has a bench/ folder.
func checkOutsideBench(directory string) error {
	resolved, err := filepath.EvalSymlinks(directory)
	if err != nil {
		return err
	}
	if resolved, err = filepath.Abs(resolved); err != nil {
		return err
	}
	for at := resolved; ; at = filepath.Dir(at) {
		if _, err := os.Lstat(filepath.Join(at, "bench")); err == nil {
			return fmt.Errorf("%s has a bench/ folder at or above it, where a harness could find the requests: name a folder outside the repository", directory)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if filepath.Dir(at) == at {
			return nil
		}
	}
}

// The names of our tools that a request may not hold, from the MCP server's own list and the Harness's reader.
func ownToolNames() []string {
	return ownTools().names
}

// The 13 area skills, in the release's order.
func areaSkillNames() []string {
	var names []string
	for _, skill := range releaseSkills() {
		if skill.Name != sidecar.SkillName {
			names = append(names, skill.Name)
		}
	}
	return names
}

// The settings a release's install would take, with the support skill switched on: it is one of the 14 that ship, and
// its switch turns when support opens.
func releaseSettings() *sidecar.SidecarSettings {
	settings := sidecar.DefaultSidecarSettings()
	settings.Support.ServiceEnabled = true
	return settings
}

// The skills under test.
func releaseSkills() []*sidecar.SidecarSkill {
	return sidecar.SkillSet(releaseSettings())
}

// A map's keys in order, so what is written is the same each time.
func sortedKeys[V any](values map[string]V) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
