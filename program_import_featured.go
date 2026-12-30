//go:build !ios_extension && !sidecar_http

// Featured skills are part of the signed release. An entry is listed only with
// its dated review and a reader's judgment of the scanner's findings; an empty list is valid.
package sidecar

import (
	"bytes"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"strings"
	"time"
)

// No network input or caller-supplied URL can replace the embedded catalog.
//
//go:embed programimports/featured.json
var programFeaturedRelease []byte

var (
	// Each signed pin still needs a local match against the actual fetched folder.
	errFeaturedInvalid = errors.New("the reviewed skill release could not be verified")
	// The files are the pin's, and state another licence than the entry signed for them (CO-102).
	ErrProgramFeaturedLicence = errors.New("This folder's licence isn't the one this skill was reviewed with.")
	// A link import asked for a featured skill's name.
	ErrProgramImportReserved = errors.New("This name is reserved for the featured skill")
)

// Reserved names are independent of whether this release can offer the skill.
// Earlier repository names have to be reviewed in the same release.
type featuredIdentity struct {
	repo     string
	category string
}

// These names block look-alike imports whether or not the release offers them.
var featuredIdentities = map[string]featuredIdentity{
	"superpowers":        {repo: "obra/superpowers", category: "Engineering"},
	"mattpocock-skills":  {repo: "mattpocock/skills", category: "Engineering"},
	"addyosmani-skills":  {repo: "addyosmani/agent-skills", category: "Engineering"},
	"spec-kit":           {repo: "github/spec-kit", category: "Engineering"},
	"ui-ux-pro-max":      {repo: "nextlevelbuilder/ui-ux-pro-max-skill", category: "Apps and media"},
	"agent-browser":      {repo: "vercel-labs/agent-browser", category: "Apps and media"},
	"expo-skills":        {repo: "expo/skills", category: "Apps and media"},
	"hyperframes":        {repo: "heygen-com/hyperframes", category: "Apps and media"},
	"document-skills":    {repo: "anthropics/skills", category: "Documents and data"},
	"knowledge-work":     {repo: "anthropics/knowledge-work-plugins", category: "Documents and data"},
	"scientific-skills":  {repo: "K-Dense-AI/scientific-agent-skills", category: "Documents and data"},
	"obsidian-skills":    {repo: "obsidianmd/obsidian-skills", category: "Documents and data"},
	"marketing-skills":   {repo: "coreyhaines31/marketingskills", category: "Business and writing"},
	"humanizer":          {repo: "blader/humanizer", category: "Business and writing"},
	"pm-skills":          {repo: "phuryn/pm-skills", category: "Business and writing"},
	"trailofbits-skills": {repo: "trailofbits/skills", category: "Infrastructure and security"},
	"terraform-skills":   {repo: "hashicorp/agent-skills", category: "Infrastructure and security"},
	"supabase-skills":    {repo: "supabase/agent-skills", category: "Infrastructure and security"},
	"cloudflare-skills":  {repo: "cloudflare/skills", category: "Infrastructure and security"},
	"stripe-skills":      {repo: "stripe/ai", category: "Infrastructure and security"},
}

// The categories in the order every panel shows them (§43.14).
var programFeaturedCategories = []string{"Engineering", "Apps and media", "Documents and data", "Business and writing", "Infrastructure and security"}

// The gates of §43.14, by the names a release's builder refuses a candidate with, in their order; the last holds an
// entry's values to §43.13's limits. An entry that fails one is refused by a device as well.
const (
	ProgramFeaturedGateIdentity   = "identity"
	ProgramFeaturedGateLicence    = "licence"
	ProgramFeaturedGateMaintained = "maintained"
	ProgramFeaturedGatePopularity = "popularity"
	ProgramFeaturedGateQuiet      = "quiet"
	ProgramFeaturedGateNoAccount  = "no account"
	ProgramFeaturedGateContent    = "content"
	ProgramFeaturedGatePinned     = "pinned"
	ProgramFeaturedGateValues     = "values"
)

// The gates in the order a refusal names them.
var programFeaturedGates = []string{ProgramFeaturedGateIdentity, ProgramFeaturedGateLicence, ProgramFeaturedGateMaintained,
	ProgramFeaturedGatePopularity, ProgramFeaturedGateQuiet, ProgramFeaturedGateNoAccount, ProgramFeaturedGateContent,
	ProgramFeaturedGatePinned, ProgramFeaturedGateValues}

// The kinds of item a release may turn on beside a skill folder, each only with a person's read of it (D-IMP-20). A
// pack's own setup is never one of them.
var programFeaturedItemKinds = []string{"commands", "argument command", "agents", "hooks", "server"}

// One of those items: its row on the review, and the digest of the file the person read, with the day they read it.
type ProgramFeaturedItem struct {
	Path   string `json:"path"`
	Kind   string `json:"kind"`
	Sha256 string `json:"sha256"`
	ReadOn string `json:"read_on"`
}

// The file that holds the item: a server's row names the server after its file.
func (self ProgramFeaturedItem) file() string {
	name, _, _ := strings.Cut(self.Path, ":")
	return name
}

// An item with no day or no digest carries no read, and is on nowhere.
func (self ProgramFeaturedItem) valid() bool {
	_, err := time.Parse(time.DateOnly, self.ReadOn)
	return err == nil && fs.ValidPath(self.file()) && featuredPlain(self.Path) &&
		slices.Contains(programFeaturedItemKinds, self.Kind) && featuredDigest(self.Sha256, 32)
}

// The person sees every enabled folder's signed expected licence, attribution
// and obligations. The digest commits to the approved file names and modes.
type ProgramFeaturedFolder struct {
	Path        string `json:"path"`
	Tree        string `json:"tree"`
	Sha256      string `json:"sha256"`
	Licence     string `json:"licence"`
	Attribution string `json:"attribution"`
	Notice      string `json:"notice,omitempty"`
}

// A release step is a pinned package on an approved channel. The trusted
// installer disables scripts for npm and accepts wheels only for PyPI.
type ProgramFeaturedTool struct {
	Channel string `json:"channel"`
	Name    string `json:"name"`
	Version string `json:"version"`
	Host    string `json:"host"`
	Sha256  string `json:"sha256"`
}

// A registry name or pinned version cannot supply flags, scripts, an alias
// or an alternate repository.
func featuredPackageToken(value string) bool {
	if value == "" || strings.HasPrefix(value, "-") || strings.HasPrefix(value, ".") || strings.Contains(value, "..") {
		return false
	}
	for _, c := range value {
		if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || strings.ContainsRune("._+-", c)) {
			return false
		}
	}
	return true
}

// Only forward a single package. No repository-provided setup script exists
// in the type. The device still verifies the signed values during setup.
func (self ProgramFeaturedTool) valid(hosts []string) bool {
	if !featuredDigest(self.Sha256, 32) || !featuredPackageToken(self.Version) || self.Version[0] < '0' || self.Version[0] > '9' ||
		!slices.Contains(hosts, self.Host) {
		return false
	}
	name := self.Name
	switch self.Channel {
	case "npm":
		if self.Host != "registry.npmjs.org" {
			return false
		}
		if scope, rest, ok := strings.Cut(name, "/"); ok {
			if !strings.HasPrefix(scope, "@") || !featuredPackageToken(scope[1:]) {
				return false
			}
			name = rest
		}
	case "wheel":
		if self.Host != "files.pythonhosted.org" || !slices.Contains(hosts, "pypi.org") {
			return false
		}
	case "image":
	default:
		return false
	}
	return featuredPackageToken(name)
}

// A release-reviewed skill contains only public data. The device resolves the
// person's model and price independently, without publishing a selection.
type ProgramFeaturedSkill struct {
	Name        string                  `json:"name"`
	Repo        string                  `json:"repo"`
	Earlier     []string                `json:"earlier,omitempty"`
	Commit      string                  `json:"commit"`
	TreeSha256  string                  `json:"tree_sha256"`
	Date        string                  `json:"date"`
	Category    string                  `json:"category"`
	Summary     string                  `json:"summary"`
	Detail      string                  `json:"detail"`
	Commands    map[string]string       `json:"commands"`
	Folders     []ProgramFeaturedFolder `json:"folders"`
	Harness     string                  `json:"harness"`
	Hosts       []string                `json:"hosts"`
	Setup       []ProgramFeaturedTool   `json:"setup"`
	Sites       []string                `json:"sites"`
	RepoBinding string                  `json:"repo_binding"`
	// What is on beside the skill folders. Each one's folder is among Folders, with its licence.
	On []ProgramFeaturedItem `json:"on,omitempty"`
	// The switches that keep its tools quiet, beside the two every import has.
	Env      map[string]string `json:"env,omitempty"`
	ReadOn   string            `json:"read_on"`
	Stars    uint64            `json:"stars"`
	Installs uint64            `json:"installs"`
}

// The release builder supplies these from its offline review of the exact pin.
// The consumer never accepts these attestations from an import or its upstream.
type featuredReview struct {
	Release              string               `json:"release"`
	Pin                  ProgramFeaturedSkill `json:"pin"`
	First                string               `json:"first"`
	IdentityVerified     bool                 `json:"identity_verified"`
	OfficialVendor       bool                 `json:"official_vendor,omitempty"`
	Archived             bool                 `json:"archived,omitempty"`
	Deprecated           bool                 `json:"deprecated,omitempty"`
	Quiet                bool                 `json:"quiet"`
	NoAccount            bool                 `json:"no_account"`
	ReviewedDiff         bool                 `json:"reviewed_diff"`
	ReviewedInstructions bool                 `json:"reviewed_instructions"`
	ReviewedScripts      bool                 `json:"reviewed_scripts"`
	// The digest of the release scanner's findings that a named reader judged: never a plain yes.
	ScannedSkills string `json:"scanned_skills"`
	ScannedMcp    string `json:"scanned_mcp"`
	// The maintainer's word in writing, by its SHA-256, where a folder that is on states no licence (K-128).
	PermissionSha256 string `json:"permission_sha256"`
}

// Require the full lowercase commit, tree or digest. No shorthand, branch or
// empty evidence marker names a reviewed revision.
func featuredDigest(value string, size int) bool {
	if len(value) != 2*size || strings.ToLower(value) != value || value == strings.Repeat("0", 2*size) {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

// Names and descriptions are display values, never executable input.
func featuredPlain(text string) bool {
	return text != "" && text == strings.TrimSpace(text) && programPlainText(text, false) && HarnessSanitizeLine(text) == text
}

// The expected per-folder licence must be a supported licence on the release
// inventory. Written evidence cannot waive a disallowed licence.
func (self ProgramFeaturedFolder) valid() bool {
	if !fs.ValidPath(self.Path) || strings.ContainsAny(self.Path, "\\:") || !featuredPlain(self.Path) ||
		!featuredDigest(self.Tree, 20) || !featuredDigest(self.Sha256, 32) || !featuredPlain(self.Attribution) {
		return false
	}
	// the root itself, where a plugin at the root turns on a command or a hook
	if self.Path == "." {
		return self.licensed()
	}
	for part := range strings.SplitSeq(self.Path, "/") {
		if strings.EqualFold(part, ".git") || strings.HasSuffix(part, ".") || strings.TrimSpace(part) != part {
			return false
		}
	}
	return self.licensed()
}

// The licence gate's own part: a licence a release may feature, with the notice its terms ask for.
func (self ProgramFeaturedFolder) licensed() bool {
	switch self.Licence {
	case "MIT", "Apache-2.0", "CC-BY-4.0":
		return self.Notice == ""
	case "CC-BY-SA-4.0":
		return self.Notice == "share-alike"
	case "MPL-2.0":
		return self.Notice == "file-level copyleft"
	default:
		return false
	}
}

// Check the dated readings as of their release rather than using the device
// clock to silently remove installed skills. Only the official vendor may
// exceed the popularity ratio, never any of the other release gates.
func (self *featuredReview) valid() bool {
	return len(self.failedGates()) == 0
}

// Every gate the entry fails, in §43.14's order: what a release's builder names, and any of which a device refuses.
func (self *featuredReview) failedGates() []string {
	entry := &self.Pin
	failed := map[string]bool{}
	hold := func(gate string, passes bool) {
		if !passes {
			failed[gate] = true
		}
	}
	identity, known := featuredIdentities[entry.Name]
	hold(ProgramFeaturedGateIdentity, known && entry.Repo == identity.repo && self.IdentityVerified)
	unstated := slices.ContainsFunc(entry.Folders, func(folder ProgramFeaturedFolder) bool { return folder.Licence == "" || folder.Licence == "none" })
	hold(ProgramFeaturedGateLicence, len(entry.Folders) != 0 && (!unstated && self.PermissionSha256 == "" || featuredDigest(self.PermissionSha256, 32)))
	seen := map[string]bool{}
	for _, folder := range entry.Folders {
		path := strings.ToLower(folder.Path)
		hold(ProgramFeaturedGateLicence, folder.licensed())
		hold(ProgramFeaturedGateValues, !seen[path] && folder.valid() || !folder.licensed())
		seen[path] = true
	}
	first, firstErr := time.Parse(time.DateOnly, self.First)
	date, dateErr := time.Parse(time.DateOnly, entry.Date)
	read, readErr := time.Parse(time.DateOnly, entry.ReadOn)
	dated := firstErr == nil && dateErr == nil && readErr == nil && !first.After(date) && !date.After(read)
	hold(ProgramFeaturedGateMaintained, dated && read.Sub(date) <= 90*24*time.Hour && 90*24*time.Hour <= read.Sub(first) &&
		!self.Archived && !self.Deprecated)
	hold(ProgramFeaturedGatePopularity, entry.Stars != 0 && entry.Installs != 0 &&
		(self.OfficialVendor || (entry.Installs-1)/1000 < entry.Stars))
	hold(ProgramFeaturedGateQuiet, self.Quiet)
	hold(ProgramFeaturedGateNoAccount, self.NoAccount)
	hold(ProgramFeaturedGateContent, self.ReviewedInstructions && self.ReviewedScripts)
	items := map[string]bool{}
	for _, item := range entry.On {
		hold(ProgramFeaturedGateContent, item.valid() && !items[item.Path])
		items[item.Path] = true
	}
	hold(ProgramFeaturedGatePinned, featuredDigest(entry.Commit, 20) && featuredDigest(entry.TreeSha256, 32) &&
		self.ReviewedDiff && featuredDigest(self.ScannedSkills, 32) && featuredDigest(self.ScannedMcp, 32))
	hold(ProgramFeaturedGateValues, featuredPlain(self.Release) && (!known || entry.Category == identity.category) && entry.validValues())
	return slices.DeleteFunc(slices.Clone(programFeaturedGates), func(gate string) bool { return !failed[gate] })
}

// What the entry shows and how it runs, within the limits an import's own values have (§43.13).
func (self *ProgramFeaturedSkill) validValues() bool {
	if !featuredPlain(self.Summary) || !featuredPlain(self.Detail) || len(self.Commands) == 0 ||
		self.Harness != "claude" && self.Harness != "codex" || self.RepoBinding != "ask" && self.RepoBinding != "none" {
		return false
	}
	for name, description := range self.Commands {
		if !featuredPlain(name) || !featuredPlain(description) {
			return false
		}
	}
	limits := DefaultProgramImportSettings()
	for name, value := range self.Env {
		if !limits.validEnv(name, value) {
			return false
		}
	}
	for _, hosts := range [][]string{self.Hosts, self.Sites} {
		if hosts == nil {
			return false
		}
		for i, host := range hosts {
			if !importPublicHost(host, false) || slices.Contains(hosts[:i], host) {
				return false
			}
		}
	}
	if self.Setup == nil {
		return false
	}
	for i, tool := range self.Setup {
		if !tool.valid(self.Hosts) {
			return false
		}
		for _, prior := range self.Setup[:i] {
			if prior.Name == tool.Name && prior.Channel == tool.Channel {
				return false
			}
		}
	}
	return true
}

// Accept only the canonical encoding of the exact release shape. Never
// return a partial gallery on conflicting repository identity or evidence.
func readFeaturedRelease(data []byte) ([]featuredReview, error) {
	var entries []featuredReview
	if err := json.Unmarshal(data, &entries); err != nil || entries == nil || len(entries) > len(featuredIdentities) {
		return nil, errFeaturedInvalid
	}
	encoded, err := programCanonicalJson(entries)
	if err != nil || !bytes.Equal(data, encoded) {
		return nil, errFeaturedInvalid
	}
	names := map[string]bool{}
	repos := map[string]bool{}
	for _, entry := range entries {
		if !entry.valid() || entry.Release != entries[0].Release || names[entry.Pin.Name] {
			return nil, errFeaturedInvalid
		}
		names[entry.Pin.Name] = true
		for _, repo := range append(slices.Clone(entry.Pin.Earlier), entry.Pin.Repo) {
			name := strings.ToLower(repo)
			if repos[name] || !featuredPlain(repo) || !fs.ValidPath(repo) || strings.Count(repo, "/") != 1 || strings.ContainsAny(repo, "\\: ") {
				return nil, errFeaturedInvalid
			}
			for reserved, identity := range featuredIdentities {
				if entry.Pin.Name != reserved && strings.EqualFold(identity.repo, repo) {
					return nil, errFeaturedInvalid
				}
			}
			repos[name] = true
		}
	}
	return entries, nil
}

// A name a link import never takes, case ignored.
func featuredNameReserved(name string) bool {
	_, reserved := featuredIdentities[strings.ToLower(name)]
	return reserved
}

// Compare against the reserved alphabet in deterministic order. Every link
// still shows its own full source. A near match never inherits a featured pin.
func featuredNameReview(name string) (string, error) {
	name = strings.ToLower(name)
	if featuredNameReserved(name) {
		return "", fmt.Errorf("%w: %s", ErrProgramImportReserved, name)
	}
	for _, reserved := range slices.Sorted(maps.Keys(featuredIdentities)) {
		if len(name) > len(reserved)+2 || len(name)+2 < len(reserved) {
			continue
		}
		prior := make([]int, len(reserved)+1)
		for i := range prior {
			prior[i] = i
		}
		for i := range len(name) {
			line := make([]int, len(prior))
			line[0] = i + 1
			for j := range len(reserved) {
				cost := 0
				if name[i] != reserved[j] {
					cost = 1
				}
				line[j+1] = min(prior[j+1]+1, line[j]+1, prior[j]+cost)
			}
			prior = line
		}
		if prior[len(reserved)] <= 2 {
			return reserved, nil
		}
	}
	return "", nil
}

// Public release inputs for the offline daily scan. Include withdrawn pins
// until the next release. There is no device, installation or policy lookup.
type ProgramFeaturedSource struct {
	Name       string
	Repository string
	Commit     string
	TreeSha256 string
}

// Expose no private import values, approvals, or maintainer evidence.
func ProgramFeaturedSources() ([]ProgramFeaturedSource, error) {
	entries, err := readFeaturedRelease(programFeaturedRelease)
	if err != nil {
		return nil, err
	}
	result := make([]ProgramFeaturedSource, 0, len(entries))
	for _, entry := range entries {
		result = append(result, ProgramFeaturedSource{Name: entry.Pin.Name, Repository: entry.Pin.Repo, Commit: entry.Pin.Commit, TreeSha256: entry.Pin.TreeSha256})
	}
	return result, nil
}
