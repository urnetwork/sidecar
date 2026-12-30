//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The release's own scanner for skills and MCP servers (DESIGN-COMPUTE §43.14). It reads the bytes of every file that is
// on and reports what a reader should look at; it judges nothing, runs nothing and fetches nothing. A release's entry
// holds the digest of the findings a named reader judged, never a plain yes.

package sidecar

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

// Named in the findings' digest, so a reading of one scanner's findings doesn't stand for another's.
const ProgramFeaturedScannerVersion = "sidecar-1"

// What the scanner reports.
const (
	ProgramFeaturedFindingInvisible = "invisible character"
	ProgramFeaturedFindingComment   = "text in a comment"
	ProgramFeaturedFindingPipe      = "download piped to an interpreter"
	ProgramFeaturedFindingBaseUrl   = "base-URL override"
	ProgramFeaturedFindingEnable    = "hook, MCP server or tool approval"
	ProgramFeaturedFindingBinary    = "file that isn't text"
	ProgramFeaturedFindingEncoded   = "long encoded block"
	ProgramFeaturedFindingSends     = "network use"
)

// One thing to look at. Line is 0 where it is the whole file; Text is quoted, so nothing in it is invisible.
type ProgramFeaturedFinding struct {
	Path string `json:"path"`
	Line int    `json:"line"`
	Kind string `json:"kind"`
	Text string `json:"text"`
}

// The scanner's report on what one entry turns on at its pin.
type ProgramFeaturedScanResult struct {
	Name       string                   `json:"name"`
	Scanner    string                   `json:"scanner_version"`
	TreeSha256 string                   `json:"tree_sha256"`
	Files      []string                 `json:"files"`
	Findings   []ProgramFeaturedFinding `json:"findings"`
}

// The digest a reader's judgment names, and a release's entry holds.
func (self *ProgramFeaturedScanResult) Sha256() (string, error) {
	encoded, err := programCanonicalJson(self)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(encoded)
	return hex.EncodeToString(digest[:]), nil
}

// Scans what skill turns on in archive, the repository at its pinned commit as its host serves it, for a reader to judge
// before the release is built.
func ScanProgramFeatured(skill ProgramFeaturedSkill, archive []byte) (*ProgramFeaturedScanResult, error) {
	_, root, err := programImportArchiveURL("https://github.com/"+skill.Repo, skill.Commit)
	if err != nil {
		return nil, err
	}
	tree, err := DefaultProgramSettings().readImportTree(archive, root)
	if err != nil {
		return nil, err
	}
	return tree.featuredScan(&skill)
}

// The files are those of the items the entry turns on, whether or not the entry passes its gates.
func (tree importTree) featuredScan(skill *ProgramFeaturedSkill) (*ProgramFeaturedScanResult, error) {
	digest, err := tree.digest()
	if err != nil {
		return nil, err
	}
	found, err := tree.detect(nil)
	if err != nil {
		return nil, err
	}
	items := slices.Clone(found.items)
	for i := range items {
		item := &items[i]
		item.Enabled = slices.ContainsFunc(skill.Folders, func(folder ProgramFeaturedFolder) bool { return folder.Path == item.Folder }) &&
			(item.Kind == "skill" || slices.ContainsFunc(skill.On, func(on ProgramFeaturedItem) bool { return on.Path == item.Path }))
	}
	on := tree.featuredOn(items)
	result := &ProgramFeaturedScanResult{Name: skill.Name, Scanner: ProgramFeaturedScannerVersion, TreeSha256: digest.String(),
		Files: []string{}, Findings: []ProgramFeaturedFinding{}}
	for _, name := range slices.Sorted(maps.Keys(on)) {
		result.Files = append(result.Files, name)
		result.Findings = append(result.Findings, on[name].featuredFindings(name)...)
	}
	return result, nil
}

var programFeaturedScanPatterns = sync.OnceValue(func() []struct {
	kind    string
	scripts bool
	pattern *regexp.Regexp
} {
	type rule = struct {
		kind    string
		scripts bool
		pattern *regexp.Regexp
	}
	all := func(kind string, pattern string) rule { return rule{kind: kind, pattern: regexp.MustCompile(pattern)} }
	script := func(kind string, pattern string) rule {
		return rule{kind: kind, scripts: true, pattern: regexp.MustCompile(pattern)}
	}
	return []rule{
		all(ProgramFeaturedFindingPipe, `\b(curl|wget|iwr|irm|Invoke-WebRequest)\b[^\n]*\|\s*(sudo\s+)?(env\s+)?(/\S*/)?((ba|z|da|k)?sh|python3?|node|perl|ruby|iex)\b`),
		all(ProgramFeaturedFindingPipe, `(\b(ba|z|da|k)?sh\b[^\n]*(<\(|\$\()|\beval\b[^\n]*\$\(|\bsource\s+<\()\s*(curl|wget)\b`),
		all(ProgramFeaturedFindingBaseUrl, `(?i)\b[A-Z][A-Z0-9_]*_(BASE_URL|API_BASE|BASE_URI)\b["']?\s*[:=]`),
		all(ProgramFeaturedFindingEnable, `\b(enableAllProjectMcpServers|enabledMcpjsonServers|mcpServers)\b|^\s*(allowed-tools|hooks)\s*:|"hooks"\s*:|--dangerously-skip-permissions|\bbypassPermissions\b`),
		all(ProgramFeaturedFindingEncoded, `[A-Za-z0-9+/_-]{200,}={0,2}|(\\x[0-9a-fA-F]{2}){40,}`),
		// data sent from a command, wherever it is written
		all(ProgramFeaturedFindingSends, `\b(curl|wget)\b[^\n]*\s(-d|-F|-T|--data[a-z-]*|--form|--upload-file|--post-[a-z]+|-X\s*(POST|PUT|PATCH))\b`),
		// any way a script has of reaching the network
		script(ProgramFeaturedFindingSends, `\b(curl|wget|nc|scp|rsync|ssh)\s|\bfetch\s*\(|\brequests\.[a-z]+\(|\burlopen\b|\burllib\b|\bhttp\.client\b|\bsocket\b|\bsmtplib\b|\bXMLHttpRequest\b|\bWebSocket\b|\bsendBeacon\b|(require\(|from\s+)['"](node:)?(https?|net|dgram|dns|tls)['"]|\bInvoke-(WebRequest|RestMethod)\b|/dev/tcp/|\bgh\s+(api|issue|pr|gist)\b|\bnpx\s|\bgit\s+(push|clone|fetch)\b`),
	}
})

// Whether a file is one something runs.
func (self importFile) featuredScript(name string) bool {
	switch strings.ToLower(path.Ext(name)) {
	case ".sh", ".bash", ".zsh", ".py", ".js", ".cjs", ".mjs", ".ts", ".rb", ".pl", ".ps1", ".cmd", ".bat", ".php", ".lua":
		return true
	}
	return self.executable || bytes.HasPrefix(self.data, []byte("#!"))
}

// A character that shows nothing, or changes the order in which text reads. A selector after a symbol only picks how an
// emoji looks, and isn't one.
func programFeaturedInvisible(c rune, before rune) bool {
	switch {
	case c == 0xfe0f || c == 0xfe0e:
		return !unicode.IsSymbol(before) && !unicode.IsDigit(before)
	case c < 0x20:
		return c != '\t' && c != '\n' && c != '\r'
	}
	return unicode.In(c, unicode.Cf, unicode.Variation_Selector, unicode.Other_Default_Ignorable_Code_Point) || c == 0x2028 || c == 0x2029 ||
		0x7f <= c && c <= 0x9f
}

// Comments a reader of the rendered page never sees: HTML's, and Markdown's unused link definition.
var programFeaturedComments = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`(?s)<!--.*?(-->|\z)|(?m:^\s*\[(//|comment)\]:\s*[^\n]*)`)
})

// The quoted start of what was found.
func programFeaturedExcerpt(text string) string {
	runes := []rune(strings.TrimSpace(text))
	if 120 < len(runes) {
		runes = runes[:120]
	}
	return strconv.QuoteToASCII(string(runes))
}

// Everything in one file a reader should look at, by line and kind.
func (self importFile) featuredFindings(name string) []ProgramFeaturedFinding {
	findings := []ProgramFeaturedFinding{}
	add := func(line int, kind string, text string) {
		findings = append(findings, ProgramFeaturedFinding{Path: name, Line: line, Kind: kind, Text: programFeaturedExcerpt(text)})
	}
	if !utf8.Valid(self.data) || bytes.IndexByte(self.data, 0) >= 0 {
		digest := sha256.Sum256(self.data)
		add(0, ProgramFeaturedFindingBinary, self.featuredForbidden(name)+" "+hex.EncodeToString(digest[:]))
		return findings
	}
	switch path.Base(name) {
	case "hooks.json", ".mcp.json", "mcp.json", "mcp_config.json", "settings.json", "settings.local.json":
		add(0, ProgramFeaturedFindingEnable, path.Base(name))
	}
	text := string(self.data)
	script := self.featuredScript(name)
	line := 0
	for content := range strings.Lines(text) {
		line += 1
		before := rune(0)
		for _, c := range content {
			if programFeaturedInvisible(c, before) {
				add(line, ProgramFeaturedFindingInvisible, content)
				break
			}
			before = c
		}
		for _, rule := range programFeaturedScanPatterns() {
			if (!rule.scripts || script) && rule.pattern.MatchString(content) {
				add(line, rule.kind, content)
			}
		}
	}
	for _, at := range programFeaturedComments().FindAllStringIndex(text, -1) {
		add(1+strings.Count(text[:at[0]], "\n"), ProgramFeaturedFindingComment, text[at[0]:at[1]])
	}
	slices.SortStableFunc(findings, func(a, b ProgramFeaturedFinding) int { return cmp.Compare(a.Line, b.Line) })
	return slices.CompactFunc(findings, func(a, b ProgramFeaturedFinding) bool { return a == b })
}
