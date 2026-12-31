//go:build !ios_extension && !sidecar_http

// Public, read-only sources for import detection. Every consumer fetches the pinned
// revision again. A review never caches the pack or hands it to a local installer.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path"
	"slices"
	"strings"
)

// All public reads use the device's auto egress at review and setup's restricted
// resolver inside the enclave. Implementations send no credential, validate every
// redirect and answer, enforce the supplied body cap in transit and accept no private repository.
type ProgramImportReader interface {
	ResolvePublicRef(ctx context.Context, repository string, ref string) (commit string, err error)
	PublicArchive(ctx context.Context, repository string, commit string, limit int64) (data []byte, root string, host string, err error)
	PublicResource(ctx context.Context, address string, limit int64) ([]byte, error)
}

// A parsed public source. Featured names have already been resolved by the release.
type importSource struct {
	address string
	ref     string
	host    string
	name    string
	kind    string
}

// No credentials, local paths, port overrides or implicit fallbacks to another transport.
func parseImportSource(input string) (*importSource, error) {
	source := &importSource{}
	if !strings.Contains(input, "://") {
		name, ref, at := strings.Cut(input, "@")
		if !importRepository(name) || at && !importRef(ref) {
			return nil, ErrProgramImportTree
		}
		input = "https://github.com/" + name
		source.ref = ref
	}
	parsed, err := importSourceUrl(input)
	if err != nil {
		return nil, ErrProgramImportTree
	}
	source.address = parsed.String()
	source.host = parsed.Host
	source.name = strings.TrimSuffix(path.Base(parsed.Path), ".git")
	switch {
	case strings.HasSuffix(parsed.Path, ".git"):
		source.kind = "git"
	case strings.HasSuffix(parsed.Path, ".tar.gz"), strings.HasSuffix(parsed.Path, ".tgz"), strings.HasSuffix(parsed.Path, ".zip"), strings.HasSuffix(parsed.Path, ".skill"):
		source.kind = "archive"
		source.name = strings.TrimSuffix(strings.TrimSuffix(source.name, path.Ext(source.name)), ".tar")
	case slices.Contains([]string{"github.com", "gitlab.com", "codeberg.org", "bitbucket.org"}, parsed.Host) && importRepository(strings.Trim(parsed.Path, "/")):
		source.kind = "git"
	default:
		source.kind = "site"
		source.name = strings.Split(parsed.Host, ".")[0]
	}
	return source, nil
}

// The source by the shortest name that is still whole: GitHub's `owner/repo`, any other's address.
func (self *importSource) label() string {
	if repository, ok := strings.CutPrefix(self.address, "https://github.com/"); ok {
		return strings.TrimSuffix(strings.Trim(repository, "/"), ".git")
	}
	return self.address
}

// Information held only during detection or an enclave's fetch step.
type importCheckout struct {
	tree   importTree
	digest ProgramSha256
	commit string
	hosts  map[string]string
	// Why a site's skill, by its SKILL.md's path, is never placed.
	refused map[string]string
}

// The refusal of this device's own way out, or nil: no exit opened, or its network has none yet. Such a read says nothing
// of the source, so nobody is told that its files are wrong or have changed.
func importUnreached(err error) error {
	if refusal := (*SidecarEgressError)(nil); errors.As(err, &refusal) {
		return refusal
	}
	return nil
}

// Fails closed on a mismatched source, even when the same branch has a new, valid head.
func (self *ProgramSettings) fetchImport(ctx context.Context, reader ProgramImportReader, source *importSource, pin string) (*importCheckout, error) {
	if reader == nil || source == nil {
		return nil, ErrProgramImportTree
	}
	result := &importCheckout{hosts: map[string]string{source.host: "source"}, refused: map[string]string{}}
	var err error
	switch source.kind {
	case "git":
		result.commit = pin
		if pin == "" {
			result.commit, err = reader.ResolvePublicRef(ctx, source.address, source.ref)
		}
		if errors.Is(err, ErrProgramImportPrivate) {
			return nil, ErrProgramImportPrivate
		}
		if unreached := importUnreached(err); unreached != nil {
			return nil, unreached
		}
		if err != nil || !importCommit(result.commit) {
			return nil, ErrProgramImportTree
		}
		data, root, host, err := reader.PublicArchive(ctx, source.address, result.commit, self.CompressedMaxByteCount)
		if unreached := importUnreached(err); unreached != nil {
			return nil, unreached
		}
		if err != nil || !importPublicHost(host, false) {
			return nil, ErrProgramImportTree
		}
		if host != source.host {
			result.hosts[host] = "archive"
		}
		result.tree, err = self.readImportTree(data, root)
		if err != nil {
			return nil, err
		}
	case "archive", "site":
		address := source.address
		if source.kind == "site" {
			address = "https://" + source.host + "/.well-known/agent-skills/index.json"
		}
		data, err := reader.PublicResource(ctx, address, self.CompressedMaxByteCount)
		if unreached := importUnreached(err); unreached != nil {
			return nil, unreached
		}
		if err != nil || int64(len(data)) > self.CompressedMaxByteCount {
			if source.kind == "site" {
				return nil, ErrProgramImportSite
			}
			return nil, ErrProgramImportTree
		}
		result.commit = fmt.Sprintf("%x", sha256.Sum256(data))
		if pin != "" && pin != result.commit {
			return nil, ErrProgramImportChanged
		}
		if source.kind == "archive" {
			result.tree, err = self.readImportTree(data, "")
		} else {
			result.tree, err = self.readImportIndex(ctx, reader, address, data, result)
		}
		if err != nil {
			return nil, err
		}
	default:
		return nil, ErrProgramImportTree
	}
	result.digest, err = result.tree.digest()
	if err != nil {
		return nil, err
	}
	return result, nil
}

var (
	// The host shows this repository to no reader without a sign-in. A host answers the same for one that isn't there.
	ErrProgramImportPrivate = errors.New("Only public repos for now")
	// A site needs a nonempty digest-bearing index.
	ErrProgramImportSite = errors.New("No skills found at this address.")
	// A previously reviewed source is no longer the same pinned pack.
	ErrProgramImportChanged = errors.New("The files at this commit changed since you reviewed them.")
	// A shared reference never substitutes the current head for what the sender chose.
	ErrProgramImportShared = errors.New("The files at this commit don't match what was shared.")
	// The model asked for is a plan's, one on a device, or one that the person's rules, their network's or this release leave out.
	ErrProgramImportModel = errors.New("This model can't be used here. Choose one that has a price, not a plan's or one on your device.")
	// The person said no to an import or an update, so the enclave was never asked for.
	ErrProgramImportDeclined = errors.New("This import was declined, so nothing was imported.")
)

// Public site entries all use the same path and name checks as a checkout.
type importIndex struct {
	Skills []struct {
		Name   string `json:"name"`
		Url    string `json:"url"`
		Sha256 string `json:"sha256"`
	} `json:"skills"`
}

// Pins the index and checks each referenced skill before it contributes to the tree.
// The limits apply to the entire site, not independently to every request. The hosts read and the skills the site names
// otherwise than their own files do are kept on checkout.
func (self *ProgramSettings) readImportIndex(ctx context.Context, reader ProgramImportReader, address string, data []byte, checkout *importCheckout) (importTree, error) {
	base, err := url.Parse(address)
	var index importIndex
	if err != nil {
		return nil, ErrProgramImportSite
	}
	canonical, err := CanonicalJson(data)
	if err != nil || json.Unmarshal(canonical, &index) != nil || len(index.Skills) == 0 || len(index.Skills) > self.EntryMaxCount {
		return nil, ErrProgramImportSite
	}
	output := &importTreeReader{tree: importTree{}, seen: map[string]importPath{}, settings: self, remaining: self.ExpandedMaxByteCount}
	limit := self.CompressedMaxByteCount - int64(len(data))
	names := map[string]bool{}
	for _, entry := range index.Skills {
		expected, ok := agentxSha256(entry.Sha256)
		if !ok || strings.ToLower(entry.Sha256) != entry.Sha256 || !importSkillName(entry.Name) || names[entry.Name] || entry.Url == "" || limit <= 0 {
			return nil, ErrProgramImportSite
		}
		names[entry.Name] = true
		target, err := base.Parse(entry.Url)
		if err != nil {
			return nil, ErrProgramImportSite
		}
		if _, err := importSourceUrl(target.String()); err != nil {
			return nil, ErrProgramImportSite
		}
		if _, ok := checkout.hosts[target.Host]; !ok {
			checkout.hosts[target.Host] = "indexed skill"
		}
		payload, err := reader.PublicResource(ctx, target.String(), limit)
		if unreached := importUnreached(err); unreached != nil {
			return nil, unreached
		}
		limit -= int64(len(payload))
		if err != nil || limit < 0 || sha256.Sum256(payload) != expected {
			return nil, fmt.Errorf("%w: %s", ErrProgramImportTree, entry.Name)
		}
		tree := importTree{"SKILL.md": {data: payload}}
		if strings.HasSuffix(target.Path, ".skill") {
			settings := *self
			settings.ExpandedMaxByteCount = output.remaining
			settings.EntryMaxCount -= output.entries
			tree, err = settings.readImportTree(payload, "")
			if err != nil {
				return nil, err
			}
		}
		name, err := importDeclaredSkill(tree["SKILL.md"].data)
		if err != nil && !errors.Is(err, errImportSkillName) {
			return nil, ErrProgramImportTree
		}
		if err == nil && name != entry.Name {
			checkout.refused["skills/"+entry.Name+"/SKILL.md"] = "Refused: the site lists this skill as " + entry.Name + ", and its own file names it " + name + "."
		}
		for file, contents := range tree {
			if file != "SKILL.md" && strings.EqualFold(path.Base(file), "SKILL.md") {
				return nil, ErrProgramImportTree
			}
			if err := output.add("skills/"+entry.Name+"/"+file, false, contents.executable, int64(len(contents.data)), bytes.NewReader(contents.data)); err != nil {
				return nil, err
			}
		}
	}
	return output.tree, nil
}
