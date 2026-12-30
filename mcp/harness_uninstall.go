//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

package mcp

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sync"

	"github.com/urnetwork/sidecar"
)

const codexInstallOwnershipName = "codex.install"

var harnessInstallWriteLock sync.Mutex

// The local ownership record is separate from the config seal and never used by the config check.
type harnessInstallOwnership struct {
	Registration string                 `json:"registration,omitempty"`
	Domain       harnessOwnershipDomain `json:"domain,omitempty"`
	digest       [sha256.Size]byte
	Version      int                           `json:"version"`
	Seal         [sha256.Size]byte             `json:"seal_sha256"`
	Config       map[string]harnessConfigOwner `json:"config"`
	Skills       map[string]harnessSkillOwner  `json:"skills"`
	// The ordinary inventory, independent of the daemon's config hash. Empty on historical records.
	Inventory    string                   `json:"inventory_sha256,omitempty"`
	Installing   *harnessPendingInstall   `json:"installing,omitempty"`
	Uninstalling *harnessPendingUninstall `json:"uninstalling,omitempty"`
}

type harnessConfigOwner struct {
	Created bool               `json:"created"`
	Before  [sha256.Size]byte  `json:"before_sha256"`
	After   [sha256.Size]byte  `json:"after_sha256"`
	Edits   []harnessOwnedEdit `json:"edits,omitempty"`
}

type harnessOwnedEdit struct {
	Start int    `json:"start"`
	Space string `json:"space,omitempty"`
	Added string `json:"added"`
}

// A joining installer can witness an existing generated skill from a
// committed peer. Keep that proof inside its own record before publication.
// The other install may retire all its metadata before this one leaves.
type harnessSkillOrigin struct {
	Harness string            `json:"harness"`
	Record  [sha256.Size]byte `json:"record_sha256"`
}

type harnessFileIdentity struct {
	Device        uint64 `json:"device"`
	Inode         uint64 `json:"inode"`
	BirthUnixNano int64  `json:"birth_unix_nano,omitempty"`
}

type harnessSkillOwner struct {
	// Ordinary installs cannot hold directory handles across restarts. Their
	// creation witnesses are distinct from pinned, registration-only proofs.
	LocalDirectory *harnessFileIdentity `json:"local_directory,omitempty"`
	Directory      *harnessFileIdentity `json:"directory,omitempty"`
	Shared         *harnessSkillOrigin  `json:"shared,omitempty"`
	Created        bool                 `json:"created"`
	CreatedDir     bool                 `json:"created_dir"`
	Written        [sha256.Size]byte    `json:"written_sha256"`
}

func (self *harnessInstallScope) directoryWitness(skill harnessSkillOwner) *harnessFileIdentity {
	if self != nil {
		return skill.Directory
	}
	if skill.Created && skill.CreatedDir {
		return skill.LocalDirectory
	}
	return nil
}

func (self *harnessInstallScope) generated(skill harnessSkillOwner) bool {
	return skill.Created || self != nil && skill.Shared != nil
}

type harnessOwnershipBuilder struct {
	recorded harnessInstallOwnership
	prior    *harnessInstallOwnership
	template *harnessTemplate
	home     string
}

func harnessInstallSealDigest(seal *HarnessSeal) ([sha256.Size]byte, error) {
	if seal == nil {
		return [sha256.Size]byte{}, nil
	}
	encoded, err := json.Marshal(seal)
	return sha256.Sum256(encoded), err
}

func (self *HarnessInstallPlan) harnessInstallOwnership(seal *HarnessSeal, prior *harnessInstallOwnership) *harnessOwnershipBuilder {
	builder := &harnessOwnershipBuilder{
		recorded: harnessInstallOwnership{
			Registration: self.scope.ownershipRegistration(),
			Domain:       harnessDomain(self.args.Harness),
			Version:      1,
			Config:       map[string]harnessConfigOwner{},
			Skills:       map[string]harnessSkillOwner{},
		},
		prior: prior,
		home:  self.args.Home,
	}
	if prior != nil {
		builder.template = harnessTemplateOfSeal(seal, self.args.Ingest)
		for path, skill := range prior.Skills {
			// Legacy records have no witnessed directory identity.
			if self.scope.directoryWitness(skill) == nil {
				skill.CreatedDir = false
			}
			builder.recorded.Skills[path] = skill
		}
	}
	return builder
}

func (self *harnessOwnershipBuilder) record(home *os.Root, file *HarnessFilePlan, template *harnessTemplate, ingest *sidecar.SidecarIngestSettings) bool {
	path, err := filepath.Rel(self.home, file.Path)
	if err != nil || !filepath.IsLocal(path) {
		return false
	}
	if _, skill := file.file.kind.(*harnessSkillFile); skill {
		owner := self.recorded.Skills[path]
		if file.Existed {
			if sha256.Sum256(file.Before) != owner.Written {
				owner.LocalDirectory = nil
				owner.CreatedDir = false
				owner.Directory = nil
				owner.Shared = nil
				owner.Created = false
			}
		} else {
			owner.Shared = nil
			owner.Created = true
			_, err := home.Lstat(filepath.Dir(path))
			owner.CreatedDir = owner.LocalDirectory != nil || errors.Is(err, os.ErrNotExist)
			if owner.CreatedDir {
				owner.Directory = nil
			}
		}
		owner.Written = sha256.Sum256(file.After)
		self.recorded.Skills[path] = owner
		return true
	}

	base := file.Before
	created := !file.Existed
	if self.prior != nil {
		owner, ok := self.prior.Config[path]
		if !ok || !file.Existed && !owner.Created {
			return false
		}
		if file.Existed {
			base, err = owner.undo(file.file, file.Before, self.template, ingest)
			if err != nil {
				return false
			}
		}
		// A present file with no remaining owned insertions can have been emptied or recreated by the person.
		created = owner.Created && (!file.Existed || !bytes.Equal(file.Before, base))
	}
	owner, ok := harnessRecordConfig(file.file, created, base, file.After, template, ingest)
	if !ok {
		return false
	}
	self.recorded.Config[path] = owner
	return true
}

func (self *harnessInstallOwnership) write(state *os.Root, ingest *sidecar.SidecarIngestSettings) error {
	path := filepath.Join(harnessSealDirectoryName, self.Domain.recordName())
	content, err := json.Marshal(self)
	if err != nil {
		return err
	}
	if int64(len(content)+1) > ingest.HarnessConfigByteCount {
		return harnessConfigError("install ownership at %s exceeds the byte limit", path)
	}
	if err := state.MkdirAll(harnessSealDirectoryName, 0o700); err != nil {
		return err
	}
	info, err := state.Lstat(harnessSealDirectoryName)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return harnessConfigError("harness install ownership needs a real seal directory")
	}
	harnessSyncDirectory(state, ".")
	return self.publish(state, append(content, '\n'), ingest)
}

func readOwnedInstallFile(root *os.Root, path string, ingest *sidecar.SidecarIngestSettings) ([]byte, os.FileInfo, error) {
	info, err := root.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > ingest.HarnessConfigByteCount {
		return nil, nil, harnessConfigError("%s is not a bounded regular file", path)
	}
	// Home files and config seals cannot alias another name. Record and
	// proof files in the private state root use trusted publication links.
	if scope := harnessScopeFor(pairedOwnershipHarness); scope != nil && (filepath.Clean(root.Name()) == scope.home ||
		filepath.Clean(root.Name()) == scope.state && filepath.Ext(path) == ".json") {
		if _, links, ok := scope.stat(info); !ok || links != 1 {
			return nil, nil, harnessConfigError("the private install needs a single-link file at %s", path)
		}
	}
	content, ok := readCheckedHarnessSkillFile(root, path, info, ingest.HarnessConfigByteCount)
	if !ok {
		return nil, nil, harnessConfigError("could not read %s as a stable file", path)
	}
	return content, info, nil
}

func readOwnedInstallMetadata(root *os.Root, name string, ingest *sidecar.SidecarIngestSettings, result any) error {
	path := filepath.Join(harnessSealDirectoryName, name)
	content, _, err := readOwnedInstallFile(root, path, ingest)
	if err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(content))
	decoder.DisallowUnknownFields()
	if decoder.Decode(result) != nil || decoder.Decode(new(any)) != io.EOF {
		return harnessConfigError("%s does not read", path)
	}
	return nil
}

func readOwnedInstallSeal(root *os.Root, harness string, ingest *sidecar.SidecarIngestSettings) (*HarnessSeal, error) {
	seal := &HarnessSeal{}
	if err := readOwnedInstallMetadata(root, harness+".json", ingest, seal); err != nil {
		return nil, err
	}
	if seal.Version != harnessSealVersion {
		return nil, harnessConfigError("harness install seal has version %d", seal.Version)
	}
	return seal, nil
}

func (self *harnessInstallOwnership) matches(seal *HarnessSeal) bool {
	digest, err := harnessInstallSealDigest(seal)
	return seal != nil && err == nil && self.Seal == digest
}

func (self *harnessInstallOwnership) sameInstall(other *harnessInstallOwnership) bool {
	return self.Registration == other.Registration && self.Domain == other.Domain && self.Version == other.Version && self.Seal == other.Seal && self.Inventory == other.Inventory &&
		reflect.DeepEqual(self.Config, other.Config) && reflect.DeepEqual(self.Skills, other.Skills)
}

// content without what ur wrote in it, and what other programs wrote there since kept.
func (self harnessConfigOwner) undo(file *harnessFile, content []byte, template *harnessTemplate, ingest *sidecar.SidecarIngestSettings) ([]byte, error) {
	rest, err := self.undoWhole(file, content, template, ingest)
	if err == nil {
		return rest, nil
	}
	end, followed := harnessTablesEnd(file, content, template, ingest)
	if !followed {
		return nil, err
	}
	// the recorded hashes are the whole file's, so the insertions are found by their own bytes
	before, headErr := harnessConfigOwner{Edits: self.Edits}.undoWhole(file, content[:end], template, ingest)
	if headErr != nil {
		return nil, err
	}
	return slices.Concat(before, content[end:]), nil
}

// An insertion may move when a harness edits neighboring settings. The reverse edit must still identify the
// same bytes, and running the original writer on the remainder must reproduce the file exactly.
func (self harnessConfigOwner) undoWhole(file *harnessFile, content []byte, template *harnessTemplate, ingest *sidecar.SidecarIngestSettings) ([]byte, error) {
	hash := sha256.Sum256(content)
	if hash == self.Before || len(self.Edits) == 0 {
		return content, nil
	}
	if len(self.Edits) > ingest.HarnessConfigEditCount {
		return nil, harnessConfigError("invalid harness install ownership edits")
	}
	rest := content
	for i := len(self.Edits) - 1; i >= 0; i-- {
		edit := self.Edits[i]
		at := edit.Start
		added := []byte(edit.Added)
		if pair := template.telemetry; pair != nil && pair.Token != "" {
			added = bytes.ReplaceAll(added, []byte(harnessTelemetryTokenShown), []byte(pair.Token))
		}
		if len(added) == 0 || len(bytes.Trim([]byte(edit.Space), " \t\r\n")) != 0 {
			return nil, harnessConfigError("invalid harness install ownership edits")
		}
		if hash != self.After {
			at = bytes.Index(rest, added)
			if at >= 0 && bytes.Contains(rest[at+1:], added) {
				return nil, harnessConfigError("harness install ownership matches multiple locations")
			}
		}
		if at < 0 || len(rest)-len(added) < at || !bytes.HasPrefix(rest[at:], added) {
			return nil, harnessConfigError("harness install ownership no longer matches this file")
		}
		rest = harnessApplyEdit(rest, &harnessEdit{start: at, end: at + len(added), text: edit.Space})
		if int64(len(rest)) > ingest.HarnessConfigByteCount {
			return nil, harnessConfigError("harness uninstall edit exceeds the byte limit")
		}
	}
	rendered, err := harnessApplyTemplate(file, rest, template, ingest)
	if err != nil || !bytes.Equal(rendered, content) || hash == self.After && sha256.Sum256(rest) != self.Before {
		return nil, harnessConfigError("harness install ownership no longer matches this file")
	}
	return rest, nil
}

// The whole uninstall's refusal of an install that holds the gateway, so `ur uninstall` can name the --gateway form
// that takes the gateway out first.
var ErrHarnessUninstallGateway = errors.New("whole uninstall of a harness gateway install is unavailable")

// A whole harness uninstall, scoped to the caller's home and instance state.
type HarnessUninstallArgs struct {
	Harness        string
	Instance       string
	Home           string
	StateDirectory string
	UrPath         string
	Ingest         *sidecar.SidecarIngestSettings
}

type HarnessUninstallPlan struct {
	scope *harnessInstallScope
	// Installed plain skills whose contents were edited and will be left in place.
	RetainedSkills []string
	SharedSkills   []string
	retiring       *harnessOwnershipProof
	args           HarnessUninstallArgs
	seal           *HarnessSeal
	ownership      *harnessInstallOwnership
	changes        []harnessUninstallChange
	emptySkills    map[string]harnessFileIdentity
}

type harnessUninstallChange struct {
	path   string
	before []byte
	after  []byte
	info   os.FileInfo
	remove bool
}

// PlanHarnessUninstall previews a whole user uninstall. A nil plan means that scope has no install.
func PlanHarnessUninstall(args *HarnessUninstallArgs) (*HarnessUninstallPlan, error) {
	if !harnessRecordsOwnership(args.Harness, args.Home, args.StateDirectory) {
		if _, known := harnessInstallAdapters[args.Harness]; !known {
			return nil, fmt.Errorf("%w: %q", ErrHarnessUnknown, args.Harness)
		}
		return nil, harnessConfigError("whole uninstall of %s is unavailable", args.Harness)
	}
	if !filepath.IsAbs(args.Home) || !filepath.IsAbs(args.StateDirectory) || !filepath.IsAbs(args.UrPath) || args.Ingest == nil {
		return nil, harnessConfigError("whole uninstall needs an absolute home, state directory and executable")
	}
	bound := harnessScopeFor(args.Harness)
	state, err := bound.open(filepath.Clean(args.StateDirectory))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer state.Close()
	// Freeze the caller's selected instance for both the preview and the write. A pending removal
	// keeps the full name even after the last seal has gone.
	scope := *args
	if bound != nil {
		ingest := *args.Ingest
		scope.Ingest = &ingest
	}
	if scope.Instance == "" {
		scope.Instance = sidecar.DefaultSidecarSettings().Instance
	}
	return planOwnedUninstall(&scope, state)
}

func planOwnedUninstall(args *HarnessUninstallArgs, state *os.Root) (*HarnessUninstallPlan, error) {
	return previewOwnedUninstall(args, state, nil)
}

// The whole removal previews the ordinary transaction against what the gateway restoration will leave.
func previewOwnedUninstall(args *HarnessUninstallArgs, state *os.Root, gateway *HarnessGatewayUninstallPlan) (*HarnessUninstallPlan, error) {
	if !harnessRecordsOwnership(args.Harness, args.Home, args.StateDirectory) {
		return nil, harnessConfigError("install ownership is unavailable for this scope")
	}
	bound := harnessScopeFor(args.Harness)
	if _, err := bound.peer(state, args.Harness, args.Instance, args.UrPath, args.Ingest); err != nil {
		return nil, err
	}
	domain := harnessDomain(args.Harness)
	ownership, err := domain.readOwnership(state, args.Ingest)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if ownership != nil && ownership.Installing == nil {
		if err := planCheckSkillInventory(state, args, ownership, false); err != nil {
			return nil, err
		}
	}
	if ownership != nil && ownership.Installing != nil {
		return nil, harnessConfigError("finish the pending harness install before uninstalling")
	}
	plan := &HarnessUninstallPlan{args: *args, ownership: ownership, scope: bound}
	seal, err := readOwnedInstallSeal(state, args.Harness, args.Ingest)
	if errors.Is(err, os.ErrNotExist) {
		if ownership == nil {
			proof, err := domain.readProof(state, args.Ingest)
			if errors.Is(err, os.ErrNotExist) {
				return nil, nil
			}
			if err != nil || proof != domain.retirementProof(proof.Current, args.Instance, args.Home, args.UrPath) {
				return nil, harnessConfigError("harness ownership proof remains without a matching retirement")
			}
			plan.retiring = &proof
			return plan, nil
		}
		if pending := ownership.Uninstalling; pending != nil && pending.Complete && pending.matches(args) {
			if err := plan.checkUninstallResult(state); err != nil {
				return nil, err
			}
			return plan, nil
		}
		return nil, harnessConfigError("harness install ownership remains without its seal")
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Join(args.StateDirectory, harnessSealDirectoryName, args.Harness+".json"), err)
	}
	instance := args.Instance
	if instance == sidecar.DefaultSidecarSettings().Instance {
		instance = ""
	}
	if seal.Instance != instance {
		return nil, harnessConfigError("harness install seal names another instance")
	}
	if seal.Harness != args.Harness || seal.ProjectDirectory != "" || seal.Home != filepath.Clean(args.Home) || seal.UrPath != args.UrPath {
		return nil, harnessConfigError("harness install seal names another scope or executable")
	}
	if gateway != nil && seal.Gateway != nil {
		seal = gateway.Seal
	}
	if seal.Gateway != nil {
		return nil, fmt.Errorf("%w: %w", ErrHarnessConfig, ErrHarnessUninstallGateway)
	}
	if ownership == nil {
		return nil, harnessUnownedError(seal, args.StateDirectory, "the record is missing")
	}
	if !ownership.matches(seal) {
		return nil, harnessUnownedError(seal, args.StateDirectory, "the record describes another install")
	}
	plan.seal = seal
	pending := ownership.Uninstalling
	if pending != nil {
		if !pending.matches(args) {
			return nil, harnessConfigError("pending harness uninstall names another scope or executable")
		}
		if pending.Complete {
			if err := plan.checkUninstallResult(state); err != nil {
				return nil, err
			}
			return plan, nil
		}
	}
	if err := harnessProjectConflict(state, args.Harness, seal.Home); err != nil {
		return nil, err
	}
	shared, err := ownedSharedSkills(state, args)
	if err != nil {
		return nil, err
	}
	adapter := harnessInstallAdapters[args.Harness]
	files, _, valid := harnessSealedConfigFiles(seal, adapter)
	if !valid || len(files) != len(seal.Files) {
		return nil, harnessConfigError("harness install seal has invalid configuration files")
	}
	home, err := bound.open(seal.Home)
	if err != nil {
		return nil, err
	}
	defer home.Close()
	template := harnessTemplateOfSeal(seal, args.Ingest)
	if len(ownership.Config) != len(files) {
		return nil, harnessConfigError("harness install ownership has invalid configuration files")
	}
	found := 0
	for _, file := range files {
		path, err := filepath.Rel(seal.Home, file.path)
		owner, ok := ownership.Config[path]
		if err != nil || !filepath.IsLocal(path) || !ok {
			return nil, harnessConfigError("harness install ownership has invalid configuration files")
		}
		if len(owner.Edits) == 0 {
			continue
		}
		snapshot, needed, err := pending.snapshot(home, path, args.Ingest, &found)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", file.path, err)
		}
		if !needed {
			continue
		}
		if gateway != nil {
			for _, restore := range gateway.Files {
				if restore.Path == file.path {
					snapshot.content = restore.After
				}
			}
		}
		after, err := owner.undo(file, snapshot.content, template, args.Ingest)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", file.path, err)
		}
		if bytes.Equal(snapshot.content, after) {
			// The person may have emptied a previously created file. Its current existence is theirs.
			if pending != nil {
				return nil, harnessConfigError("pending removal for %s cannot be reproduced", path)
			}
			continue
		}
		change := harnessUninstallChange{path: path, before: snapshot.content, after: after, info: snapshot.info, remove: owner.Created && len(after) == 0}
		if err := plan.addChange(change); err != nil {
			return nil, err
		}
	}
	directory := adapter.skillDirectory(seal.Home, "")
	skills := harnessUninstallSkillFiles(directory)
	for _, file := range skills {
		path, err := filepath.Rel(seal.Home, file.path)
		if err != nil || !filepath.IsLocal(path) {
			return nil, harnessConfigError("harness skill path is outside the install home")
		}
		if shared[file.path] {
			if pending != nil {
				if _, removing := pending.Files[path]; removing {
					return nil, harnessConfigError("pending harness uninstall now includes a shared skill %s", path)
				}
			}
			if _, installed := ownership.Skills[path]; installed {
				plan.SharedSkills = append(plan.SharedSkills, file.path)
			}
			continue
		}
		owner, ok := ownership.Skills[path]
		if !ok || !bound.generated(owner) {
			continue
		}
		snapshot, needed, err := pending.snapshot(home, path, args.Ingest, &found)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", file.path, err)
		}
		if !needed {
			continue
		}
		if identity := bound.directoryWitness(owner); identity != nil {
			same, err := bound.sameSkillDirectory(home, path, identity)
			if err != nil {
				return nil, err
			}
			if !same {
				if pending != nil {
					return nil, harnessConfigError("pending skill directory changed at %s", path)
				}
				plan.RetainedSkills = append(plan.RetainedSkills, file.path)
				continue
			}
		}
		if snapshot.state.Digest != owner.Written {
			if pending != nil {
				return nil, harnessConfigError("pending removal for %s cannot be reproduced", path)
			}
			plan.RetainedSkills = append(plan.RetainedSkills, file.path)
			continue
		}
		change := harnessUninstallChange{path: path, before: snapshot.content, info: snapshot.info, remove: true}
		if err := plan.addChange(change); err != nil {
			return nil, err
		}
	}
	if pending != nil && found != len(pending.Files) {
		return nil, harnessConfigError("pending harness uninstall lists files outside its owned scope")
	}
	if err := plan.previewEmptySkills(home, shared, skills); err != nil {
		return nil, err
	}
	return plan, nil
}

func (self *harnessPendingUninstall) matches(args *HarnessUninstallArgs) bool {
	return self.Instance == args.Instance && self.Home == filepath.Clean(args.Home) && self.UrPath == args.UrPath
}

// During recovery only paths in the recorded transaction can be changed.
func (self *harnessPendingUninstall) snapshot(home *os.Root, path string, ingest *sidecar.SidecarIngestSettings, found *int) (ownedFileSnapshot, bool, error) {
	var transition ownedFileTransition
	if self != nil {
		row, ok := self.Files[path]
		if !ok {
			return ownedFileSnapshot{}, false, nil
		}
		*found += 1
		transition = row
		if !transition.Before.Present || transition.Before == transition.After {
			return ownedFileSnapshot{}, false, harnessConfigError("invalid pending harness uninstall file %s", path)
		}
	}
	snapshot, err := ownedSnapshot(home, path, ingest)
	if err != nil {
		return ownedFileSnapshot{}, false, err
	}
	if self != nil {
		if snapshot.state == transition.After {
			return snapshot, false, nil
		}
		if snapshot.state != transition.Before {
			return ownedFileSnapshot{}, false, harnessConfigError("%s changed during the pending harness uninstall", path)
		}
	}
	return snapshot, snapshot.state.Present, nil
}

func (self *HarnessUninstallPlan) addChange(change harnessUninstallChange) error {
	if pending := self.ownership.Uninstalling; pending != nil &&
		ownedStateOf(change.after, !change.remove) != pending.Files[change.path].After {
		return harnessConfigError("pending removal for %s cannot be reproduced", change.path)
	}
	self.changes = append(self.changes, change)
	return nil
}

func (self *HarnessUninstallPlan) Diff() string {
	var diff bytes.Buffer
	for _, change := range self.changes {
		path := filepath.ToSlash(filepath.Join(self.args.Home, change.path))
		after := "b" + path
		if change.remove {
			after = "/dev/null"
		}
		diff.WriteString(harnessUnifiedDiff("a"+path, after, change.before, change.after, self.args.Ingest.HarnessDiffContextLineCount))
	}
	var empty []string
	for path := range self.emptySkills {
		empty = append(empty, filepath.Join(self.args.Home, filepath.Dir(path)))
	}
	slices.Sort(empty)
	for _, dir := range empty {
		fmt.Fprintf(&diff, "remove empty skill directory %q\n", dir)
	}
	return diff.String()
}

// Write rechecks the preview, records the intended edits, and removes the seal after the config and skills.
// Other processes that can rewrite the harness files must be quiescent during the file replacements.
func (self *HarnessUninstallPlan) Write() error {
	if !harnessRecordsOwnership(self.args.Harness, self.args.Home, self.args.StateDirectory) {
		return harnessConfigError("install ownership is unavailable for this scope")
	}
	harnessInstallWriteLock.Lock()
	defer harnessInstallWriteLock.Unlock()
	if self.scope != harnessScopeFor(self.args.Harness) || !self.scope.matches(self.args.Home, self.args.StateDirectory) {
		return harnessConfigError("install ownership is unavailable for this scope")
	}
	state, err := self.scope.open(filepath.Clean(self.args.StateDirectory))
	if err != nil {
		return err
	}
	defer state.Close()
	if self.scope == nil && self.ownership != nil && self.ownership.Inventory != "" {
		plan := HarnessInstallPlan{args: &HarnessInstallArgs{StateDirectory: self.args.StateDirectory}, skillRecord: &harnessSkillRecordPlan{path: uninstallSkillRecordPath(&self.args)}}
		lock, err := plan.lockSkillInstall()
		if err != nil {
			return err
		}
		defer lock.Close()
	}
	current, err := planOwnedUninstall(&self.args, state)
	if err != nil || current == nil {
		return err
	}
	if current.retiring != nil || self.retiring != nil {
		if !reflect.DeepEqual(current.retiring, self.retiring) {
			return harnessConfigError("harness retirement changed since the uninstall preview")
		}
		return harnessRemoveInstalledFile(state, filepath.Join(harnessSealDirectoryName, harnessDomain(self.args.Harness).proofName()))
	}
	if !current.ownership.sameInstall(self.ownership) {
		return harnessConfigError("harness install changed since the uninstall preview")
	}
	if !self.covers(current) {
		return harnessConfigError("harness files changed since the uninstall preview")
	}
	return current.resumeUninstall(state)
}

func (self *HarnessUninstallPlan) prepareUninstall(state *os.Root) error {
	if self.ownership.Uninstalling != nil {
		return self.ownership.commitProof(state, self.args.Ingest)
	}
	pending := &harnessPendingUninstall{
		EmptySkills: self.emptySkills,
		Instance:    self.args.Instance, Home: self.seal.Home, UrPath: self.seal.UrPath, Files: map[string]ownedFileTransition{},
	}
	for _, change := range self.changes {
		pending.Files[change.path] = ownedFileTransition{
			Before: ownedStateOf(change.before, true),
			After:  ownedStateOf(change.after, !change.remove),
		}
	}
	self.ownership.Uninstalling = pending
	return self.ownership.write(state, self.args.Ingest)
}

func (self *HarnessUninstallPlan) resumeUninstall(state *os.Root) error {
	if err := self.prepareUninstall(state); err != nil {
		return err
	}
	if !self.ownership.Uninstalling.Complete {
		if err := self.writeChanges(); err != nil {
			return err
		}
		if err := self.checkUninstallResult(state); err != nil {
			return err
		}
		self.ownership.Uninstalling.Complete = true
		if err := self.ownership.write(state, self.args.Ingest); err != nil {
			return err
		}
	}
	if err := self.checkUninstallResult(state); err != nil {
		return err
	}
	if err := self.removeEmptySkillDirectories(); err != nil {
		return err
	}
	seal, err := readOwnedInstallSeal(state, self.args.Harness, self.args.Ingest)
	if err == nil {
		if !self.ownership.matches(seal) {
			return harnessConfigError("harness seal changed during uninstall")
		}
		if err := harnessRemoveInstalledFile(state, filepath.Join(harnessSealDirectoryName, self.args.Harness+".json")); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := planCheckSkillInventory(state, &self.args, self.ownership, true); err != nil {
		return err
	}
	return self.ownership.retire(state, self.args.Ingest, self.args.Instance, self.args.Home, self.args.UrPath)
}

func (self *HarnessUninstallPlan) covers(current *HarnessUninstallPlan) bool {
	for path, identity := range current.emptySkills {
		if seen, ok := self.emptySkills[path]; !ok || seen != identity {
			return false
		}
	}
	for _, now := range current.changes {
		covered := false
		for _, seen := range self.changes {
			if now.path == seen.path && (!now.remove || seen.remove) {
				covered = true
				break
			}
		}
		if !covered {
			return false
		}
	}
	return true
}

func (self *HarnessUninstallPlan) writeChanges() error {
	home, err := self.scope.open(self.seal.Home)
	if err != nil {
		return err
	}
	defer home.Close()
	for _, change := range self.changes {
		now, info, err := readOwnedInstallFile(home, change.path, self.args.Ingest)
		if errors.Is(err, os.ErrNotExist) {
			return harnessConfigError("%s changed during the pending harness uninstall", change.path)
		}
		if err != nil {
			return err
		}
		if !os.SameFile(info, change.info) || !bytes.Equal(now, change.before) {
			return harnessConfigError("%s changed during the pending harness uninstall", change.path)
		}
		if change.remove {
			skill := self.ownership.Skills[change.path]
			if identity := self.scope.directoryWitness(skill); identity != nil {
				same, err := self.scope.sameSkillDirectory(home, change.path, identity)
				if err != nil || !same {
					return harnessConfigError("skill directory changed during uninstall at %s", change.path)
				}
			}
			if err := harnessRemoveInstalledFile(home, change.path); err != nil {
				return fmt.Errorf("%s: %w", change.path, err)
			}
		} else if err := harnessReplaceFile(home, change.path, change.after, info.Mode().Perm()); err != nil {
			return err
		}
	}
	return nil
}

func harnessRemoveInstalledFile(root *os.Root, path string) error {
	if err := root.Remove(path); err != nil {
		return err
	}
	harnessSyncDirectory(root, filepath.Dir(path))
	return nil
}
