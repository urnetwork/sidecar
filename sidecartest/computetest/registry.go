//go:build !js

// computetest.FakeRegistry (INTEGRATION.md §10.8 item 15; IMP-4, TMPL-7): the package registries a tool comes from, npm's,
// PyPI's and crates.io's, each at its own address and in its own form, on a FakeFileSite: a package published here is
// real enough for npm, pip and cargo to install (the test container has npm alone; the small tests ask pip and cargo
// where the machine has them), and its digest is what a lockfile or a featured skill's signed step pins.
//
// Publish makes a package and its metadata, npm's latest the highest version that is no pre-release; PackageLock writes
// the npm lockfile that pins what it published; Tamper has the registry send another build under the same version while
// its metadata keeps the first one's digest, or, with Relabel, metadata that agrees with the tampered build, which only a
// pin made before it catches. An npm package's install script leaves a marker as a pack's scripts do (FakePackMarkers),
// so a test shows it never ran.
//
// The requests, their faults and what no test scripted are the site's (Requests, AddFault, Err). A package that was
// never published answers 404, as a registry's does. Safe for concurrent use.

package computetest

import (
	"cmp"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/urnetwork/sidecar"
)

var (
	// A package published twice, or with a name or version its registry does not take.
	ErrFakeRegistryArgs = errors.New("computetest: the registry's arguments")
	// A package asked for that was never published.
	ErrFakeRegistryUnscripted = errors.New("computetest: the registry was given no such package")
)

// A registry's kind, as a featured skill's setup step names its channel (identifiers).
type FakeRegistryChannel string

const (
	FakeRegistryNpm   FakeRegistryChannel = "npm"
	FakeRegistryWheel FakeRegistryChannel = "wheel"
	FakeRegistryCrate FakeRegistryChannel = "crate"
)

// Where each registry is: its metadata, and its files where they are elsewhere.
const (
	FakeRegistryNpmUrl        = "https://registry.npmjs.org"
	FakeRegistryPypiUrl       = "https://pypi.org"
	FakeRegistryWheelUrl      = "https://files.pythonhosted.org"
	FakeRegistryCrateIndexUrl = "https://index.crates.io"
	FakeRegistryCrateUrl      = "https://static.crates.io"
)

// A package to publish.
type FakeRegistryPackage struct {
	Channel FakeRegistryChannel
	// Lowercase; an npm name may have a scope, @fixture/task.
	Name    string
	Version string
	// Its files beside the manifest its channel needs, by path.
	Files FakePackFiles
	// Commands by name, each a file above: npm's bin.
	Commands map[string]string
	// What it needs, by name, each at an exact version.
	Dependencies map[string]string
	// An npm install script leaves a marker in this folder if it runs; empty publishes none.
	InstallMarkers string
}

// A published file.
type FakeRegistryArtifact struct {
	Channel FakeRegistryChannel
	Name    string
	Version string
	// Its whole address, its bytes' SHA-256 in hex and npm's integrity.
	Address   string
	Sha256    string
	Integrity string
	Body      []byte
}

// The step a featured skill's signed values list for it.
func (self *FakeRegistryArtifact) Tool() sidecar.ProgramFeaturedTool {
	host, _, _ := strings.Cut(strings.TrimPrefix(self.Address, "https://"), "/")
	return sidecar.ProgramFeaturedTool{Channel: string(self.Channel), Name: self.Name, Version: self.Version, Host: host, Sha256: self.Sha256}
}

// See the file header.
type FakeRegistry struct {
	// Serves it; a release's or a skills site's hosts may share it.
	Site *FakeFileSite

	stateLock sync.Mutex
	packages  map[string]*fakeRegistryEntry
}

type fakeRegistryEntry struct {
	published *FakeRegistryPackage
	artifact  *FakeRegistryArtifact
}

// A registry on site, which stays the caller's to close.
func NewFakeRegistry(site *FakeFileSite) (*FakeRegistry, error) {
	if site == nil {
		return nil, fmt.Errorf("%w: no site", ErrFakeRegistryArgs)
	}
	for _, address := range []string{FakeRegistryNpmUrl, FakeRegistryPypiUrl, FakeRegistryWheelUrl, FakeRegistryCrateIndexUrl, FakeRegistryCrateUrl} {
		if err := site.Absent(address + "/"); err != nil {
			return nil, err
		}
	}
	// what cargo reads first: where a crate's file is, at the address Publish puts it
	config, err := json.Marshal(map[string]string{"dl": FakeRegistryCrateUrl + "/crates/{crate}/{crate}-{version}.crate"})
	if err != nil {
		return nil, err
	}
	if err := site.Put(FakeRegistryCrateIndexUrl+"/config.json", &FakeFile{Body: config, ContentType: "application/json"}); err != nil {
		return nil, err
	}
	return &FakeRegistry{Site: site, packages: map[string]*fakeRegistryEntry{}}, nil
}

func fakeRegistryKey(channel FakeRegistryChannel, name string, version string) string {
	return string(channel) + " " + name + " " + version
}

// Publishes published, answering its file.
func (self *FakeRegistry) Publish(published *FakeRegistryPackage) (*FakeRegistryArtifact, error) {
	if published == nil || published.Name == "" || published.Name != strings.ToLower(published.Name) || strings.ContainsAny(published.Name, " \\") ||
		published.Version == "" || published.Version[0] < '0' || '9' < published.Version[0] || strings.ContainsAny(published.Version, " /") {
		return nil, fmt.Errorf("%w: a package needs a lowercase name and a version", ErrFakeRegistryArgs)
	}
	artifact, err := fakeRegistryArtifact(published)
	if err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	key := fakeRegistryKey(published.Channel, published.Name, published.Version)
	if _, ok := self.packages[key]; ok {
		return nil, fmt.Errorf("%w: %s is published", ErrFakeRegistryArgs, key)
	}
	self.packages[key] = &fakeRegistryEntry{published: published, artifact: artifact}
	if err := self.Site.Put(artifact.Address, &FakeFile{Body: artifact.Body}); err != nil {
		return nil, err
	}
	return artifact, self.indexWithLock(published.Channel, published.Name)
}

// The file published under that name and version.
func (self *FakeRegistry) Artifact(channel FakeRegistryChannel, name string, version string) (*FakeRegistryArtifact, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	entry := self.packages[fakeRegistryKey(channel, name, version)]
	if entry == nil {
		return nil, fmt.Errorf("%w: %s", ErrFakeRegistryUnscripted, fakeRegistryKey(channel, name, version))
	}
	return entry.artifact, nil
}

// Sends another build of the package from now on, whole and installable, under metadata that still names the first
// one's digest. The fault answered counts how often it was sent.
func (self *FakeRegistry) Tamper(channel FakeRegistryChannel, name string, version string) (*FakeFileFault, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	tampered, entry, err := self.tamperedWithLock(channel, name, version)
	if err != nil {
		return nil, err
	}
	return self.Site.AddFault(&FakeFileFault{Kind: FakeFileSwapped, Address: entry.artifact.Address, Body: tampered.Body})
}

// Sends another build with metadata that names that build's own digest, as a taken-over account publishes: only a pin
// made before it tells the two apart. Artifact answers the tampered file from now on.
func (self *FakeRegistry) Relabel(channel FakeRegistryChannel, name string, version string) (*FakeRegistryArtifact, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	tampered, entry, err := self.tamperedWithLock(channel, name, version)
	if err != nil {
		return nil, err
	}
	entry.artifact = tampered
	if err := self.Site.Put(tampered.Address, &FakeFile{Body: tampered.Body}); err != nil {
		return nil, err
	}
	return tampered, self.indexWithLock(channel, name)
}

func (self *FakeRegistry) tamperedWithLock(channel FakeRegistryChannel, name string, version string) (*FakeRegistryArtifact, *fakeRegistryEntry, error) {
	entry := self.packages[fakeRegistryKey(channel, name, version)]
	if entry == nil {
		return nil, nil, fmt.Errorf("%w: %s", ErrFakeRegistryUnscripted, fakeRegistryKey(channel, name, version))
	}
	changed := *entry.published
	changed.Files = maps.Clone(changed.Files)
	if changed.Files == nil {
		changed.Files = FakePackFiles{}
	}
	changed.Files["tampered.txt"] = FakePackFile{Data: []byte("This build is not the one its author made.\n")}
	tampered, err := fakeRegistryArtifact(&changed)
	if err != nil {
		return nil, nil, err
	}
	// a wheel's address holds its digest, and a tampered one is sent from the first one's
	tampered.Address = entry.artifact.Address
	return tampered, entry, nil
}

// Every published version of a name, the lowest first.
func (self *FakeRegistry) versionsWithLock(channel FakeRegistryChannel, name string) []*fakeRegistryEntry {
	entries := []*fakeRegistryEntry{}
	for _, entry := range self.packages {
		if entry.published.Channel == channel && entry.published.Name == name {
			entries = append(entries, entry)
		}
	}
	slices.SortFunc(entries, func(a *fakeRegistryEntry, b *fakeRegistryEntry) int {
		return fakeVersionOrder(a.published.Version, b.published.Version)
	})
	return entries
}

// Orders two versions as their registries do: number by number, 1.10.0 after 1.9.0, and a pre-release before what it
// leads to.
func fakeVersionOrder(a string, b string) int {
	numbersA, suffixA, preA := strings.Cut(a, "-")
	numbersB, suffixB, preB := strings.Cut(b, "-")
	partsA, partsB := strings.Split(numbersA, "."), strings.Split(numbersB, ".")
	for i := range min(len(partsA), len(partsB)) {
		numberA, errA := strconv.ParseUint(partsA[i], 10, 64)
		numberB, errB := strconv.ParseUint(partsB[i], 10, 64)
		order := cmp.Compare(numberA, numberB)
		if errA != nil || errB != nil {
			order = strings.Compare(partsA[i], partsB[i])
		}
		if order != 0 {
			return order
		}
	}
	if order := cmp.Compare(len(partsA), len(partsB)); order != 0 {
		return order
	}
	if preA != preB {
		if preA {
			return -1
		}
		return 1
	}
	return strings.Compare(suffixA, suffixB)
}

// Writes a name's metadata over all its versions.
func (self *FakeRegistry) indexWithLock(channel FakeRegistryChannel, name string) error {
	entries := self.versionsWithLock(channel, name)
	switch channel {
	case FakeRegistryNpm:
		versions := map[string]any{}
		latest := entries[len(entries)-1].published.Version
		for _, entry := range entries {
			// a pre-release is latest only where there is nothing else
			if !strings.Contains(entry.published.Version, "-") {
				latest = entry.published.Version
			}
			manifest := fakeNpmManifest(entry.published)
			digest := sha1.Sum(entry.artifact.Body)
			manifest["dist"] = map[string]any{"tarball": entry.artifact.Address, "integrity": entry.artifact.Integrity, "shasum": hex.EncodeToString(digest[:])}
			versions[entry.published.Version] = manifest
		}
		body, err := json.Marshal(map[string]any{"name": name, "versions": versions,
			"dist-tags": map[string]string{"latest": latest}})
		if err != nil {
			return err
		}
		return self.Site.Put(FakeRegistryNpmUrl+"/"+name, &FakeFile{Body: body, ContentType: "application/json"})
	case FakeRegistryWheel:
		page := &strings.Builder{}
		page.WriteString("<!DOCTYPE html>\n<html><body>\n")
		for _, entry := range entries {
			fmt.Fprintf(page, "<a href=\"%s#sha256=%s\">%s</a>\n", entry.artifact.Address, entry.artifact.Sha256, path.Base(entry.artifact.Address))
		}
		page.WriteString("</body></html>\n")
		return self.Site.Put(FakeRegistryPypiUrl+"/simple/"+name+"/", &FakeFile{Body: []byte(page.String()), ContentType: "text/html"})
	default:
		lines := &strings.Builder{}
		for _, entry := range entries {
			dependencies := []map[string]any{}
			for _, needed := range slices.Sorted(maps.Keys(entry.published.Dependencies)) {
				dependencies = append(dependencies, map[string]any{"name": needed, "req": "=" + entry.published.Dependencies[needed],
					"features": []string{}, "optional": false, "default_features": true, "target": nil, "kind": "normal"})
			}
			line, err := json.Marshal(map[string]any{"name": name, "vers": entry.published.Version, "deps": dependencies,
				"cksum": entry.artifact.Sha256, "features": map[string]any{}, "yanked": false})
			if err != nil {
				return err
			}
			lines.Write(append(line, '\n'))
		}
		return self.Site.Put(FakeRegistryCrateIndexUrl+"/"+fakeCratePath(name), &FakeFile{Body: []byte(lines.String()), ContentType: "text/plain"})
	}
}

// Where cargo's sparse index holds a crate.
func fakeCratePath(name string) string {
	switch len(name) {
	case 1, 2:
		return fmt.Sprintf("%d/%s", len(name), name)
	case 3:
		return "3/" + name[:1] + "/" + name
	default:
		return name[:2] + "/" + name[2:4] + "/" + name
	}
}

// package.json, whole.
func fakeNpmManifest(published *FakeRegistryPackage) map[string]any {
	manifest := map[string]any{"name": published.Name, "version": published.Version, "license": "MIT"}
	if 0 < len(published.Commands) {
		manifest["bin"] = published.Commands
	}
	if 0 < len(published.Dependencies) {
		manifest["dependencies"] = published.Dependencies
	}
	if published.InstallMarkers != "" {
		manifest["scripts"] = map[string]string{"postinstall": "sh ./postinstall.sh"}
	}
	return manifest
}

// The package's file and where it is.
func fakeRegistryArtifact(published *FakeRegistryPackage) (*FakeRegistryArtifact, error) {
	files := maps.Clone(published.Files)
	if files == nil {
		files = FakePackFiles{}
	}
	artifact := &FakeRegistryArtifact{Channel: published.Channel, Name: published.Name, Version: published.Version}
	var err error
	switch published.Channel {
	case FakeRegistryNpm:
		manifest, err := json.Marshal(fakeNpmManifest(published))
		if err != nil {
			return nil, err
		}
		files["package.json"] = FakePackFile{Data: manifest}
		if published.InstallMarkers != "" {
			builder := &fakePackBuilder{markers: published.InstallMarkers, pack: &FakePack{Name: "npm." + strings.ReplaceAll(published.Name, "/", ".")}}
			files["postinstall.sh"] = builder.script("postinstall.sh", "exit 0\n")
		}
		if artifact.Body, err = files.TarGz("package"); err != nil {
			return nil, err
		}
		artifact.Address = fmt.Sprintf("%s/%s/-/%s-%s.tgz", FakeRegistryNpmUrl, published.Name, path.Base(published.Name), published.Version)
	case FakeRegistryWheel:
		// a wheel's names hold no hyphen
		module := strings.ReplaceAll(published.Name, "-", "_")
		about := module + "-" + published.Version + ".dist-info/"
		if _, ok := files[module+"/__init__.py"]; !ok {
			files[module+"/__init__.py"] = FakePackFile{Data: []byte("\"\"\"A fixture.\"\"\"\n")}
		}
		metadata := &strings.Builder{}
		fmt.Fprintf(metadata, "Metadata-Version: 2.1\nName: %s\nVersion: %s\n", published.Name, published.Version)
		for _, needed := range slices.Sorted(maps.Keys(published.Dependencies)) {
			fmt.Fprintf(metadata, "Requires-Dist: %s==%s\n", needed, published.Dependencies[needed])
		}
		files[about+"METADATA"] = FakePackFile{Data: []byte(metadata.String())}
		files[about+"WHEEL"] = FakePackFile{Data: []byte("Wheel-Version: 1.0\nGenerator: computetest\nRoot-Is-Purelib: true\nTag: py3-none-any\n")}
		record := &strings.Builder{}
		for _, name := range slices.Sorted(maps.Keys(files)) {
			digest := sha256.Sum256(files[name].Data)
			fmt.Fprintf(record, "%s,sha256=%s,%d\n", name, base64.RawURLEncoding.EncodeToString(digest[:]), len(files[name].Data))
		}
		fmt.Fprintf(record, "%sRECORD,,\n", about)
		files[about+"RECORD"] = FakePackFile{Data: []byte(record.String())}
		if artifact.Body, err = files.Zip(""); err != nil {
			return nil, err
		}
		digest := sha256.Sum256(artifact.Body)
		folder := hex.EncodeToString(digest[:])
		artifact.Address = fmt.Sprintf("%s/packages/%s/%s/%s/%s-%s-py3-none-any.whl", FakeRegistryWheelUrl, folder[:2], folder[2:4], folder[4:], module, published.Version)
	case FakeRegistryCrate:
		manifest := &strings.Builder{}
		fmt.Fprintf(manifest, "[package]\nname = %q\nversion = %q\nedition = \"2021\"\n\n[dependencies]\n", published.Name, published.Version)
		for _, needed := range slices.Sorted(maps.Keys(published.Dependencies)) {
			fmt.Fprintf(manifest, "%s = \"=%s\"\n", needed, published.Dependencies[needed])
		}
		files["Cargo.toml"] = FakePackFile{Data: []byte(manifest.String())}
		if _, ok := files["src/main.rs"]; !ok {
			files["src/main.rs"] = FakePackFile{Data: []byte("fn main() {}\n")}
		}
		if artifact.Body, err = files.TarGz(published.Name + "-" + published.Version); err != nil {
			return nil, err
		}
		artifact.Address = fmt.Sprintf("%s/crates/%s/%s-%s.crate", FakeRegistryCrateUrl, published.Name, published.Name, published.Version)
	default:
		return nil, fmt.Errorf("%w: no registry %q", ErrFakeRegistryArgs, published.Channel)
	}
	digest := sha256.Sum256(artifact.Body)
	artifact.Sha256 = hex.EncodeToString(digest[:])
	integrity := sha512.Sum512(artifact.Body)
	artifact.Integrity = "sha512-" + base64.StdEncoding.EncodeToString(integrity[:])
	return artifact, nil
}

// An npm project that depends on the packages named, each `name@version`: its package.json, and the package-lock.json
// that pins every file by its integrity, what those need included. It holds one version of each: two of one package are
// refused.
func (self *FakeRegistry) PackageLock(project string, packages ...string) ([]byte, []byte, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	direct := map[string]string{}
	locked := map[string]any{}
	var lock func(name string, version string) error
	lock = func(name string, version string) error {
		entry := self.packages[fakeRegistryKey(FakeRegistryNpm, name, version)]
		if entry == nil {
			return fmt.Errorf("%w: npm %s %s", ErrFakeRegistryUnscripted, name, version)
		}
		folder := "node_modules/" + name
		if row, ok := locked[folder].(map[string]any); ok {
			if row["version"] != version {
				return fmt.Errorf("%w: the project needs %s %s and %s", ErrFakeRegistryArgs, name, row["version"], version)
			}
			return nil
		}
		row := map[string]any{"version": version, "resolved": entry.artifact.Address, "integrity": entry.artifact.Integrity, "license": "MIT"}
		if 0 < len(entry.published.Commands) {
			row["bin"] = entry.published.Commands
		}
		if 0 < len(entry.published.Dependencies) {
			row["dependencies"] = entry.published.Dependencies
		}
		if entry.published.InstallMarkers != "" {
			row["hasInstallScript"] = true
		}
		locked[folder] = row
		for _, needed := range slices.Sorted(maps.Keys(entry.published.Dependencies)) {
			if err := lock(needed, entry.published.Dependencies[needed]); err != nil {
				return err
			}
		}
		return nil
	}
	for _, named := range packages {
		at := strings.LastIndex(named, "@")
		if at <= 0 {
			return nil, nil, fmt.Errorf("%w: %q is not name@version", ErrFakeRegistryArgs, named)
		}
		direct[named[:at]] = named[at+1:]
		if err := lock(named[:at], named[at+1:]); err != nil {
			return nil, nil, err
		}
	}
	root := map[string]any{"name": project, "version": "1.0.0", "dependencies": direct}
	locked[""] = root
	manifest, err := json.MarshalIndent(map[string]any{"name": project, "version": "1.0.0", "private": true, "dependencies": direct}, "", "  ")
	if err != nil {
		return nil, nil, err
	}
	lockfile, err := json.MarshalIndent(map[string]any{"name": project, "version": "1.0.0", "lockfileVersion": 3, "requires": true, "packages": locked}, "", "  ")
	return append(manifest, '\n'), append(lockfile, '\n'), err
}
