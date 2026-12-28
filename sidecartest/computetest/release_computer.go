//go:build !js

// ur installed on a computer by each way people get it (INTEGRATION.md §10.8 item 16; UPD-1 to UPD-13, INST-14 to
// INST-27), as the person who reads its instructions does it. The computer is one of the package computer's: its
// programs, package managers, folders and sudo are real to ur, and none of it touches the machine.
//
//	script          curl -fsSL https://ur.io/app/install.sh | sh, over the site's script with the test pins in it
//	apt, dpkg       the .deb downloaded from the release and installed with sudo apt-get install, or dpkg -i alone
//	dnf, rpm        the .rpm, with sudo dnf install, or rpm -U where there is no dnf
//	pacman          the .pkg.tar.zst, with sudo pacman -U
//	npm             a folder a package manager of its own keeps: /usr/local/lib/node_modules/ur, linked from /usr/local/bin
//	homebrew        Linuxbrew's Cellar, linked from its bin
//	snap            /snap/ur/x1, started with $SNAP as snapd does
//	image           a cloud image's: a package's layout no package owns, with /etc/ur/image
//	copy            a binary the person put in ~/bin
//
// The first six run the real tools; the rest are laid out as their tool leaves them, since ur only has to name them and
// leave them alone.
//
// Safe for concurrent use.

package computetest

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net"
	"os"
	"path"
	"runtime"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar/sidecartest/computer"
)

var (
	// NewFakeReleaseComputer or Install was asked for something no computer does.
	ErrFakeReleaseComputer = errors.New("computetest: a computer with ur on it")
	// The install a person would run failed; the error holds what it printed.
	ErrFakeReleaseInstall = errors.New("computetest: installing ur failed")
)

// How ur came to a computer (identifiers).
type FakeInstallMethod string

const (
	FakeInstallByScript   FakeInstallMethod = "script"
	FakeInstallByApt      FakeInstallMethod = "apt"
	FakeInstallByDpkg     FakeInstallMethod = "dpkg"
	FakeInstallByDnf      FakeInstallMethod = "dnf"
	FakeInstallByRpm      FakeInstallMethod = "rpm"
	FakeInstallByPacman   FakeInstallMethod = "pacman"
	FakeInstallByNpm      FakeInstallMethod = "npm"
	FakeInstallByHomebrew FakeInstallMethod = "homebrew"
	FakeInstallBySnap     FakeInstallMethod = "snap"
	FakeInstallByImage    FakeInstallMethod = "image"
	FakeInstallByCopy     FakeInstallMethod = "copy"
)

// What a method needs of the computer and leaves on it.
type fakeInstallForm struct {
	family computer.Family
	// The package it downloads, and what installs it: the file's path follows.
	form    FakeReleaseForm
	command []string
	// The path people start ur by.
	ur string
}

var fakeInstallForms = map[FakeInstallMethod]*fakeInstallForm{
	FakeInstallByScript:   {family: computer.Debian, ur: "/usr/local/bin/ur"},
	FakeInstallByApt:      {family: computer.Debian, form: FakeReleaseDeb, command: []string{"sudo", "apt-get", "install", "-y"}, ur: "/usr/bin/ur"},
	FakeInstallByDpkg:     {family: computer.Dpkg, form: FakeReleaseDeb, command: []string{"sudo", "dpkg", "-i"}, ur: "/usr/bin/ur"},
	FakeInstallByDnf:      {family: computer.Fedora, form: FakeReleaseRpm, command: []string{"sudo", "dnf", "install", "-y"}, ur: "/usr/bin/ur"},
	FakeInstallByRpm:      {family: computer.Rpm, form: FakeReleaseRpm, command: []string{"sudo", "rpm", "-U"}, ur: "/usr/bin/ur"},
	FakeInstallByPacman:   {family: computer.Arch, form: FakeReleasePacman, command: []string{"sudo", "pacman", "-U", "--noconfirm"}, ur: "/usr/bin/ur"},
	FakeInstallByNpm:      {family: computer.Plain, ur: "/usr/local/bin/ur"},
	FakeInstallByHomebrew: {family: computer.Plain, ur: "/home/linuxbrew/.linuxbrew/bin/ur"},
	FakeInstallBySnap:     {family: computer.Plain, ur: "/snap/ur/x1/bin/ur"},
	FakeInstallByImage:    {family: computer.Debian, ur: "/usr/bin/ur"},
	FakeInstallByCopy:     {family: computer.Plain, ur: ""},
}

// Every method, sorted.
func FakeInstallMethods() []FakeInstallMethod {
	return slices.Sorted(maps.Keys(fakeInstallForms))
}

// What NewFakeReleaseComputer makes.
type FakeReleaseComputerArgs struct {
	// Where the computer finds ur.io and GitHub. Required.
	Site *FakeReleaseSite
	// The address of this machine Site listens on at port 443 (Site.Listen). Required: 127.0.0.1.
	Address string
	Method  FakeInstallMethod
	// The computer: its Directory is required. An empty Family takes the method's; Hosts and RootPem are Site's, beside
	// the test's own.
	Computer *computer.Args
}

// A computer, and how ur comes to it.
type FakeReleaseComputer struct {
	*computer.Computer
	Method FakeInstallMethod

	form *fakeInstallForm
	site *FakeReleaseSite
}

// Lays the computer out, with no ur yet.
func NewFakeReleaseComputer(args *FakeReleaseComputerArgs) (*FakeReleaseComputer, error) {
	if args == nil || args.Site == nil || args.Computer == nil || net.ParseIP(args.Address) == nil || fakeInstallForms[args.Method] == nil {
		return nil, fmt.Errorf("%w: a site, its address, a method and a computer's arguments are required", ErrFakeReleaseComputer)
	}
	form := *fakeInstallForms[args.Method]
	with := *args.Computer
	if with.Family == "" {
		with.Family = form.family
	}
	with.Hosts = maps.Clone(with.Hosts)
	if with.Hosts == nil {
		with.Hosts = map[string]string{}
	}
	for _, host := range args.Site.Hosts() {
		with.Hosts[host] = args.Address
	}
	with.RootPem = append(slices.Clone(args.Site.RootPem()), with.RootPem...)
	made, err := computer.New(&with)
	if err != nil {
		return nil, err
	}
	if args.Method == FakeInstallByCopy {
		form.ur = made.Home() + "/bin/ur"
	}
	return &FakeReleaseComputer{Computer: made, Method: args.Method, form: &form, site: args.Site}, nil
}

// Installs a release promoted on the site the way the method's person does, and answers what the last step printed. A
// script install takes whatever release is marked Latest. An install that fails is ErrFakeReleaseInstall, with its result.
func (self *FakeReleaseComputer) Install(ctx context.Context, release *FakeRelease) (*computer.Result, error) {
	if release == nil {
		return nil, fmt.Errorf("%w: no release to install", ErrFakeReleaseComputer)
	}
	if self.Method == FakeInstallByScript {
		return self.step(ctx, "/bin/sh", "-c", "curl -fsSL "+FakeReleaseScriptUrl+"/install.sh | sh")
	}
	if self.form.command != nil {
		name := FakeReleaseArtifactName(release.Version, self.form.form, "linux", runtime.GOARCH)
		if result, err := self.step(ctx, "curl", "-fsSLO", FakeReleaseArtifactUrl+"/v"+release.Version+"/"+name); err != nil {
			return result, err
		}
		return self.step(ctx, append(slices.Clone(self.form.command), "./"+name)...)
	}
	return &computer.Result{}, self.put(release)
}

func (self *FakeReleaseComputer) step(ctx context.Context, argv ...string) (*computer.Result, error) {
	result, err := self.Run(ctx, &computer.Command{Argv: argv})
	if err == nil && result.Exit != 0 {
		err = fmt.Errorf("%w: %s: exit %d\n%s\n%s", ErrFakeReleaseInstall, strings.Join(argv, " "), result.Exit, result.Stdout, result.Stderr)
	}
	return result, err
}

// Lays out a method whose tool is not on this machine, from the release's own archive.
func (self *FakeReleaseComputer) put(release *FakeRelease) error {
	name := FakeReleaseArtifactName(release.Version, FakeReleaseTarGz, "linux", runtime.GOARCH)
	files, err := fakeReadTarGz(release.Files[name])
	if err != nil {
		return fmt.Errorf("%w: %s: %w", ErrFakeReleaseComputer, name, err)
	}
	folder, links := "", map[string]string{}
	switch self.Method {
	case FakeInstallByNpm:
		folder = "/usr/local/lib/node_modules/ur/bin"
		links[self.form.ur] = "../lib/node_modules/ur/bin/ur"
		files["../package.json"] = FakePackFile{Data: []byte(fmt.Sprintf("{\n  \"name\": \"ur\",\n  \"version\": %q,\n  \"bin\": {\"ur\": \"bin/ur\"}\n}\n", strings.Replace(release.Version, "-", "+", 1)))}
	case FakeInstallByHomebrew:
		folder = "/home/linuxbrew/.linuxbrew/Cellar/ur/" + release.Version + "/bin"
		links[self.form.ur] = "../Cellar/ur/" + release.Version + "/bin/ur"
		files["../INSTALL_RECEIPT.json"] = FakePackFile{Data: []byte("{\"installed_on_request\": true}\n")}
	case FakeInstallBySnap:
		folder = path.Dir(self.form.ur)
		links["/snap/ur/current"] = "x1"
	case FakeInstallByImage:
		folder = "/usr/lib/ur/" + release.Version
		links[self.form.ur] = folder + "/ur"
		files["../../../../etc/ur/image"] = FakePackFile{Data: []byte("ur-indexer " + release.Version + " gcp\n")}
	case FakeInstallByCopy:
		folder = path.Dir(self.form.ur)
	default:
		return fmt.Errorf("%w: no way to install by %q", ErrFakeReleaseComputer, self.Method)
	}
	for _, name := range slices.Sorted(maps.Keys(files)) {
		mode := fs.FileMode(0o644)
		if files[name].Executable {
			mode = 0o755
		}
		if err := self.WriteFile(path.Join(folder, name), files[name].Data, mode); err != nil {
			return err
		}
	}
	for _, helper := range []string{"git-remote-ur", "git-credential-ur"} {
		links[path.Join(path.Dir(self.form.ur), helper)] = "ur"
	}
	for _, link := range slices.Sorted(maps.Keys(links)) {
		// a later release's takes its place
		if err := os.Remove(self.Host(link)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if err := self.Symlink(links[link], link); err != nil {
			return err
		}
	}
	return nil
}

// The files of a release's archive; its links, git-remote-ur and git-credential-ur, are left to the caller.
func fakeReadTarGz(archive []byte) (FakePackFiles, error) {
	unpacked, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return nil, err
	}
	files := FakePackFiles{}
	reader := tar.NewReader(unpacked)
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			return files, nil
		}
		if err != nil {
			return nil, err
		}
		if header.Typeflag != tar.TypeReg {
			continue
		}
		data, err := io.ReadAll(reader)
		if err != nil {
			return nil, err
		}
		files[path.Clean(header.Name)] = FakePackFile{Data: data, Executable: header.Mode&0o111 != 0}
	}
}

// The path people start this ur by: what a harness's entry, the daemon's unit and a shell's PATH hold.
func (self *FakeReleaseComputer) UrPath() string {
	return self.form.ur
}

// The environment of a shell on this computer: its PATH finds ur, and a snap's names the snap.
func (self *FakeReleaseComputer) UrEnviron(more ...string) []string {
	return self.UrEnvironOf("", more...)
}

// The same for another person of the computer's (computer.Args.Others).
func (self *FakeReleaseComputer) UrEnvironOf(person string, more ...string) []string {
	environ := self.EnvironOf(person)
	folder := path.Dir(self.form.ur)
	for i, pair := range environ {
		if folders, ok := strings.CutPrefix(pair, "PATH="); ok && !slices.Contains(strings.Split(folders, ":"), folder) {
			environ[i] = "PATH=" + folder + ":" + folders
		}
	}
	if self.Method == FakeInstallBySnap {
		environ = append(environ, "SNAP=/snap/ur/x1")
	}
	return append(environ, more...)
}

// Runs ur as the person, by its stable path and with no terminal.
func (self *FakeReleaseComputer) Ur(ctx context.Context, arguments ...string) (*computer.Result, error) {
	return self.UrAs(ctx, "", arguments...)
}

// The same as another person of the computer's.
func (self *FakeReleaseComputer) UrAs(ctx context.Context, person string, arguments ...string) (*computer.Result, error) {
	return self.Run(ctx, &computer.Command{Argv: append([]string{self.form.ur}, arguments...), Person: person, Env: self.UrEnvironOf(person)})
}

// Every file under the folders an install owns (computer.Files): equal before and after what must have changed nothing.
func (self *FakeReleaseComputer) Installed() (map[string]string, error) {
	installed := map[string]string{}
	for _, folder := range []string{"/usr", "/opt", "/snap", "/home/linuxbrew", "/etc", "/var/lib", self.Home() + "/bin"} {
		files, err := self.Files(folder)
		if err != nil {
			return nil, err
		}
		maps.Copy(installed, files)
	}
	return installed, nil
}

// Nil while no ur ran as root and sudo ran only steps, in order; the error names what else it ran.
func (self *FakeReleaseComputer) CheckRoot(steps ...string) error {
	problems := []error{}
	for _, exec := range self.Execs() {
		if exec.Root && path.Base(exec.Path) == "ur" {
			problems = append(problems, fmt.Errorf("%w: %s ran as root", ErrFakeReleaseComputer, exec.String()))
		}
	}
	if ran := self.RootSteps(); !slices.Equal(ran, steps) {
		problems = append(problems, fmt.Errorf("%w: sudo ran %q, not %q", ErrFakeReleaseComputer, ran, steps))
	}
	return errors.Join(problems...)
}
