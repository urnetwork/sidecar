// Updating a package install (DESIGN-COMPUTE §45.9, D-UPD-10): the next package of the same kind, through its own
// manager.
//
//	owner     dpkg -S, rpm -qf or pacman -Qo names the package that owns /usr/bin/ur, and dpkg-query, rpm's VENDOR or
//	          pacman -Qi its maintainer, vendor or packager: URnetwork's packages are named ur, by URnetwork
//	          (build/all/ur/nfpm.yaml); another's is named "not URnetwork's" and left alone
//	debian    ur_<version>_<arch>.deb, then `sudo apt-get install <copy>`, or `sudo dpkg -i <copy>` with no apt-get
//	fedora    ur-<version>.<x86_64|aarch64>.rpm, then `sudo dnf install -y <copy>`, or `sudo rpm -U <copy>` with no dnf
//	arch      ur-<version>-<x86_64|aarch64>.pkg.tar.zst, then `sudo pacman -U --noconfirm <copy>`
//	each      fetched from the GitHub release, stopped past its listed size and checked against the signed sums as
//	          the person; copied with sudo into /var/cache/ur/, root's, as the script install's archive is, and checked
//	          there again; installed by its manager; the copy removed after
//	never     ur writes no file a package owns: the manager replaces its own files, keeps its database right and runs
//	          the package's scripts
//	back      `ur update --rollback` names the manager's way back, the previous release's package, and changes nothing
//
// The preview and its one question are the script install's (cmd_update_switch.go), the manager's command shown as it
// will run. dnf and pacman take -y and --noconfirm: the person answered ur's one question, and with --yes from cron
// there is no terminal for a second.

package cli

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// The package managers ur update knows.
const (
	urUpdateManagerDeb    = "deb"
	urUpdateManagerRpm    = "rpm"
	urUpdateManagerPacman = "pacman"
)

// The package that owns a path, as its manager names it.
type urUpdatePackageOwner struct {
	manager string
	name    string
	vendor  string
}

// The owner of path by the first package tool of the system's that names one; nil where none does or none is installed.
func (self *urUpdater) packageOwner(ctx context.Context, path string) (*urUpdatePackageOwner, error) {
	have := func(name string) bool {
		_, err := self.host.tool(name)
		return err == nil
	}
	if have("dpkg") {
		// "ur: /usr/bin/ur", or "ur:amd64: /usr/bin/ur"; a path no package owns exits 1
		if output, err := self.host.run(ctx, []string{"dpkg", "-S", path}); err == nil {
			for _, line := range strings.Split(string(output), "\n") {
				name, found := strings.CutSuffix(strings.TrimSpace(line), ": "+path)
				if !found || strings.Contains(name, ",") || strings.HasPrefix(name, "diversion") {
					continue
				}
				name, _, _ = strings.Cut(name, ":")
				vendor, err := self.host.run(ctx, []string{"dpkg-query", "-W", "-f=${Maintainer}", name})
				if err != nil {
					return nil, fmt.Errorf("dpkg-query cannot name %s's maintainer: %w", name, err)
				}
				return &urUpdatePackageOwner{manager: urUpdateManagerDeb, name: name, vendor: strings.TrimSpace(string(vendor))}, nil
			}
		}
	}
	if have("rpm") {
		if output, err := self.host.run(ctx, []string{"rpm", "-qf", "--queryformat", "%{NAME}\t%{VENDOR}\n", path}); err == nil {
			line, _, _ := strings.Cut(strings.TrimSpace(string(output)), "\n")
			if name, vendor, found := strings.Cut(line, "\t"); found && name != "" {
				return &urUpdatePackageOwner{manager: urUpdateManagerRpm, name: name, vendor: vendor}, nil
			}
		}
	}
	if have("pacman") {
		// "/usr/bin/ur is owned by ur 2026.12.9-1"
		if output, err := self.host.run(ctx, []string{"pacman", "-Qo", path}); err == nil {
			_, owned, found := strings.Cut(strings.TrimSpace(string(output)), " is owned by ")
			name, _, _ := strings.Cut(owned, " ")
			if found && name != "" {
				info, err := self.host.run(ctx, []string{"pacman", "-Qi", name})
				if err != nil {
					return nil, fmt.Errorf("pacman cannot name %s's packager: %w", name, err)
				}
				vendor := ""
				for _, line := range strings.Split(string(info), "\n") {
					if key, value, found := strings.Cut(line, ":"); found && strings.TrimSpace(key) == "Packager" {
						vendor = strings.TrimSpace(value)
					}
				}
				return &urUpdatePackageOwner{manager: urUpdateManagerPacman, name: name, vendor: vendor}, nil
			}
		}
	}
	return nil, nil
}

// Whether owner is URnetwork's ur: its name, and its vendor, maintainer or packager, as build's packages carry them.
func (self *urUpdater) urnetworkPackage(owner *urUpdatePackageOwner) bool {
	vendor := self.settings.PackageVendor
	return owner.name == self.settings.PackageName && (owner.vendor == vendor || strings.HasPrefix(owner.vendor, vendor+" <"))
}

// The package file of version for owner's manager on this architecture, as build-ur-linux.sh names it.
func (self *urUpdater) packageFile(owner *urUpdatePackageOwner, version string) (string, error) {
	packageArch := map[string]string{"amd64": "x86_64", "arm64": "aarch64"}[self.host.goarch]
	if packageArch == "" {
		return "", fmt.Errorf("ur has no package for %s", self.host.goarch)
	}
	switch owner.manager {
	case urUpdateManagerDeb:
		return fmt.Sprintf("ur_%s_%s.deb", version, self.host.goarch), nil
	case urUpdateManagerRpm:
		return fmt.Sprintf("ur-%s.%s.rpm", version, packageArch), nil
	case urUpdateManagerPacman:
		return fmt.Sprintf("ur-%s-%s.pkg.tar.zst", version, packageArch), nil
	}
	return "", fmt.Errorf("ur update knows no %s package", owner.manager)
}

// The manager's command that installs the package at path, as it will run after sudo.
func (self *urUpdater) packageCommand(owner *urUpdatePackageOwner, path string) []string {
	have := func(name string) bool {
		_, err := self.host.tool(name)
		return err == nil
	}
	switch owner.manager {
	case urUpdateManagerDeb:
		if have("apt-get") {
			return []string{"apt-get", "install", path}
		}
		return []string{"dpkg", "-i", path}
	case urUpdateManagerRpm:
		if have("dnf") {
			return []string{"dnf", "install", "-y", path}
		}
		return []string{"rpm", "-U", path}
	}
	return []string{"pacman", "-U", "--noconfirm", path}
}

// The manager's command that removes owner's package, as uninstall.sh runs it after sudo.
func (self *urUpdater) packageRemoval(owner *urUpdatePackageOwner) []string {
	have := func(name string) bool {
		_, err := self.host.tool(name)
		return err == nil
	}
	switch owner.manager {
	case urUpdateManagerDeb:
		if have("apt-get") {
			return []string{"apt-get", "remove", owner.name}
		}
		return []string{"dpkg", "-r", owner.name}
	case urUpdateManagerRpm:
		if have("dnf") {
			return []string{"dnf", "remove", owner.name}
		}
		return []string{"rpm", "-e", owner.name}
	}
	return []string{"pacman", "-R", owner.name}
}

// What --rollback says for a package: its manager's way back.
func (self *urUpdater) packageWayBack(owner *urUpdatePackageOwner) string {
	if owner == nil {
		return ""
	}
	example, err := self.packageFile(owner, "<previous>")
	if err != nil {
		return err.Error()
	}
	return fmt.Sprintf("This ur came as %s package: install the previous release's package, which the release notes link, through its manager: sudo %s", urUpdatePackageKind(owner.manager), urUpdateQuote(self.packageCommand(owner, "./"+example)))
}

// A kind of package with its article, as a person reads it: a deb, an rpm.
func urUpdatePackageKind(manager string) string {
	if manager == urUpdateManagerRpm {
		return "an " + manager
	}
	return "a " + manager
}

// Updates a package install to result's verified release through its manager (§45.9), or, with dryRun, prints what it
// would do.
func (self *urUpdater) updatePackage(ctx context.Context, install *urUpdateInstall, result *urUpdateCheckResult, dryRun bool, yes bool) error {
	version := result.version.text
	name, err := self.packageFile(install.owner, version)
	if err != nil {
		return err
	}
	size, sized := result.statement.Sizes[name]
	sum, listed := result.sums[name]
	if !listed {
		return fmt.Errorf("refused: ur %s's signed SHA256SUMS lists no %s", version, name)
	}
	if !sized {
		return fmt.Errorf("refused: ur %s's ur-release.json lists no size for %s", version, name)
	}
	cacheDirectory, err := self.host.cacheDirectory(self.cli)
	if err != nil {
		return err
	}
	cached := filepath.Join(cacheDirectory, name)
	copied := filepath.Join(self.settings.PackageCacheDirectory, name)
	remove := urUpdateSudoStep("rm", "-f", copied)
	// a copy that a cut-off update left goes first: were it a link, root would write through it
	steps := slices.Concat(
		[]*urUpdateStep{urUpdateSudoStep("install", "-d", "-m", "0755", self.settings.PackageCacheDirectory), remove},
		urUpdateCopySteps(cached, copied, name),
		[]*urUpdateStep{
			urUpdateOwnStep(fmt.Sprintf("checks %s again: its SHA-256 and its size", copied), func() error {
				if err := urUpdateCheckFile(copied, name, sum, size); err != nil {
					return fmt.Errorf("%w (the copy in root's folder, so something changed it after the first check)", err)
				}
				return nil
			}),
			urUpdateSudoStep(self.packageCommand(install.owner, copied)...),
		},
	)
	changes := []string{
		fmt.Sprintf("the next %s package, %s, installed by its own manager, which replaces its own files", install.owner.manager, name),
	}
	sudo, err := self.fullPaths(steps)
	if err != nil {
		return err
	}
	shown := slices.Concat(steps, []*urUpdateStep{remove})
	if dryRun {
		self.cli.printf("ur fetches %s from the release, stopped past its listed %s, and checks it against the signed sums, as you.\n", name, urUpdateByteCount(size))
		self.printPreview(install, result, changes, sudo, shown, "", nil)
		self.cli.printf("Nothing was done (--dry-run).\n")
		return nil
	}

	address := self.settings.releaseFileUrl(result.version, name)
	if err := self.download(ctx, address, name, cached, size); err != nil {
		return err
	}
	defer os.Remove(cached)
	if err := urUpdateCheckFile(cached, name, sum, size); err != nil {
		return err
	}
	self.printPreview(install, result, changes, sudo, shown, "", nil)
	approved, sudo, err := self.approve(ctx, sudo, fmt.Sprintf("Update ur %s to %s?", result.running.text, version), yes)
	if err != nil || !approved {
		return err
	}
	if err := self.stillInstalled(install); err != nil {
		return err
	}
	endedCount, err := self.runCountedSteps(ctx, sudo, steps)
	// the copy, where one was made, goes whatever the manager did, and once the person has pressed Ctrl-C too
	if removeErr := self.runSteps(context.WithoutCancel(ctx), sudo, urUpdateRemovals(endedCount, remove)); removeErr != nil && err == nil {
		self.cli.printf("ur %s is installed; removing %s failed: %s\n", version, copied, removeErr)
		return nil
	}
	if err != nil {
		return err
	}
	self.cli.printf("ur is %s now, through %s.\n", version, install.owner.manager)
	return nil
}
