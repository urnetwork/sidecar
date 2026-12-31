// How the ur that runs came, and who updates it (DESIGN-COMPUTE §45.5, D-UPD-1): ur update acts only where it may.
//
//	a source build      no release version in its build: "A development build doesn't update itself."
//	the app's own       the ur inside the URnetwork app's package or bundle (daemon_release.go): the app's
//	macOS, Windows      checked and named: install.sh again or the next .pkg; the next zip, winget once it ships
//	a snap              $SNAP set, or the executable under /snap: snapd's
//	a cloud image       /etc/ur/image, which build's image pipelines write, its first word the image's kind: an enclave's
//	                    planned move by the apps' cloud wizard, and an indexer made anew by it, which no move takes yet
//	Homebrew            the executable under Homebrew's prefix: brew's
//	install.sh, Linux   /usr/local/bin/ur a link into /usr/local/lib/ur/<version>/ that resolves to this executable,
//	                    and no package owns it: ur update moves the link (cmd_update_switch.go)
//	a package           /usr/bin/ur resolves to this executable, and dpkg -S, rpm -qf or pacman -Qo names URnetwork's
//	                    ur as its owner: ur update runs its manager (cmd_update_package.go); another vendor's is named
//	                    "not URnetwork's" and left alone
//	anything else       named, and nothing changes
//
// The finds read files and run the package tools' queries, as the person; nothing is written.

package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// How a ur came.
const (
	urUpdateInstallSource   = "source"
	urUpdateInstallApp      = "app"
	urUpdateInstallMacos    = "macos"
	urUpdateInstallWindows  = "windows"
	urUpdateInstallSnap     = "snap"
	urUpdateInstallImage    = "image"
	urUpdateInstallHomebrew = "homebrew"
	urUpdateInstallScript   = "script"
	urUpdateInstallPackage  = "package"
	urUpdateInstallOther    = "other"
)

// The install the running ur came by.
type urUpdateInstall struct {
	kind string
	// How it came, for the preview, or who updates it where ur update does not.
	who string
	// A script install's release in use, its folder's name, and the link that names it.
	current string
	link    string
	// A package install's owner.
	owner *urUpdatePackageOwner
	// Of a script or package install, its stable path and the file that named as ur looked.
	path string
	info os.FileInfo
}

// Refuses where install's stable path names another file than it did when ur looked: another update, or a rollback,
// ended while the person was asked. The steps shown stand on the release in use then, so they could put an older one
// back or remove the one now in use.
func (self *urUpdater) stillInstalled(install *urUpdateInstall) error {
	info, err := os.Stat(install.path)
	// a file system can give a new file the number of one just removed, so the times count too
	if err != nil || install.info == nil || !os.SameFile(info, install.info) || !info.ModTime().Equal(install.info.ModTime()) {
		return fmt.Errorf("%s names another release than it did when ur asked, so nothing was done: run ur update again", install.path)
	}
	return nil
}

// The first word of a cloud indexer image's marker, as build's cloud/indexer/build.sh writes it: "ur-indexer <version>
// <cloud>". An enclave image's is ur-enclave.
const urUpdateImageIndexer = "ur-indexer"

// The kind the image's marker names, "" for one that does not read. It is read as far as the administrator's file beside
// it (SystemConfigByteCount).
func (self *urUpdater) imageKind() string {
	marker, err := os.Open(self.settings.ImageMarkerPath)
	if err != nil {
		return ""
	}
	defer marker.Close()
	line, err := io.ReadAll(io.LimitReader(marker, self.settings.SystemConfigByteCount))
	if err != nil {
		return ""
	}
	kind, _, _ := strings.Cut(strings.TrimSpace(string(line)), " ")
	return kind
}

// The install the running ur came by, in the order of the file's table.
func (self *urUpdater) findInstall(ctx context.Context) (*urUpdateInstall, error) {
	if self.host.version == "" {
		return &urUpdateInstall{kind: urUpdateInstallSource, who: "A development build doesn't update itself."}, nil
	}
	if executable, err := self.host.executable(); err == nil && urAppShipped(self.host.goos, executable, self.settings) {
		return &urUpdateInstall{kind: urUpdateInstallApp, who: "This ur came with the URnetwork app, whose own updates update it."}, nil
	}
	switch self.host.goos {
	case "darwin":
		return &urUpdateInstall{kind: urUpdateInstallMacos, who: "This ur is macOS's: install.sh again, or the next .pkg, updates it."}, nil
	case "windows":
		return &urUpdateInstall{kind: urUpdateInstallWindows, who: "This ur came as the Windows zip: the next zip updates it, and winget once it ships."}, nil
	}
	if self.cli.getenv("SNAP") != "" {
		return &urUpdateInstall{kind: urUpdateInstallSnap, who: "This ur came as a snap. snapd updates it: snap refresh"}, nil
	}
	executable, err := self.host.executable()
	if err != nil {
		return nil, fmt.Errorf("cannot find this ur's executable: %w", err)
	}
	// os.Executable has resolved it on Linux already; a path that no longer resolves is compared as it is
	resolved, err := filepath.EvalSymlinks(executable)
	if err != nil {
		resolved = executable
	}
	info, err := os.Stat(resolved)
	if err != nil {
		info = nil
	}
	under := func(directory string) bool {
		if directory == "" {
			return false
		}
		if real, err := filepath.EvalSymlinks(directory); err == nil {
			directory = real
		}
		relative, err := filepath.Rel(directory, resolved)
		return err == nil && filepath.IsLocal(relative)
	}
	if under(self.settings.SnapDirectory) {
		return &urUpdateInstall{kind: urUpdateInstallSnap, who: "This ur came as a snap. snapd updates it: snap refresh"}, nil
	}
	if _, err := os.Lstat(self.settings.ImageMarkerPath); err == nil {
		how := "The apps' cloud wizard updates it, by a planned move to the newest release's image."
		if self.imageKind() == urUpdateImageIndexer {
			how = "The apps' cloud wizard updates it by making a new one: make an indexer there, which gets the newest release's image, and delete this one once the new one serves the network."
		}
		return &urUpdateInstall{kind: urUpdateInstallImage, who: fmt.Sprintf("This ur came with a cloud image (%s). %s", self.settings.ImageMarkerPath, how)}, nil
	}
	for _, prefix := range self.settings.HomebrewPrefixes {
		if under(prefix) {
			return &urUpdateInstall{kind: urUpdateInstallHomebrew, who: "This ur came by Homebrew. brew updates it: brew upgrade ur"}, nil
		}
	}

	link := filepath.Join(self.settings.ScriptBinDirectory, "ur")
	if linked, err := os.Lstat(link); err == nil && linked.Mode()&os.ModeSymlink != 0 {
		if target, err := filepath.EvalSymlinks(link); err == nil && target == resolved {
			if current, ok := self.scriptRelease(resolved); ok {
				owner, err := self.packageOwner(ctx, link)
				if err != nil {
					return nil, err
				}
				if owner != nil {
					return &urUpdateInstall{kind: urUpdateInstallOther, who: fmt.Sprintf("A package, %s, owns %s, so this ur is not install.sh's, and ur update leaves it alone.", owner.name, link)}, nil
				}
				return &urUpdateInstall{
					kind:    urUpdateInstallScript,
					who:     fmt.Sprintf("a script install (%s, a link into %s)", link, self.settings.ScriptLibDirectory),
					current: current,
					link:    link,
					path:    link,
					info:    info,
				}, nil
			}
		}
	}

	if target, err := filepath.EvalSymlinks(self.settings.PackageBinPath); err == nil && target == resolved {
		owner, err := self.packageOwner(ctx, self.settings.PackageBinPath)
		if err != nil {
			return nil, err
		}
		if owner != nil && self.urnetworkPackage(owner) {
			return &urUpdateInstall{kind: urUpdateInstallPackage, who: fmt.Sprintf("%s package (%s)", urUpdatePackageKind(owner.manager), owner.name), owner: owner,
				path: self.settings.PackageBinPath, info: info}, nil
		}
		if owner != nil {
			return &urUpdateInstall{kind: urUpdateInstallOther, who: fmt.Sprintf("A package of another vendor, %s (%s), owns %s: it is not URnetwork's, so ur update leaves it alone.", owner.name, owner.vendor, self.settings.PackageBinPath)}, nil
		}
	}
	return &urUpdateInstall{kind: urUpdateInstallOther, who: "This ur is not one URnetwork's install.sh or packages put in place, so ur update only checks."}, nil
}

// The release folder's name of resolved, a script install's executable, where it is <lib>/<version>/ur.
func (self *urUpdater) scriptRelease(resolved string) (string, bool) {
	lib := self.settings.ScriptLibDirectory
	if real, err := filepath.EvalSymlinks(lib); err == nil {
		lib = real
	}
	relative, err := filepath.Rel(lib, resolved)
	if err != nil {
		return "", false
	}
	parts := strings.Split(filepath.ToSlash(relative), "/")
	if len(parts) != 2 || parts[1] != "ur" {
		return "", false
	}
	if _, err := parseUrUpdateVersion(parts[0]); err != nil {
		return "", false
	}
	return parts[0], true
}
