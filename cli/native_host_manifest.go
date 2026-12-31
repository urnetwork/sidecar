// ur native-host's manifests (§18.8, §18.15): what lets URnetwork's extension reach the default instance's daemon by
// connectNative, and nothing else. The daemon writes them at its start (native_host_keep.go), ur install-daemon writes
// them for browsers to come as well, and uninstall-daemon removes them, for the default
// instance alone, since a browser knows one host by its name: Chrome's, Chromium's, Edge's and Brave's in their
// per-user NativeMessagingHosts directories and Firefox's in its own on darwin and linux, and on windows one file per
// family under the instance's state with HKCU's registry key naming it, as each browser documents.
//
// A manifest names only URnetwork's extension ids: Chromium's family by allowed_origins, chrome-extension://<id>/,
// Firefox by allowed_extensions. The ids are data, nativehost's ids.json: the published extension's in Chrome's store, in
// Edge's and in Firefox's, which a store gives once and never changes. With none
// configured no manifest is written, and ur native-host refuses every caller. A manifest's path is a launcher in the
// instance's state that runs this ur as `ur --instance <instance> native-host`, passing the browser's arguments,
// since a manifest can name a program and no arguments.
//
// What is written and run is planned here for every OS, so each is tested on any host, as unit.go does for units.

package cli

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/urnetwork/sidecar/nativehost"
)

// The native messaging host's name, which the extension's connectNative names.
const nativeHostName = nativehost.HostName

// The instance whose daemon the extension reaches.
const nativeHostInstance = "default"

// Chromium's family in the order of the directories its manifests go to.
var nativeHostChromeBrowsers = []string{"Chrome", "Chromium", "Edge", "Brave"}

// URnetwork's extension ids, the only callers a manifest names.
type nativeHostIds = nativehost.Ids

type nativeHostManifest = nativehost.ManifestFile

// The published ids, refusing any that is not an id.
func embeddedNativeHostIds() (*nativeHostIds, error) {
	return nativehost.PublishedIds()
}

// The ids data holds, every one well formed.
func parseNativeHostIds(data []byte) (*nativeHostIds, error) {
	return nativehost.ParseIds(data)
}

// One file a plan writes.
type nativeHostFile struct {
	path string
	// The browser a manifest is for; empty for the launcher.
	browser string
	content []byte
	mode    os.FileMode
}

// What installing the manifests writes, and removing them takes away.
type nativeHostPlan struct {
	files []nativeHostFile
	// windows: where each browser looks for its manifest, set after the files are written and removed before they go
	keys []nativeHostKey
}

// A key of the person's own registry (HKCU) and the manifest that its default value names.
type nativeHostKey struct {
	path     string
	manifest string
}

// The person's registry as the native host's keys need it. It is set in this process: the desktop app is the daemon on
// Windows, and a program that it started would open a console window over the app (unit_run_windows.go).
type nativeHostRegistry interface {
	setDefault(path string, value string) error
	// a key that is gone is no error
	remove(path string) error
}

// The manifests of env's OS for instance's state directory and executable, or nil when ids names no extension.
func nativeHostPlanFor(env *unitEnv, stateDirectory string, instance string, executable string, ids *nativeHostIds) (*nativeHostPlan, error) {
	return nativeHostPlanWith(env, stateDirectory, executable, "--instance "+instance+" native-host", ids)
}

// nativeHostPlanFor with what the launcher gives executable before the browser's own arguments.
func nativeHostPlanWith(env *unitEnv, stateDirectory string, executable string, hostArguments string, ids *nativeHostIds) (*nativeHostPlan, error) {
	if len(ids.Chrome) == 0 && len(ids.Firefox) == 0 {
		return nil, nil
	}
	if !filepath.IsAbs(stateDirectory) && !(env.goos == "windows" && isWindowsAbsolute(stateDirectory)) {
		return nil, errors.New("the native host's launcher needs an absolute state directory")
	}
	if !filepath.IsAbs(executable) && !(env.goos == "windows" && isWindowsAbsolute(executable)) {
		return nil, errors.New("the native host runs ur by an absolute path")
	}
	if strings.ContainsAny(executable+stateDirectory, "\"\n\r\t%\x00") {
		return nil, errors.New("a path holds a character a launcher cannot quote")
	}
	join := filepath.Join
	if env.goos == "windows" {
		join = func(elements ...string) string {
			return strings.Join(elements, `\`)
		}
	}
	directory := join(stateDirectory, "native-host")
	plan := &nativeHostPlan{}
	var launcher string
	if env.goos == "windows" {
		launcher = join(directory, "ur-native-host.bat")
		plan.files = append(plan.files, nativeHostFile{
			path:    launcher,
			content: []byte(fmt.Sprintf("@echo off\r\n\"%s\" %s %%*\r\n", executable, hostArguments)),
			mode:    0o644,
		})
	} else {
		launcher = join(directory, "ur-native-host")
		plan.files = append(plan.files, nativeHostFile{
			path:    launcher,
			content: []byte(fmt.Sprintf("#!/bin/sh\nexec \"%s\" %s \"$@\"\n", executable, hostArguments)),
			// it lies in <state>, which is the person's alone and which their browser runs it from
			mode: 0o700,
		})
	}

	manifestOf := func(firefox bool) ([]byte, error) {
		return nativehost.Manifest(ids, launcher, firefox)
	}

	chromeDirectories := []string{}
	firefoxDirectories := []string{}
	switch env.goos {
	case "darwin":
		if env.home == "" {
			return nil, errors.New("no home directory for the browsers' manifests")
		}
		support := filepath.Join(env.home, "Library", "Application Support")
		chromeDirectories = []string{
			filepath.Join(support, "Google", "Chrome", "NativeMessagingHosts"),
			filepath.Join(support, "Chromium", "NativeMessagingHosts"),
			filepath.Join(support, "Microsoft Edge", "NativeMessagingHosts"),
			filepath.Join(support, "BraveSoftware", "Brave-Browser", "NativeMessagingHosts"),
		}
		firefoxDirectories = []string{filepath.Join(support, "Mozilla", "NativeMessagingHosts")}
	case "linux":
		if env.home == "" {
			return nil, errors.New("no home directory for the browsers' manifests")
		}
		configHome := env.xdgConfigHome
		if configHome == "" {
			configHome = filepath.Join(env.home, ".config")
		}
		chromeDirectories = []string{
			filepath.Join(configHome, "google-chrome", "NativeMessagingHosts"),
			filepath.Join(configHome, "chromium", "NativeMessagingHosts"),
			filepath.Join(configHome, "microsoft-edge", "NativeMessagingHosts"),
			filepath.Join(configHome, "BraveSoftware", "Brave-Browser", "NativeMessagingHosts"),
		}
		firefoxDirectories = []string{filepath.Join(env.home, ".mozilla", "native-messaging-hosts")}
	case "windows":
		chromeDirectories = []string{directory}
		firefoxDirectories = []string{directory}
	default:
		return nil, fmt.Errorf("no native host manifests on %s", env.goos)
	}

	if 0 < len(ids.Chrome) {
		content, err := manifestOf(false)
		if err != nil {
			return nil, err
		}
		if env.goos == "windows" {
			path := join(directory, nativeHostName+".chromium.json")
			plan.files = append(plan.files, nativeHostFile{path: path, browser: "Chrome, Chromium, Edge and Brave", content: content, mode: 0o644})
			for _, key := range []string{
				`Software\Google\Chrome\NativeMessagingHosts\`,
				`Software\Chromium\NativeMessagingHosts\`,
				`Software\Microsoft\Edge\NativeMessagingHosts\`,
				`Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\`,
			} {
				plan.keys = append(plan.keys, nativeHostKey{path: key + nativeHostName, manifest: path})
			}
		} else {
			for i, chromeDirectory := range chromeDirectories {
				plan.files = append(plan.files, nativeHostFile{path: filepath.Join(chromeDirectory, nativeHostName+".json"), browser: nativeHostChromeBrowsers[i], content: content, mode: 0o644})
			}
		}
	}
	if 0 < len(ids.Firefox) {
		content, err := manifestOf(true)
		if err != nil {
			return nil, err
		}
		if env.goos == "windows" {
			path := join(directory, nativeHostName+".firefox.json")
			plan.files = append(plan.files, nativeHostFile{path: path, browser: "Firefox", content: content, mode: 0o644})
			plan.keys = append(plan.keys, nativeHostKey{path: `Software\Mozilla\NativeMessagingHosts\` + nativeHostName, manifest: path})
		} else {
			for _, firefoxDirectory := range firefoxDirectories {
				plan.files = append(plan.files, nativeHostFile{path: filepath.Join(firefoxDirectory, nativeHostName+".json"), browser: "Firefox", content: content, mode: 0o644})
			}
		}
	}
	return plan, nil
}

// Writes each file whose content differs, then sets the plan's keys, so a second install changes nothing. A nil plan
// writes nothing.
func installNativeHostPlan(env *unitEnv, plan *nativeHostPlan) error {
	if plan == nil {
		return nil
	}
	for _, file := range plan.files {
		existing, err := os.ReadFile(file.path)
		if err == nil && bytes.Equal(existing, file.content) {
			continue
		}
		folderMode := os.FileMode(0o755)
		if file.browser == "" {
			folderMode = 0o700
		}
		if err := os.MkdirAll(filepath.Dir(file.path), folderMode); err != nil {
			return err
		}
		if err := os.WriteFile(file.path, file.content, file.mode); err != nil {
			return err
		}
		if err := os.Chmod(file.path, file.mode); err != nil {
			return err
		}
	}
	for _, key := range plan.keys {
		if err := env.nativeHostRegistry.setDefault(key.path, key.manifest); err != nil {
			return fmt.Errorf("%s: %w", key.path, err)
		}
	}
	return nil
}

// Removes the plan's keys, ignoring their failures, then its files, succeeding when they are gone.
func uninstallNativeHostPlan(env *unitEnv, plan *nativeHostPlan) error {
	if plan == nil {
		return nil
	}
	for _, key := range plan.keys {
		env.nativeHostRegistry.remove(key.path)
	}
	for _, file := range plan.files {
		if err := os.Remove(file.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}
