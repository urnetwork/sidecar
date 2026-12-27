// Per-instance checks use control reads only. A failed dial never starts a daemon.
package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar"
)

// Never use callDaemon here. It is allowed to start the service doctor is inspecting.
func (self *urDoctor) query(ctx context.Context, method string, reply any) error {
	cli := self.cli
	path, err := cli.socketPath(cli.instance)
	if err != nil {
		return err
	}
	client, err := cli.dialDaemon(ctx, path, cli.hello(sidecar.DaemonModeControl))
	if err != nil {
		return err
	}
	defer client.Close()
	return client.Call(ctx, method, struct{}{}, false, reply)
}

// A file is in scope only at a generated path and only if it is a regular file of this user.
type urDoctorFile struct {
	path        string
	before      []byte
	exists      bool
	replacement []byte
	mode        os.FileMode
}

// Reject symbolic links and keep tighter existing modes. The bytes also serve as the approval witness.
func (self *urDoctor) inspect(path string, replacement []byte, mode os.FileMode) (*urDoctorFile, error) {
	file := &urDoctorFile{path: path, replacement: replacement, mode: mode}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return file, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || self.env.goos != "windows" && !urDoctorOwned(info) {
		return nil, fmt.Errorf("check ownership and links at %s", path)
	}
	file.before, err = urReleaseReadBounded(path, self.cli.ingest.HarnessConfigByteCount)
	if err != nil {
		return nil, err
	}
	file.mode &= info.Mode().Perm()
	file.exists = true
	return file, nil
}

// The preview gives generated replacement lines. Existing private values never reach the terminal.
func (self *urDoctorFile) preview() string {
	if self.exists && bytes.Equal(self.before, self.replacement) {
		return ""
	}
	return fmt.Sprintf("Replace %s with\n+ %s\n", self.path, strings.ReplaceAll(strings.TrimSpace(string(self.replacement)), "\n", "\n+ "))
}

// Check every witness before changing the first file.
func (self *urDoctor) unchanged(files []*urDoctorFile) error {
	for _, file := range files {
		current, err := self.inspect(file.path, file.replacement, file.mode)
		if err != nil {
			return err
		}
		if file.exists != current.exists || !bytes.Equal(file.before, current.before) || file.mode != current.mode {
			return fmt.Errorf("%s changed since preview", file.path)
		}
	}
	return nil
}

// The service manager itself reports whether the unit is loaded. The control socket separately proves it runs.
func (self *urDoctor) unitActive(ctx context.Context) bool {
	name := self.cli.instance
	command := []string{"systemctl", "--user", "is-active", "--quiet", unitSystemdPrefix + name + unitSystemdServiceSuffix}
	switch self.env.goos {
	case "darwin":
		command = []string{"launchctl", "print", fmt.Sprintf("gui/%d/%s%s", self.env.uid, unitLaunchAgentPrefix, name)}
	case "windows":
		command = []string{"schtasks", "/Query", "/TN", unitTaskPrefix + name, "/XML"}
	}
	out, err := self.updater.host.run(ctx, command)
	return err == nil && (self.env.goos != "windows" || bytes.Contains(out, []byte(self.executable)))
}

// Prepare only files from the unit plan. A socket held by another process is a manual repair.
func (self *urDoctor) daemon(ctx context.Context) []urDoctorFinding {
	cli := self.cli
	status := &urStatusReply{}
	statusErr := self.query(ctx, urMethodStatus, status)
	reason := ""
	var skew *sidecar.DaemonHelloRefusal
	if errors.As(statusErr, &skew) && skew.Code == sidecar.DaemonHelloErrorVersionSkew {
		if skew.InApp {
			return []urDoctorFinding{urDoctorFailure(urAppOtherReleaseText(skew.Version, self.updater.host.version))}
		}
		reason = fmt.Sprintf("The daemon runs %s, this ur is %s.", urReleaseName(skew.Version), self.updater.host.version)
	} else if statusErr != nil {
		reason = "The daemon socket did not answer."
	} else if status.Version != "" && urReleaseName(status.Version) != self.updater.host.version {
		reason = fmt.Sprintf("The daemon runs %s, this ur is %s.", urReleaseName(status.Version), self.updater.host.version)
	}
	if signIn, err := newUrAppSignIn(cli); err == nil {
		if entry, err := signIn.read(); err == nil && entry.program != "" && entry.program != self.executable {
			// not this ur's to replace: the person turned it on in the app
			if reason != "" {
				return []urDoctorFinding{urDoctorFailure(reason + " The URnetwork app runs the daemon. Open the app, and update both.")}
			}
			return []urDoctorFinding{urDoctorNote("The URnetwork app runs the daemon in the background.")}
		}
	}
	gateway, err := sidecar.ReadGatewayState(self.state, sidecar.DefaultGatewaySettings().StateFileByteCount)
	if err != nil {
		return []urDoctorFinding{urDoctorFailure("Cannot read the gateway state. Run ur gateway status.")}
	}
	port := 0
	if gateway.Holds() {
		port = gateway.Port
		listener := &sidecar.GatewayServerStatus{}
		if statusErr == nil && self.query(ctx, sidecar.DaemonMethodGatewayStatus, listener) == nil && urDoctorGatewayBusy(listener) {
			return []urDoctorFinding{urDoctorFailure("Another process holds the gateway port. Check ur gateway status before restarting.")}
		}
	}
	plan, err := unitPlanFor(self.env, cli.instance, self.executable, port)
	if err != nil {
		return []urDoctorFinding{urDoctorFailure("Check the service location with ur install-daemon.")}
	}
	if !self.unitActive(ctx) && reason == "" {
		reason = "The daemon unit is not active."
	}
	files := []*urDoctorFile{}
	preview := ""
	for _, part := range []struct {
		path    string
		content []byte
	}{{path: plan.path, content: plan.content}, {path: plan.socketPath, content: plan.socketContent}} {
		if part.path == "" {
			continue
		}
		file, err := self.inspect(part.path, part.content, 0644)
		if err != nil {
			return []urDoctorFinding{urDoctorFailure("Check " + part.path + " before ur install-daemon.")}
		}
		files = append(files, file)
		preview += file.preview()
	}
	if reason == "" && preview == "" {
		return nil
	}
	if preview != "" {
		reason += " The unit is missing or differs from the install-daemon template for " + self.executable + "."
	}
	if port == 0 {
		for _, path := range plan.removePaths {
			if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
				return []urDoctorFinding{urDoctorFailure("Check the unused gateway unit at " + path + " before ur install-daemon.")}
			}
		}
	}
	activity := &urDoctorActivity{}
	if statusErr == nil && self.query(ctx, urMethodDoctorHooks, activity) == nil {
		preview += fmt.Sprintf("%d open runs. ", activity.Open)
	}
	preview += fmt.Sprintf("Restart the %s daemon. Open runs may be interrupted (%d sockets, %d live shares).", cli.instance, status.Sockets, status.LiveShares)
	if status.EndingLosesEnclave {
		preview += " An enclave that waits for your yes in your own cloud would be lost."
	}
	return []urDoctorFinding{{message: strings.TrimSpace(reason) + " Restart the unit.", failure: true, preview: preview, apply: func(ctx context.Context) error {
		if err := self.unchanged(files); err != nil {
			return err
		}
		runner := cli.unitRunner(cli)
		if err := installDaemonUnit(ctx, self.env, runner, cli.instance, self.executable, port); err != nil {
			return err
		}
		if self.env.goos == "linux" && port == 0 {
			return runner(ctx, "systemctl", "--user", "restart", unitSystemdPrefix+cli.instance)
		}
		return nil
	}}}
}

// Do not restart a unit into a port conflict, even when the other loopback address works.
func urDoctorGatewayBusy(status *sidecar.GatewayServerStatus) bool {
	for _, address := range status.Addresses {
		if address.InUse {
			return true
		}
	}
	return false
}

// Keep the daemon's listener diagnostic, including an unrelated port holder where the OS exposes one.
func (self *urDoctor) gateway(ctx context.Context) []urDoctorFinding {
	state, err := sidecar.ReadGatewayState(self.state, sidecar.DefaultGatewaySettings().StateFileByteCount)
	if err != nil {
		return []urDoctorFinding{urDoctorFailure("Check ur gateway status.")}
	}
	if !state.Holds() {
		return []urDoctorFinding{urDoctorNote("No gateway grant is active.")}
	}
	status := &sidecar.GatewayServerStatus{}
	if err := self.query(ctx, sidecar.DaemonMethodGatewayStatus, status); err != nil {
		return []urDoctorFinding{urDoctorFailure("Gateway listener unknown. Run ur gateway status.")}
	}
	if !status.Serving || status.Port != state.Port || urDoctorGatewayBusy(status) {
		return []urDoctorFinding{urDoctorFailure(strings.Join(urGatewayStatusLines(status), " ") + ". Check the port holder with ur gateway status.")}
	}
	return nil
}

// Reuse the native host plan, preserving narrower permissions already on its files.
func (self *urDoctor) nativeHost(ctx context.Context) []urDoctorFinding {
	cli := self.cli
	plan, err := cli.nativeHostPlan(self.env, self.executable)
	if err != nil {
		return []urDoctorFinding{urDoctorFailure("Cannot plan the extension host. Run ur install-daemon.")}
	}
	if plan == nil {
		return []urDoctorFinding{urDoctorNote("No native host configured for this instance.")}
	}
	// a browser that isn't here needs none, and the program of an app that ran the daemon last stays in the launcher
	plan.keepForBrowsers(self.env.goos, fileExists)
	plan.keepLauncherProgram()
	files := []*urDoctorFile{}
	preview := ""
	for i, part := range plan.files {
		file, err := self.inspect(part.path, part.content, part.mode)
		if err != nil {
			return []urDoctorFinding{urDoctorFailure("Check " + part.path + " before ur install-daemon.")}
		}
		files = append(files, file)
		plan.files[i].mode = file.mode
		preview += file.preview()
	}
	if preview == "" {
		return nil
	}
	return []urDoctorFinding{{message: "The extension host manifest or launcher is missing or changed.", failure: true, preview: preview, apply: func(ctx context.Context) error {
		if err := self.unchanged(files); err != nil {
			return err
		}
		return installNativeHostPlan(ctx, cli.unitRunner(cli), plan)
	}}}
}

// Sign-in, devices and network data have dedicated workflows. Never change any of them.
func (self *urDoctor) identity(ctx context.Context) []urDoctorFinding {
	status := &urStatusReply{}
	if err := self.query(ctx, urMethodStatus, status); err != nil {
		return []urDoctorFinding{urDoctorFailure("Sign-in unknown. Check ur status after the daemon starts.")}
	}
	problems := urDoctorIdentity(status)
	if line := self.cli.newerVersionLine(status); line != "" {
		problems = append(problems, urDoctorFailure(strings.ToUpper(line[:1])+line[1:]+"."))
	}
	if osKeyStoreKind(status.KeyStore) == osKeyStoreKeyFile && osKeyStoreWait(status.KeyStoreWait) == osKeyStoreWaitFailed {
		problems = append(problems, urDoctorKeyFile(filepath.Join(self.state, urKeyStoreDirectoryName)))
	}
	prefix := &urStatusPrefixReply{}
	if err := self.query(ctx, urMethodStatusPrefix, prefix); err == nil && len(prefix.Lines) > 0 {
		problems = append(problems, urDoctorNote("Ignored paths await repair. See ur status, then ur evs repair <repo>."))
	}
	indexers := &urIndexerDesignationsReply{}
	if self.query(ctx, urMethodIndexerDesignations, indexers) == nil && len(indexers.StoreNetworks) > 0 {
		problems = append(problems, urDoctorNote("A network store must move before uninstalling. Run ur storage migrate."))
	}
	log := &urAclLogReply{}
	if self.query(ctx, urMethodAclLog, log) == nil && slices.ContainsFunc(log.Entries, func(entry *urAclLogEntry) bool { return len(entry.Decided) > 0 }) {
		problems = append(problems, urDoctorNote("The network's saved settings and its log disagree. See ur acl log."))
	}
	coverage := &urStatusCoverageReply{}
	if self.query(ctx, urMethodStatusCoverage, coverage) == nil {
		for _, network := range coverage.Networks {
			for _, line := range network.Lines {
				if strings.Contains(line, "no indexer") {
					problems = append(problems, urDoctorNote("A network needs a mirror. Run ur indexer add."))
					break
				}
			}
		}
	}
	return problems
}

// The key file that ur couldn't read, or its directory, by its path, with what is wrong with it.
func urDoctorKeyFile(directory string) urDoctorFinding {
	path, err := (&osKeyStoreDirectory{directory: directory}).fault()
	if err == nil {
		return urDoctorNote("ur's key file reads now. Run ur unlock.")
	}
	// a system error repeats the path
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) {
		err = pathErr.Err
	}
	return urDoctorFailure("Can't read ur's key file. " + path + ": " + err.Error() + ".")
}

// Include a locked or unenrolled network even when another network is healthy.
func urDoctorIdentity(status *urStatusReply) []urDoctorFinding {
	findings := []urDoctorFinding{}
	if status.NoSidecar != "" || len(status.Networks) == 0 {
		findings = append(findings, urDoctorFailure("Not signed in. Run ur setup or ur login."))
	}
	for _, network := range status.Networks {
		switch {
		case network.Reason == string(sidecar.SidecarReasonNetworkDeleted):
			findings = append(findings, urDoctorFailure("This network's account was deleted. Run ur erase to erase what this computer keeps of it."))
		case network.LostPassOpens:
			findings = append(findings, urDoctorFailure("This computer lost its keys to a network. Run ur unlock: the pass you had then opens it."))
		case network.Reason == string(sidecar.SidecarReasonKeystoreLost):
			findings = append(findings, urDoctorFailure("This computer lost its keys to a network. Run ur keychain recover with your recovery code, or ur keychain start-over without it."))
		case network.State == "unenrolled" && 0 < len(network.KeptDevices):
			findings = append(findings, urDoctorFailure("This computer started over in network "+network.NetworkId.String()+" and isn't in it yet. Run ur login --network="+
				network.NetworkId.String()+", or ur keychain start-over --undo to bring the old device back."))
		case network.Reason == "parent_lost" || network.State == "unenrolled":
			findings = append(findings, urDoctorFailure("This network needs enrollment. Run ur setup."))
		case network.State == "locked" || network.Reason == "locked" || status.State == "locked":
			line := osKeyStoreWaitLine(osKeyStoreKind(status.KeyStore), osKeyStoreWait(status.KeyStoreWait), status.PassOpens)
			if line == "" {
				line = "Run ur unlock."
			}
			findings = append(findings, urDoctorFailure("This instance is locked. "+line))
		case network.SidecarId == nil:
			findings = append(findings, urDoctorFailure("Sign in with ur login."))
		}
	}
	policyIgnored := []string{}
	for _, network := range status.Networks {
		policyIgnored = append(policyIgnored, network.PolicyIgnored...)
	}
	if slices.Sort(policyIgnored); 0 < len(policyIgnored) {
		findings = append(findings, urDoctorNote("This ur ignores parts of the list of trusted compute providers that it can't read: "+
			strings.Join(slices.Compact(policyIgnored), ", ")+". What they offer isn't available here. Run ur update."))
	}
	for _, advice := range status.CredentialStoreAdvice {
		findings = append(findings, urDoctorFailure(advice))
	}
	return findings
}

// Narrow owner-only modes on the approved inode. Never follow a link or add an owner permission.
func (self *urDoctor) permissions(ctx context.Context) []urDoctorFinding {
	if self.env.goos == "windows" {
		return []urDoctorFinding{urDoctorNote("Windows uses the account's ACL for local data.")}
	}
	findings := []urDoctorFinding{}
	err := filepath.WalkDir(self.state, func(path string, entry fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			return err
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if !info.IsDir() && !info.Mode().IsRegular() {
			return nil
		}
		if !urDoctorOwned(info) {
			findings = append(findings, urDoctorFailure("Check ownership of "+path+". Ask the administrator to restore your access."))
			if info.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		mode := info.Mode().Perm() & 0700
		if info.Mode().IsRegular() && path != filepath.Join(self.state, "native-host", "ur-native-host") {
			mode &= 0600
		}
		if mode == info.Mode().Perm() {
			return nil
		}
		findings = append(findings, urDoctorFinding{message: path + " is open to others.", failure: true, preview: fmt.Sprintf("Narrow %s to %#o", path, mode), apply: func(ctx context.Context) error {
			file, err := os.Open(path)
			if err != nil {
				return err
			}
			defer file.Close()
			current, err := file.Stat()
			if err != nil {
				return err
			}
			if !os.SameFile(info, current) || !urDoctorOwned(current) {
				return errors.New("the file changed since preview")
			}
			return file.Chmod(current.Mode().Perm() & mode)
		}})
		return nil
	})
	if errors.Is(err, os.ErrNotExist) {
		return []urDoctorFinding{urDoctorNote("No local state yet. Run ur setup.")}
	}
	if err != nil {
		findings = append(findings, urDoctorFailure("Cannot inspect "+self.state+". Check ownership and permissions."))
	}
	return findings
}
