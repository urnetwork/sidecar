//go:build !js && !ios && !android && !sdk_mobile_bind

// The one sign-in an agent's program may make (§5.8, §16.9; owner decisions 49, 1171 and 1173). `enroll` needs the
// person's own yes, which a process below an agent's harness can't give. But a cloud environment for coding agents
// signs its machine in from the session's own start, below the harness: `ur connect --token-file <path> --ephemeral`.
// That call is let through on an empty machine alone:
//
//	hosts none      the daemon hosts no network, and no network is named (urDaemonNetwork.enroll)
//	never had one   no instance's folder of this person holds a sidecar.json or a network's tree, beside this daemon's or
//	                where the system's account has its home, whatever HOME says. A sign-out leaves the sidecar.json, and a
//	                daemon that keeps its keys on disk writes one before its first network: the disk doesn't tell the two
//	                apart, and both count as a machine that had one
//	once            the claim, a file in the daemon's folder, made before the key is sent: a second sign-in finds it, also
//	                one that starts at the same moment, and also after the daemon was started again
//	ephemeral       the server's own answer says that the key makes an ephemeral device, whatever the call says
//	                (SidecarEnrollCredential.FirstEphemeral)
//
// The claim then keeps which network the machine is in, and `ur hook` says it at the start of each session, where a
// person can see a wrong one. Where the server had made a lasting device and it could not be removed again, the claim
// keeps that instead, and no second sign-in follows.
//
// What stays open: text from a stranger can still make an agent join a wrong network on an empty machine, and what the
// agent stores there then goes to that network. And these are files of the same person: a program that hides or removes
// them passes. The check stops misuse by an agent, not a hostile program.

package sidecar

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
)

// The network an ephemeral machine is in, in the daemon's folder: the claim while it is empty.
const daemonEphemeralNetworkName = "ephemeral-network.json"

// The most bytes of it that are read.
const daemonEphemeralNetworkMaxByteCount = 4096

// An agent's program tried to sign in a machine that is not empty. Is ErrDaemonMethodPersonOnly too.
var ErrDaemonFirstSignIn = fmt.Errorf("%w. By itself an agent's program signs in only an ephemeral machine that never had a network, with a key for an ephemeral device. On such a machine ur needs a new, empty state folder: this one, or one beside it, was used before", ErrDaemonMethodPersonOnly)

// The network an ephemeral machine was signed in to.
type DaemonEphemeralNetwork struct {
	NetworkId Id `json:"network_id"`
	// As the server gave it with the device's token, on one line; its owner chose it. Empty for none.
	Name string `json:"name,omitempty"`
	// The machine is not in the network: a sign-in was given up, and this device of it could not be removed there.
	LeftClientId *Id `json:"left_client_id,omitempty"`
}

// Claims this daemon's folder for an agent's sign-in, or ErrDaemonFirstSignIn where the machine is not empty. release
// takes the claim back, for a sign-in that failed.
func (self *Daemon) ClaimFirstSignIn() (release func(), err error) {
	parents := []string{filepath.Dir(self.settings.StateDirectory)}
	if home := self.accountHome(); home != "" {
		directory, err := sidecarStateDirectoryFor(self.settings.Instance, runtime.GOOS, func(name string) string {
			if name == "LOCALAPPDATA" {
				return filepath.Join(home, "AppData", "Local")
			}
			return ""
		}, func() (string, error) { return home, nil })
		if err != nil {
			return nil, ErrDaemonFirstSignIn
		}
		parents = append(parents, filepath.Dir(directory))
	}
	for _, parent := range parents {
		if instanceHeldNetwork(parent) {
			return nil, ErrDaemonFirstSignIn
		}
	}
	path := filepath.Join(self.settings.StateDirectory, daemonEphemeralNetworkName)
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return nil, ErrDaemonFirstSignIn
	}
	if err != nil {
		return nil, fmt.Errorf("the sign-in could not be noted: %w", err)
	}
	if err := file.Close(); err != nil {
		return nil, fmt.Errorf("the sign-in could not be noted: %w", err)
	}
	return func() { os.Remove(path) }, nil
}

// Keeps which network this ephemeral machine is in. Replaces what was there whole.
func (self *Daemon) KeepEphemeralNetwork(network *DaemonEphemeralNetwork) error {
	data, err := json.Marshal(network)
	if err != nil {
		return err
	}
	temporary, err := os.CreateTemp(self.settings.StateDirectory, "."+daemonEphemeralNetworkName+".*")
	if err != nil {
		return err
	}
	defer os.Remove(temporary.Name())
	if _, err = temporary.Write(append(data, '\n')); err == nil {
		err = temporary.Sync()
	}
	if closeErr := temporary.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(temporary.Name(), filepath.Join(self.settings.StateDirectory, daemonEphemeralNetworkName))
}

// The network the ephemeral machine whose daemon's folder is stateDirectory was signed in to, or false.
func DaemonEphemeralNetworkOf(stateDirectory string) (*DaemonEphemeralNetwork, bool) {
	file, err := os.Open(filepath.Join(stateDirectory, daemonEphemeralNetworkName))
	if err != nil {
		return nil, false
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, daemonEphemeralNetworkMaxByteCount))
	if err != nil {
		return nil, false
	}
	network := &DaemonEphemeralNetwork{}
	if json.Unmarshal(data, network) != nil || network.NetworkId == (Id{}) {
		return nil, false
	}
	network.Name = sidecarNetworkLine(network.Name)
	return network, true
}

// The home folder of the account this process runs as, by the system's own list; empty where it has none, as a
// container's numbered user.
func (self *Daemon) accountHome() string {
	if self.settings.AccountHome != nil {
		return self.settings.AccountHome()
	}
	account, err := user.Current()
	if err != nil {
		return ""
	}
	return account.HomeDir
}

// Whether an instance's folder in parent has held a network. One that can't be read counts as one that has.
func instanceHeldNetwork(parent string) bool {
	entries, err := os.ReadDir(parent)
	if err != nil {
		return !errors.Is(err, fs.ErrNotExist)
	}
	for _, entry := range entries {
		if !entry.IsDir() && entry.Type()&fs.ModeSymlink == 0 {
			continue
		}
		for _, name := range []string{stateJsonPath, networkTreeName} {
			if _, err := os.Lstat(filepath.Join(parent, entry.Name(), name)); !errors.Is(err, fs.ErrNotExist) {
				return true
			}
		}
	}
	return false
}

// The name the server gave this sidecar's network with its token, on one line; empty before an enrollment and while
// the keychain cannot be read. Its owner chose it, and it may be another network's too: show the id beside it.
func (self *Sidecar) TokenNetworkName() string {
	networkId := self.enrolledNetworkId()
	if self.instance == nil || networkId == nil {
		return ""
	}
	byJwt, err := loadSidecarByJwt(self.instance.secrets(*networkId, sidecarCoreSecretsNamespace))
	if err != nil {
		return ""
	}
	return sidecarTokenNetworkName(byJwt)
}
