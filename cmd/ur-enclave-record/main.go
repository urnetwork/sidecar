//go:build !js

// ur-enclave-record is the release builder's half of a recorded boot of the enclave image (enclave_recorded_boot.go):
// it writes the metadata a VM of the image starts with, and reads what the VM measured from its console. The VM is made
// and deleted by build's cloud/record-boot.zsh, under the builder's own account at the cloud. It holds no key and dials
// nothing. No browser runs it, and a page's builds have not all the machine's form (cloud_gcp_recorded.go).
//
//	ur-enclave-record launch <gcp|aws> <image version> <payload root sha256> <folder>
//	    writes ur-bootstrap, ur-nonce and ur-invite into folder, which must be there and hold none of them. They belong
//	    to nobody's network: the guest writes its evidence and ends at its enrollment
//	ur-enclave-record machine gcp <project> <zone> <machine type> <name> <image> <network> <folder>
//	    prints the machine for folder's launch as Google's instances.insert takes it: the one the apps make, with a
//	    blank data disk that goes with it
//	ur-enclave-record read <gcp|aws> <folder> <console>
//	    prints the boot's registers as JSON (EnclaveRecordedBoot)
//
// exit: 0 done; 1 refused or failed; 64 usage
//
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/urnetwork/sidecar"
)

const (
	exitOk      = 0
	exitRefused = 1
	exitUsage   = 64
)

// The longest console read: Google keeps about 1 MB of a VM's.
const maxConsoleByteCount = 16 << 20

var errUsage = errors.New("usage: ur-enclave-record launch <gcp|aws> <image version> <payload root sha256> <folder>\n" +
	"       ur-enclave-record machine gcp <project> <zone> <machine type> <name> <image> <network> <folder>\n" +
	"       ur-enclave-record read <gcp|aws> <folder> <console>")

// The metadata's names, each a file of the launch's folder.
var launchNames = []string{sidecar.EnclaveCloudMetadataBootstrap, sidecar.EnclaveCloudMetadataNonce, sidecar.EnclaveCloudMetadataInvite}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(arguments []string, stdout io.Writer, stderr io.Writer) int {
	err := errUsage
	switch {
	case len(arguments) == 5 && arguments[0] == "launch":
		err = writeLaunch(arguments[1], arguments[2], arguments[3], arguments[4])
	case len(arguments) == 9 && arguments[0] == "machine" && arguments[1] == sidecar.EnclaveProviderGcp:
		err = writeMachine(&sidecar.CloudGcpRecordedMachine{Project: arguments[2], Zone: arguments[3], MachineType: arguments[4],
			Name: arguments[5], Image: arguments[6], Network: arguments[7]}, arguments[8], stdout)
	case len(arguments) == 4 && arguments[0] == "read":
		err = readBoot(arguments[1], arguments[2], arguments[3], stdout)
	}
	switch {
	case err == nil:
		return exitOk
	case errors.Is(err, errUsage):
		fmt.Fprintln(stderr, err)
		return exitUsage
	}
	fmt.Fprintf(stderr, "ur-enclave-record: %v\n", err)
	return exitRefused
}

func writeLaunch(cloud string, imageVersion string, payloadRootHex string, folder string) error {
	payloadRoot, err := hex.DecodeString(payloadRootHex)
	if err != nil {
		return fmt.Errorf("the payload root %q is not hex", payloadRootHex)
	}
	launch, err := sidecar.NewEnclaveRecordedLaunch(cloud, imageVersion, payloadRoot)
	if err != nil {
		return err
	}
	for _, name := range launchNames {
		file, err := os.OpenFile(filepath.Join(folder, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		_, err = file.WriteString(launch.Metadata[name])
		if err := errors.Join(err, file.Close()); err != nil {
			return err
		}
	}
	return nil
}

// The launch that folder holds.
func readLaunch(cloud string, folder string) (*sidecar.EnclaveRecordedLaunch, error) {
	metadata := map[string]string{}
	for _, name := range launchNames {
		value, err := os.ReadFile(filepath.Join(folder, name))
		if err != nil {
			return nil, err
		}
		metadata[name] = string(value)
	}
	return sidecar.ParseEnclaveRecordedLaunch(cloud, metadata)
}

func writeMachine(machine *sidecar.CloudGcpRecordedMachine, folder string, stdout io.Writer) error {
	launch, err := readLaunch(sidecar.EnclaveProviderGcp, folder)
	if err != nil {
		return err
	}
	machine.Launch = launch
	body, err := machine.Body()
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "%s\n", body)
	return err
}

func readBoot(cloud string, folder string, consolePath string, stdout io.Writer) error {
	launch, err := readLaunch(cloud, folder)
	if err != nil {
		return err
	}
	file, err := os.Open(consolePath)
	if err != nil {
		return err
	}
	defer file.Close()
	console, err := io.ReadAll(io.LimitReader(file, maxConsoleByteCount+1))
	if err != nil {
		return err
	}
	if maxConsoleByteCount < len(console) {
		return fmt.Errorf("%s is past %d MiB", consolePath, maxConsoleByteCount>>20)
	}
	boot, err := sidecar.ReadEnclaveRecordedBoot(launch, console)
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(stdout)
	encoder.SetIndent("", "  ")
	return encoder.Encode(boot)
}
