//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

package sidecar

import (
	"context"
	"encoding/json"
	"strings"
)

var _ threadDevices = (*harnessSidecarThreads)(nil)
var _ threadDeviceNames = (*harnessSidecarThreads)(nil)

// See threadDeviceNames.
func (self *harnessSidecarThreads) threadDeviceNames(ctx context.Context) (map[Id]string, error) {
	return self.sidecar.computeConfigSidecarNames(ctx)
}

// See threadDeviceNames.
func (self *harnessSidecarThreads) threadEnclaveName(ctx context.Context, device Id) string {
	name, err := self.sidecar.remoteHarnessNameOf(ctx, device)
	if err != nil {
		return ""
	}
	enclave, _ := strings.CutPrefix(name, "enclave:")
	if enclave == name {
		return ""
	}
	return enclave
}

// This device's id on the network.
func (self *harnessSidecarThreads) threadDevice() Id {
	if identity := self.sidecar.Identity(); identity != nil {
		return identity.SidecarId
	}
	return Id{}
}

// Sends the person's choice on the link their devices manage each other's runs with. The link ends with the act: the
// thread itself reaches this device through the record. On a computer that runs ur it goes to their own enclaves alone.
func (self *harnessSidecarThreads) threadAct(ctx context.Context, device, agent Id, act *HarnessRemoteThread) (json.RawMessage, error) {
	params, err := json.Marshal(act)
	if err != nil {
		return nil, err
	}
	name, err := self.sidecar.remoteHarnessNameOf(ctx, device)
	if err != nil {
		return nil, err
	}
	life, end := context.WithCancel(ctx)
	defer end()
	link, err := self.sidecar.openHarnessManagementAs(life, self.sidecar.ownEnclavePermit(life), name)
	if err != nil {
		return nil, err
	}
	defer link.Close()
	return link.PersonAct(ctx, agent, HarnessRpcThread, params)
}

// The roster name of the harness that writes as device: a device's own, or the enclave's it is an incarnation of. It
// probes neither.
func (self *Sidecar) remoteHarnessNameOf(ctx context.Context, device Id) (string, error) {
	selected := "device:" + device.String()
	list, targets, _, err := self.remoteHarnessList(ctx, remoteHarnessNoProbe)
	if err != nil {
		return "", err
	}
	return list.joinName(selected, targets)
}

// Selects no harness, so a read of the roster probes none.
const remoteHarnessNoProbe = "none"
