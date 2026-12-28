//go:build sidecar_e2e && sidecar_testhooks && !ios_extension && !sidecar_http && (darwin || linux)

package sidecar

import (
	"errors"
	"slices"
)

// Installs a scripted router before the fixture starts any Sidecar. Each
// device's Harness and recorder read it from the ordinary component.
func SetHarnessVaultTestRouter(factory func() (InferRouter, error)) (func(), error) {
	prior := sidecarComputeRegistrations
	registrations := slices.Clone(prior)
	for i, registration := range registrations {
		if registration.name != computeInferComponentName {
			continue
		}
		registrations[i] = newSidecarComputeRegistration(computeInferComponentName, func(*Sidecar) (*sidecarInfer, error) {
			router, err := factory()
			if err != nil {
				return nil, err
			}
			inference, ok := router.(*inferRouter)
			if !ok {
				return nil, errors.New("the vault fixture needs a scripted inference router")
			}
			return &sidecarInfer{router: inference}, nil
		}, nil)
		sidecarComputeRegistrations = registrations
		return func() { sidecarComputeRegistrations = prior }, nil
	}
	return nil, errors.New("the inference component is not registered")
}

// How many messages of other agents sidecar holds for the runs that are open on it, until each run's next request.
func HarnessHeldMessageCountForTest(sidecar *Sidecar) (int, error) {
	harness, err := sidecar.Harness()
	if err != nil {
		return 0, err
	}
	inbox, ok := harness.untaken.(*agentsHarnessInbox)
	if !ok {
		return 0, errors.New("the harness holds no agents' messages")
	}
	inbox.stateLock.Lock()
	defer inbox.stateLock.Unlock()
	count := 0
	for _, held := range inbox.held {
		count += len(held)
	}
	return count, nil
}

// The entry of an open run in this device's registry, for a test that reads it across a restart.
func HarnessVaultTestOpenRunFile(sidecar *Sidecar, runId Id) (SidecarStore, string, error) {
	store, err := sidecar.LocalStore().Directory(harnessComponentName, harnessComponentName)
	return store, harnessOpenRunName(runId), err
}

// Binds the local fixture's config poster before it registers a native agent.
func SetHarnessVaultTestStatementPoster(sidecar *Sidecar, poster EvsFileStatementFunction) (func(), error) {
	evs := sidecar.EvsClient()
	if evs == nil || poster == nil {
		return nil, errors.New("the vault fixture needs an EVS client and statement poster")
	}
	prior := evs.args.FileStatement
	evs.args.FileStatement = poster
	return func() { evs.args.FileStatement = prior }, nil
}
