//go:build sidecar_testhooks && !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

package sidecar

import (
	"context"
	"testing"
)

// The person's support switches as an agents' enclave reads them from its sponsor's vault.
type enclaveSupportPersonForTest struct {
	memberSupportPersonSource
	read func(context.Context) (*EnclaveDaemonSponsorSettings, error)
}

// See SupportPersonSource.
func (self *enclaveSupportPersonForTest) SupportPerson(ctx context.Context) (*SupportPersonKey, error) {
	settings, err := self.read(ctx)
	if err != nil {
		return nil, err
	}
	value, held := settings.Harness.Key(supportPersonConfigKey)
	if !held {
		return nil, nil
	}
	return parseSupportPersonKey(value)
}

// Has core, an agents' enclave a test admitted and runs without the daemon a measured boot starts, read its person's
// support switches as that daemon does: from the vault of the member its admission names, by the daemon's own reader
// (EnclaveDaemonSponsorReader). Only where core finds its sponsor changes, never a switch or a check.
func ReadSupportSponsorForTest(t testing.TB, core *Sidecar, enclaveId Id) {
	t.Helper()
	if !testing.Testing() {
		panic("ReadSupportSponsorForTest runs only in a test binary")
	}
	identity := core.Identity()
	if identity == nil {
		t.Fatal("the enclave has no identity")
	}
	read, err := core.EnclaveDaemonSponsorReader(enclaveId, identity.SidecarId)
	if err != nil {
		t.Fatalf("open the enclave's reader of its sponsor's settings: %v", err)
	}
	client, err := core.Support()
	if err != nil {
		t.Fatalf("open the enclave's support client: %v", err)
	}
	sources := *client.currentSources().SupportSources
	sources.Person = &enclaveSupportPersonForTest{memberSupportPersonSource: memberSupportPersonSource{sidecar: core}, read: read}
	client.SetSources(&sources)
}
