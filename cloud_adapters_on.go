//go:build !ios_extension && !js

// The clouds' adapters as a program with its own connections has them: over the Sidecar's keychain, with the host's key
// store. ur.io's page has none of its own: another program runs them for it (cloud_program.go).

package sidecar

import (
	"context"
	"time"
)

// The AWS adapter over this Sidecar's keychain, with hardware as its key store where the host has one: what ur's daemon
// and the apps register for the wizard (cli/cloud_aws.go).
func (self *Sidecar) NewCloudAwsAdapterOn(hardware CloudSigningKeyStore) (CloudAdapter, error) {
	secrets := self.currentCoreSecrets()
	if secrets == nil {
		return nil, ErrSidecarNoIdentity
	}
	settings := self.settings.Cloud
	keyring, err := NewCloudKeyring(&CloudKeyringArgs{Secrets: secrets, Hardware: hardware, Now: self.clock.Now, Settings: settings})
	if err != nil {
		return nil, err
	}
	return NewCloudAwsAdapter(&CloudAwsAdapterArgs{
		Keyring: keyring, Credentials: NewCloudCredentialStore(secrets), Client: cloudTestClient(settings.awsTransport),
		Now: self.clock.Now, Settings: settings, Wait: func(ctx context.Context, delay time.Duration) error {
			return waitCloudDelay(ctx, self.clock, delay)
		},
	})
}

// The GCP adapter on this Sidecar: its keys and credentials in the core keychain namespace, as the wizard's
// (NewCloudWizardOn), hardware the host's signer where it has one, the Sidecar's cloud and OAuth settings, and the
// desktop's loopback for the sign-in.
func (self *Sidecar) NewCloudGcpAdapterOn(hardware CloudSigningKeyStore) (CloudAdapter, error) {
	secrets := self.currentCoreSecrets()
	if secrets == nil {
		return nil, ErrSidecarNoIdentity
	}
	settings := self.settings.Cloud
	keyring, err := NewCloudKeyring(&CloudKeyringArgs{Secrets: secrets, Hardware: hardware, Now: self.clock.Now, Settings: settings})
	if err != nil {
		return nil, err
	}
	sidecarId := func() (Id, error) {
		identity := self.currentIdentity()
		if identity == nil {
			return Id{}, ErrSidecarNoIdentity
		}
		return identity.SidecarId, nil
	}
	adapter, err := NewCloudGcpAdapter(&CloudGcpAdapterArgs{
		Keyring: keyring, Credentials: NewCloudCredentialStore(secrets), SidecarId: sidecarId, Clock: self.clock,
		HttpClient: cloudTestClient(settings.gcpTransport), MtlsTransport: settings.gcpMtlsTransport,
		Oauth: self.settings.Oauth, Settings: settings,
	})
	if err != nil {
		return nil, err
	}
	return adapter, nil
}

// This program's own adapters, but for a cloud that has none on this Sidecar.
func (self *Sidecar) ownCloudAdapters() map[string]CloudAdapter {
	adapters := map[string]CloudAdapter{}
	if aws, err := self.NewCloudAwsAdapterOn(nil); err == nil {
		adapters[CloudAws] = aws
	}
	if gcp, err := self.NewCloudGcpAdapterOn(nil); err == nil {
		adapters[CloudGcp] = gcp
	}
	return adapters
}
