//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The device's key for a stack (D-ENC-21; question storage-plan-cloud-kept-key): one P-256 key per stack, made on this
// device and never leaving it, behind an optional hardware signer (the Secure Enclave on Apple, StrongBox or the
// platform keystore on Android; cli/cloud_key_darwin.go), else a software key in the network's core keychain
// namespace. Its self-signed CA, one per stack with OU the stack id, is cloud_ca.go's; the CA certificate, public, is
// kept beside the key so the same CA serves every leaf. testHookSecret sees the software key at its creation and at
// each read.

package sidecar

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

// The core keychain namespace's record prefixes of a stack's software key and CA certificate.
const (
	cloudKeyRecordPrefix = "cloud_key/"
	cloudCaRecordPrefix  = "cloud_ca/"
)

// The key store has no key for the stack and was not asked to make one.
var ErrCloudKeyAbsent = errors.New("this device holds no key for the stack")

// A hardware signer for a stack's key, where the device has one: the key is made inside it and never leaves it, and
// the person's presence is not asked for each use (the kept credential signs in the background).
type CloudSigningKeyStore interface {
	// The stack's P-256 signer, made when create is set and none exists; ErrCloudKeyAbsent otherwise.
	CloudSigner(stackId Id, create bool) (crypto.Signer, error)
	// Drops the stack's key. Nothing there is not an error.
	DeleteCloudSigner(stackId Id) error
}

// What a keyring runs on.
type CloudKeyringArgs struct {
	// The network's core keychain namespace: the software key and the CA certificate.
	Secrets SidecarSecrets
	// The hardware signer, nil where the device has none.
	Hardware CloudSigningKeyStore
	// The clock the CA's window starts from.
	Now func() time.Time
	// Nil is DefaultCloudSettings.
	Settings *CloudSettings
}

// The device's per-stack keys and CAs.
type CloudKeyring struct {
	args     *CloudKeyringArgs
	settings *CloudSettings
}

// A keyring on args.
func NewCloudKeyring(args *CloudKeyringArgs) (*CloudKeyring, error) {
	if args == nil || args.Secrets == nil || args.Now == nil {
		return nil, fmt.Errorf("%w: a keyring needs its keychain and clock", ErrCloud)
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultCloudSettings()
	}
	return &CloudKeyring{args: args, settings: settings}, nil
}

// The record names of stackId's key and CA certificate.
func cloudKeyRecordNames(stackId Id) (string, string) {
	key := hex.EncodeToString(stackId[:])
	return cloudKeyRecordPrefix + key, cloudCaRecordPrefix + key
}

// The stack's signer, made when create is set and none exists.
func (self *CloudKeyring) Signer(stackId Id, create bool) (crypto.Signer, error) {
	if stackId == (Id{}) {
		return nil, fmt.Errorf("%w: no stack", ErrCloud)
	}
	if self.args.Hardware != nil {
		return self.args.Hardware.CloudSigner(stackId, create)
	}
	keyName, _ := cloudKeyRecordNames(stackId)
	der, err := self.args.Secrets.Get(keyName)
	switch {
	case err == nil:
		defer clear(der)
		testHookSecret("cloud_device_key", der)
		key, err := x509.ParsePKCS8PrivateKey(der)
		if err != nil {
			return nil, fmt.Errorf("%w: the stack's key does not read", ErrCloud)
		}
		signer, ok := key.(*ecdsa.PrivateKey)
		if !ok || signer.Curve != elliptic.P256() {
			return nil, fmt.Errorf("%w: the stack's key is not P-256", ErrCloud)
		}
		return signer, nil
	case !errors.Is(err, ErrSidecarStoreAbsent):
		return nil, err
	case !create:
		return nil, ErrCloudKeyAbsent
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), cryptorand.Reader)
	if err != nil {
		return nil, err
	}
	der, err = x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	defer clear(der)
	testHookSecret("cloud_device_key", der)
	if err := self.args.Secrets.Put(keyName, der); err != nil {
		return nil, err
	}
	return key, nil
}

// The stack's CA issuer: the one kept, else a new self-signed CA over the stack's key, made when create is set.
func (self *CloudKeyring) Issuer(stackId Id, create bool) (*CloudCaIssuer, error) {
	signer, err := self.Signer(stackId, create)
	if err != nil {
		return nil, err
	}
	args := &CloudCaIssuerArgs{StackId: stackId, Signer: signer, Settings: self.settings.Ca}
	_, caName := cloudKeyRecordNames(stackId)
	der, err := self.args.Secrets.Get(caName)
	switch {
	case err == nil:
		return OpenCloudCaIssuer(args, der)
	case !errors.Is(err, ErrSidecarStoreAbsent):
		return nil, err
	case !create:
		return nil, ErrCloudKeyAbsent
	}
	now := self.args.Now()
	issuer, err := NewCloudCaIssuer(args, now, now.Add(self.settings.CaLifetime))
	if err != nil {
		return nil, err
	}
	if err := self.args.Secrets.Put(caName, issuer.CertificateDer()); err != nil {
		return nil, err
	}
	return issuer, nil
}

// The device's identity for the stack, its CA made when create is set: what AddIdentity gives the cloud and the stack
// record lists by fingerprint.
func (self *CloudKeyring) Identity(stackId Id, sidecarId Id, create bool) (*CloudDeviceIdentity, error) {
	issuer, err := self.Issuer(stackId, create)
	if err != nil {
		return nil, err
	}
	der := issuer.CertificateDer()
	sum := sha256.Sum256(der)
	return &CloudDeviceIdentity{SidecarId: sidecarId, CaCertificateDer: der, CertificateSha256: hex.EncodeToString(sum[:])}, nil
}

// Drops the stack's key and CA certificate, as the stack's delete or this device's removal from it does.
func (self *CloudKeyring) Delete(stackId Id) error {
	keyName, caName := cloudKeyRecordNames(stackId)
	if self.args.Hardware != nil {
		if err := self.args.Hardware.DeleteCloudSigner(stackId); err != nil {
			return err
		}
	}
	if err := self.args.Secrets.Delete(keyName); err != nil {
		return err
	}
	return self.args.Secrets.Delete(caName)
}
