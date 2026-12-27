//go:build sidecar_testhooks

// A format of a later release is no first head's default (§16.6's later row): the release that adds it still starts a
// network with version 1's four features alone.

package sidecar

import (
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A network's first head turns on the formats of authFeaturesFirstHead alone, though this release implements a later
// one.
func TestAuthFeatureFirstHeadKeepsALaterFormatOff(t *testing.T) {
	const later = AuthFeature(1 << 11)
	restore := AddLaterAuthFeatureForTest("later_format", later)
	defer restore()
	if AuthFeaturesImplemented()&later == 0 || later.String() != "later_format" {
		t.Fatalf("this release does not implement the later format: %s", AuthFeaturesImplemented())
	}
	net := newTestConfigNet(t)
	bare, err := NewConfigHead(map[string][]byte{ConfigHeadGenesisPath: net.signedGenesis})
	if err != nil {
		t.Fatal(err)
	}
	sign := func(purpose string, signedType bridge.SignedType, body []byte) (*bridge.Signed, error) {
		return &bridge.Signed{
			Body: body, SignerId: net.owner.sidecarId.Bytes(), Type: uint32(signedType),
			Signature: net.owner.signingKey().Sign(purpose, signedType, body),
		}, nil
	}
	head, err := configHeadWithAuthFeatures(bare, sign, AuthFeaturesImplemented())
	if err != nil {
		t.Fatal(err)
	}
	settings, _, err := head.ServiceSettings()
	if err != nil {
		t.Fatal(err)
	}
	if on := AuthFeature(settings.GetAuthFeatures()); on != authFeaturesFirstHead {
		t.Errorf("the first head turns on %s, not %s", on, authFeaturesFirstHead)
	}
	restore()
	if AuthFeaturesImplemented()&later != 0 || later.String() != "bit11" {
		t.Errorf("the later format outlived its restore: %s", AuthFeaturesImplemented())
	}
}
