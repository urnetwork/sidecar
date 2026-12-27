//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A request for sock:<name> asks for the socket's token under the ring's newest key, to dial, for the device alone. A
// public name, no name, and a device with no key file nothing; other targets are left alone.
func TestDirectoryRequestNamesASocket(t *testing.T) {
	ring, err := NewSocketKeyRing(evsTestId("network"), NewSocketKeyFile(), DefaultSocketKeyRingSettings())
	if err != nil {
		t.Fatal(err)
	}
	want, err := ring.Current().TokenPath("build/cache")
	if err != nil {
		t.Fatal(err)
	}
	params := &DaemonDirectoryRequestParams{Target: "sock:Build/Cache", Role: "dial"}
	if err := params.TokenSocketTarget(ring); err != nil {
		t.Fatal(err)
	}
	ask, err := params.Ask(nil, time.Now())
	if err != nil || !bytes.Equal(ask.Target.GetSocketToken(), want) || ask.Role != uint32(protocol.AclAction_ACL_ACTION_DIAL) || ask.ForMember {
		t.Fatalf("the request %+v: %v", ask, err)
	}
	for _, target := range []string{"sock:", "sock:tls/443/example.com", "sock:ur/api", "sock:a b"} {
		params := &DaemonDirectoryRequestParams{Target: target}
		if err := params.TokenSocketTarget(ring); !errors.Is(err, ErrDirectorySocketName) || len(params.SocketToken) != 0 {
			t.Errorf("%s: %v", target, err)
		}
	}
	if err := (&DaemonDirectoryRequestParams{Target: "sock:build/cache"}).TokenSocketTarget(nil); !errors.Is(err, ErrDirectorySocketKey) {
		t.Errorf("no key: %v", err)
	}
	repo := &DaemonDirectoryRequestParams{Target: "repo:" + NewId().String()}
	if err := repo.TokenSocketTarget(nil); err != nil || repo.Target == "" {
		t.Errorf("a repo: %v", err)
	}
}
