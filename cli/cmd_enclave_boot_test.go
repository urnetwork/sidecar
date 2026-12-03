//go:build linux && ur_enclave

package main

import (
	"context"
	"os"
	"testing"

	"github.com/urnetwork/sidecar"
)

// --launch=env reads B and the per-VM token once and takes every UR_ENCLAVE_ variable out of the environment, so
// nothing the daemon starts inherits them, while the launch source keeps what was read.
func TestUrEnclaveBootLaunchEnvClears(t *testing.T) {
	other := sidecar.EnclaveLaunchVariablePrefix + "OTHER"
	t.Setenv(sidecar.EnclaveLaunchBootstrapVariable, "AAEC")
	t.Setenv(sidecar.EnclaveLaunchVmTokenVariable, "not-a-token")
	t.Setenv(other, "x")
	t.Setenv("UR_INSTANCE", "kept")
	source, err := urEnclaveBootLaunch(urEnclaveBootLaunchEnv, sidecar.DefaultEnclaveSettings().Guest)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{sidecar.EnclaveLaunchBootstrapVariable, sidecar.EnclaveLaunchVmTokenVariable, other} {
		if _, ok := os.LookupEnv(name); ok {
			t.Errorf("%s is still in the environment", name)
		}
	}
	if value, ok := os.LookupEnv("UR_INSTANCE"); !ok || value != "kept" {
		t.Error("a variable that is not the launch input's was taken out")
	}
	input, err := source.ReadLaunch(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if string(input.VmToken) != "not-a-token" || len(input.Bootstrap) != 3 || len(input.Extra) != 1 || input.Extra[0] != other {
		t.Errorf("read %d bytes of B, token %q, extra %v", len(input.Bootstrap), input.VmToken, input.Extra)
	}
}
