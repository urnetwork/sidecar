//go:build linux && ur_enclave

package main

import (
	"context"
	"encoding/hex"
	"os"
	"testing"

	"github.com/urnetwork/sidecar"
)

// --launch=env reads the per-VM token, the enclave's id and its broker's url once (QD-1703) and takes every UR_ENCLAVE_
// variable out of the environment, so nothing the daemon starts inherits them, while the launch source keeps what was
// read.
func TestUrEnclaveBootLaunchEnvClears(t *testing.T) {
	other := sidecar.EnclaveLaunchVariablePrefix + "OTHER"
	enclaveId := "00112233445566778899aabbccddeeff"
	t.Setenv(sidecar.EnclaveLaunchVmTokenVariable, "not-a-token")
	t.Setenv(sidecar.EnclaveLaunchEnclaveIdVariable, enclaveId)
	t.Setenv(sidecar.EnclaveLaunchBrokerUrlVariable, "https://compute.example")
	t.Setenv(other, "x")
	t.Setenv("UR_INSTANCE", "kept")
	source, err := urEnclaveBootLaunch(urEnclaveBootLaunchEnv, sidecar.DefaultEnclaveSettings().Guest)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{sidecar.EnclaveLaunchVmTokenVariable, sidecar.EnclaveLaunchEnclaveIdVariable, sidecar.EnclaveLaunchBrokerUrlVariable, other} {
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
	if string(input.VmToken) != "not-a-token" || hex.EncodeToString(input.EnclaveId) != enclaveId ||
		input.BrokerUrl != "https://compute.example" || len(input.Bootstrap) != 0 || len(input.Extra) != 1 || input.Extra[0] != other {
		t.Errorf("read token %q, enclave %x, broker %q, %d bytes of B, extra %v", input.VmToken, input.EnclaveId, input.BrokerUrl,
			len(input.Bootstrap), input.Extra)
	}
}
