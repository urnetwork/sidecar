package handler

// A missing choice must never release the enclave's current month. Exercise the same frame used by the route.

import (
	"net/http"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Only an explicit boolean can change the reserve, even with a valid enclave id.
func TestComputeReserveRequiresAnExplicitChoice(t *testing.T) {
	route := testComputeApiRoute(t, http.MethodPost, "/compute/reserve")
	caller := testComputeMemberDevice(bridge.MemberRole_MEMBER_ROLE_OWNER)
	for _, body := range []string{
		`{"enclave_id":"01234567-89ab-cdef-0123-456789abcdef"}`,
		`{"enclave_id":"01234567-89ab-cdef-0123-456789abcdef","on":null}`,
		`{"enclave_id":"01234567-89ab-cdef-0123-456789abcdef","on":"false"}`,
		`{"on":false}`,
	} {
		answer := route.Serve(t.Context(), caller, nil, []byte(body))
		if code, _ := testComputeApiCode(t, answer); answer.Status != http.StatusBadRequest || code != ComputeApiRefusalBadRequest {
			t.Errorf("%s answered %d %s", body, answer.Status, code)
		}
	}
}
