//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar

import (
	"context"
	"net/http"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// DnsWritesForTest is an agent's DNS writes on host as its tools make them, against a fake dns block.
type DnsWritesForTest struct {
	host    *Sidecar
	block   *testDnsBlock
	runId   Id
	agentId Id
}

// NewDnsWritesForTest gives host an api whose exchange and dns block answer in memory, and attaches the network's dns
// component as a client generation does. It registers nothing on the gate: that is the client's own part.
func NewDnsWritesForTest(t *testing.T, host *Sidecar) *DnsWritesForTest {
	t.Helper()
	networkId := host.Identity().NetworkId
	block := newTestDnsBlock(testDnsClientZone(networkId, 3))
	host.settings.DnsUrl = "https://dns.example"
	host.sidecarApi = newTestSidecarApi(t, testApiTransportFunc(func(request *http.Request) (*http.Response, error) {
		if request.URL.Path == "/oauth/token" {
			return syntheticResponse(request, http.StatusOK, `{"access_token":"`+testDnsClientToken+`","expires_in":900}`, nil), nil
		}
		return block.RoundTrip(request)
	}))
	installTestDpopSigner(t, host.sidecarApi)
	component := host.NewDnsComponent()
	t.Cleanup(component.Close)
	if err := component.Attach(&SidecarEnv{Ctx: t.Context(), Log: NewNoopLogger()}); err != nil {
		t.Fatal(err)
	}
	runId, agentId, err := standingRunForTest(t.Context(), host)
	if err != nil {
		t.Fatal(err)
	}
	return &DnsWritesForTest{host: host, block: block, runId: runId, agentId: agentId}
}

type testApiTransportFunc func(request *http.Request) (*http.Response, error)

func (self testApiTransportFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return self(request)
}

// Set asks host's gate for one dns_set, as the dns_set tool does. An *ApprovalPendingError where the person is asked.
func (self *DnsWritesForTest) Set(ctx context.Context, name string, value string) error {
	client, err := self.host.Dns()
	if err != nil {
		return err
	}
	stored, err := NewCanonicalAction(&protocol.CanonicalAction{Kind: uint32(SidecarActionDnsSet), DnsName: name, DnsType: "A", DnsValue: value})
	if err != nil {
		return err
	}
	action, err := NewSidecarAction(stored, SidecarRiskNormal, SidecarRiskNormal, &self.runId, &self.agentId)
	if err != nil {
		return err
	}
	action.Effect = client.RecordEffect(stored.Bytes, nil)
	if err := self.host.Authorize(ctx, action, nil); err != nil {
		return err
	}
	return action.Outcome.Err
}

// LoseTheNextAnswer has the block commit the next write under a key and drop its answer, as a cut connection does.
func (self *DnsWritesForTest) LoseTheNextAnswer() {
	self.block.stateLock.Lock()
	defer self.block.stateLock.Unlock()
	self.block.loseFirst = true
}

// Written counts the writes that the block committed.
func (self *DnsWritesForTest) Written() int {
	_, count := self.block.counts()
	return count
}

// Outcome is where the one use of approvalId stands on host.
func (self *DnsWritesForTest) Outcome(approvalId Id) (ApprovalOutcomeState, error) {
	ledger, err := self.host.ApprovalLedger()
	if err != nil {
		return "", err
	}
	state, err := ledger.State(approvalId)
	if err != nil || len(state.Reserves) == 0 {
		return "", err
	}
	outcome := state.Outcome(state.Reserves[0].ActionId)
	if outcome == nil {
		return "", nil
	}
	return outcome.State, nil
}
