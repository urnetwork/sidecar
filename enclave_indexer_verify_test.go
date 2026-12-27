//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

package sidecar

// Which incarnation a member's device takes for the network's indexer (enclave_indexer_verify.go).

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A member's device takes for the network's indexer only the incarnation the log admitted, with this network's and this
// enclave's B, the indexer's role and services, and the identity its peer proved.
func TestEnclaveIndexerAnswerIsHeldToItsAdmission(t *testing.T) {
	formats := DefaultEnclaveFormatSettings()
	_, args := testEnclaveBootstrap(t)
	args.Role = protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER
	keys, _ := testEnclaveKeys(t)
	identity := testRandomSigningKey().PublicKey()
	hash := bridge.SigningKeyHash(identity)
	keys.IdentityPublicKey = hash[:]
	encode := func(mutate func(args *EnclaveBootstrapArgs)) []byte {
		changed := *args
		mutate(&changed)
		bootstrap, err := NewEnclaveBootstrap(&changed, formats)
		if err != nil {
			t.Fatal(err)
		}
		return bootstrap
	}
	for name, mutate := range map[string]func(result *protocol.EnclaveEvidenceResult, row *bridge.SidecarRow){
		"": func(*protocol.EnclaveEvidenceResult, *bridge.SidecarRow) {},
		"another network": func(result *protocol.EnclaveEvidenceResult, _ *bridge.SidecarRow) {
			result.Bootstrap = encode(func(args *EnclaveBootstrapArgs) { args.NetworkId = testConfigId("another network") })
		},
		"another enclave": func(result *protocol.EnclaveEvidenceResult, _ *bridge.SidecarRow) {
			result.Bootstrap = encode(func(args *EnclaveBootstrapArgs) { args.EnclaveId = testConfigId("another enclave") })
		},
		"an agents' enclave": func(result *protocol.EnclaveEvidenceResult, _ *bridge.SidecarRow) {
			result.Bootstrap = encode(func(args *EnclaveBootstrapArgs) { args.Role = protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS })
		},
		"no B":      func(result *protocol.EnclaveEvidenceResult, _ *bridge.SidecarRow) { result.Bootstrap = nil },
		"no answer": func(result *protocol.EnclaveEvidenceResult, _ *bridge.SidecarRow) { result.Answer = nil },
		"another admission": func(_ *protocol.EnclaveEvidenceResult, row *bridge.SidecarRow) {
			row.IdentityKeySha256 = bytes.Repeat([]byte{1}, 32)
		},
		"no mail receiver":    func(result *protocol.EnclaveEvidenceResult, _ *bridge.SidecarRow) { result.MailReceiverUp = false },
		"no search":           func(result *protocol.EnclaveEvidenceResult, _ *bridge.SidecarRow) { result.SearchUp = false },
		"a Harness beside it": func(result *protocol.EnclaveEvidenceResult, _ *bridge.SidecarRow) { result.HarnessServing = true },
		"other bound keys": func(result *protocol.EnclaveEvidenceResult, _ *bridge.SidecarRow) {
			result.Answer.Keys.IdentityPublicKey = bytes.Repeat([]byte{2}, 32)
		},
	} {
		result := &protocol.EnclaveEvidenceResult{Answer: &protocol.EnclaveEvidenceAnswer{Keys: proto.Clone(keys).(*protocol.EnclavePublicKeys)},
			Bootstrap: encode(func(*EnclaveBootstrapArgs) {}), MailReceiverUp: true, SearchUp: true}
		row := &bridge.SidecarRow{IdentityKeySha256: hash[:]}
		mutate(result, row)
		if _, err := enclaveIndexerAnswered(result, row, identity, args.NetworkId, args.EnclaveId, formats); (err == nil) != (name == "") {
			t.Errorf("%q: %v", name, err)
		}
	}
}

// Each member's device tells of the indexer from its designation on, who set it up and what it reads, and leaves out who
// runs it while that cannot be read. The provider a check saw is said of that incarnation alone.
func TestEnclaveIndexerNoticeIsToldWithoutItsProvider(t *testing.T) {
	net := newTestEnclaveNet(t)
	// a team's members read a day of notice
	net.withAclRows(func(rows *protocol.AclRows) {
		rows.Repos = append(rows.Repos, &protocol.AclRepo{RepoId: testConfigId("team record").Bytes(), Kind: protocol.RepoKind_REPO_KIND_TEAM_RECORD})
	})
	host, enclaveId := net.incarnation("indexer incarnation"), testConfigId("indexer enclave")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.indexerEnclaveAdmission(host, enclaveId))
	key := testConfigSealKey(3)
	statement := net.sealedIndexerSet(host, protocol.IndexerScope_INDEXER_SCOPE_NETWORK, key, protocol.IndexerService_INDEXER_SERVICE_MAIL)
	statement.SidecarId, statement.EnclaveId = nil, enclaveId.Bytes()
	services := ConfigIndexerServicesOpener(func(uint64) *EvsRepoKey { return key })
	device := &Sidecar{clock: &testEnclaveAdmitClock{Clock: RealClock{}, now: time.UnixMilli(net.timeMs)}}
	if notice, err := device.enclaveIndexerNotice(t.Context(), net.log.State(), services); err != nil || notice != nil {
		t.Fatalf("no indexer is designated, and the device tells of %+v, %v", notice, err)
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, statement)
	notice, err := device.enclaveIndexerNotice(t.Context(), net.log.State(), services)
	if err != nil || notice == nil || notice.EnclaveId != enclaveId || notice.SetUpBy != net.owner.sidecarId || notice.SetUpByMember == nil ||
		notice.Provider != "" || notice.Disclosure != "" ||
		time.Duration(notice.ReadsFromMillis-notice.DesignatedMillis)*time.Millisecond != DefaultEnclaveSettings().IndexerTeamReceptionDelay {
		t.Fatalf("the device tells of %+v, %v", notice, err)
	}
	if text := notice.Text(); !strings.Contains(text, notice.MailAccess) || !strings.Contains(text, notice.SetUpBy.String()) ||
		!strings.Contains(text, "cannot be read now") {
		t.Errorf("the words: %q", text)
	}
	notice.Provider, notice.Disclosure, notice.SetUpByName = EnclaveProviderCathedral, "A synthetic line.", "ana@studio.example"
	if text := notice.Text(); !strings.Contains(text, "at "+EnclaveProviderCathedral) || !strings.Contains(text, "A synthetic line.") ||
		!strings.Contains(text, "ana@studio.example") {
		t.Errorf("the words with a provider: %q", text)
	}

	component := &enclaveMailboxComponent{}
	component.keepProvider(host.sidecarId, EnclaveProviderCathedral)
	if component.keptProvider(host.sidecarId) != EnclaveProviderCathedral || component.keptProvider(NewId()) != "" || component.keptProvider(Id{}) != "" {
		t.Error("a provider is said of another incarnation than the one it was seen for")
	}
}

// Mail's status carries the notice beside what else it says, and says the rest where the notice cannot be made.
func TestMailClientStatusTellsOfTheIndexerEnclave(t *testing.T) {
	world := newMailClientTestWorld(t)
	world.enable()
	bound, _, _ := world.client.bound()
	told := &MailIndexerNotice{EnclaveId: NewId(), SetUpBy: NewId(), MailAccess: "It reads each member's new mail."}
	for name, answer := range map[string]struct {
		notice *MailIndexerNotice
		err    error
	}{"one": {notice: told}, "none": {}, "unreadable": {err: errors.New("no state")}} {
		binding := *bound
		binding.IndexerNotice = func(context.Context) (*MailIndexerNotice, error) { return answer.notice, answer.err }
		world.client.Bind(&binding)
		if status, err := world.client.Status(t.Context()); err != nil || !status.Enabled || status.IndexerNotice != answer.notice {
			t.Errorf("%s: %+v, %v", name, status, err)
		}
	}
}
