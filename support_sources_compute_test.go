//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

func TestSidecarSupportNetworkReadsVerifiedComputePolicy(t *testing.T) {
	// the network's settings are read whatever the release's switch says
	settings := validSidecarSettings()
	settings.Support.ServiceEnabled = false
	core := newSidecarBase(nil, settings)
	client, err := newSidecarSupportClient(core)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	requireUnread := func() {
		t.Helper()
		if got, err := client.currentSources().networkSettings(); got != nil || !errors.Is(err, ErrComputePolicyUnread) {
			t.Fatalf("unread network settings = %+v, %v", got, err)
		}
	}
	requireUnread()

	net := newTestConfigNet(t)
	log, err := NewConfigLog(testConfigLogSettings(), net.signedGenesis)
	if err != nil {
		t.Fatal(err)
	}
	if verdict, err := log.Apply(net.entries[0], net.source); err != nil || !verdict.Accepted() {
		t.Fatalf("initial base refused: %v, %v", verdict.Refusal, err)
	}
	serviceSettings := &protocol.ServiceSettings{AuthFeatures: uint32(AuthFeatureComputePolicy)}
	signedSettings := net.sign(net.owner, bridge.SignedType_SIGNED_SERVICE_SETTINGS, serviceSettings)
	head, err := NewConfigHead(map[string][]byte{
		ConfigHeadGenesisPath:         net.signedGenesis,
		ConfigHeadServiceSettingsPath: signedSettings,
	})
	if err != nil {
		t.Fatal(err)
	}
	heads := &testSupportNetworkHead{}
	config := &ConfigClient{
		args:          &ConfigClientArgs{NetworkId: net.networkId, Heads: heads},
		verifiedHeads: map[[sha256.Size]byte]*configVerifiedHead{},
	}
	config.configLog.Store(log)
	acl := &AclFollower{
		args: &AclFollowerArgs{
			Source: config,
			Heads:  heads,
			Engine: NewAclEngine(net.owner.sidecarId, nil, nil, nil),
		},
		ctx:            t.Context(),
		settings:       DefaultAclSettings(),
		log:            NewNoopLogger(),
		localInstalled: NewMonitorValue[*AclLocalPolicy](nil),
		keyWaits:       NewMonitorValue(false),
	}
	// A device reads its compute policy only as its standing follower's engine installed it for the verified state,
	// under the device's own identity (Sidecar.computePolicySnapshot).
	core.identity = &SidecarIdentity{NetworkId: net.networkId, SidecarId: net.owner.sidecarId}
	core.configFollower.Store(&SidecarConfigFollower{
		sidecar:     core,
		state:       NewMonitorValue(SidecarConfigFollowerStanding),
		client:      config,
		aclFollower: acl,
		aclEngine:   acl.args.Engine,
	})
	requireUnread()

	// Follow signed successors through one client so every read must see the freshly installed policy.
	rowsSource := &configClientRowsSource{client: config, ctx: t.Context(), rows: net.source.rows}
	defaults := SupportNetworkSettings{Egress: SupportEgressOn, Agents: true, Logs: true}
	indexer := &networkSupportIndexerSource{sidecar: core}
	if grant, err := indexer.SupportIndexerGrant(); grant != nil || !errors.Is(err, ErrComputePolicyUnread) {
		t.Fatalf("the indexer enclave's grant before the policy is read: %+v, %v", grant, err)
	}
	for _, step := range []struct {
		policy string
		want   SupportNetworkSettings
		// the network's grant for its indexer enclave, nil for none
		grant *SupportAutoGrant
	}{
		{want: defaults},
		{policy: `{"grants":[],"compute":{}}`, want: defaults},
		{policy: `{"grants":[],"compute":{"support":{"egress":"persons","agents":false}}}`,
			want: SupportNetworkSettings{Egress: SupportEgressPersons, Logs: true}},
		{policy: `{"grants":[],"compute":{"support":{"indexer":{"granted":1790000000,"expires":1792592000}}}}`,
			want: defaults, grant: &SupportAutoGrant{GrantedSeconds: 1_790_000_000, ExpiresSeconds: 1_792_592_000}},
		{policy: `{"grants":[],"compute":{"support":{"egress":"auto_only","logs":false}}}`,
			want: SupportNetworkSettings{Egress: SupportEgressAutoOnly, Agents: true}},
		{policy: `{"grants":[],"compute":{"support":{"egress":"off","agents":false,"logs":false}}}`,
			want: SupportNetworkSettings{Egress: SupportEgressOff}},
	} {
		if step.policy != "" {
			head, err = head.WithFile(ConfigHeadPolicyPath, []byte(step.policy))
			if err != nil {
				t.Fatal(err)
			}
		}
		head, err = head.WithFold([]ConfigFoldRecord{testConfigRecordAt(net.entries, net.n)}, net.n)
		if err != nil {
			t.Fatal(err)
		}
		writerState := net.log.State()
		version := writerState.Base().GetConfigVersion() + 1
		*heads = testSupportNetworkHead{version: version, head: head}
		digest, err := heads.digest()
		if err != nil {
			t.Fatal(err)
		}
		fold, err := net.log.foldRows(writerState, &bridge.ProjectionHeader{FoldedThrough: net.n})
		if err != nil {
			t.Fatal(err)
		}
		rows, err := CompileProjectionRows(head, fold)
		if err != nil {
			t.Fatal(err)
		}
		entry := net.editedBase(net.baseOverRows(net.owner, rows, net.n, version, writerState.threshold), func(header *bridge.ProjectionHeader) {
			header.ConfigHeadSha256 = digest[:]
		})
		net.source.settings[digest] = serviceSettings
		if verdict := net.push(entry); !verdict.Accepted() {
			t.Fatalf("writer refused config %d: %v", version, verdict.Refusal)
		}
		if verdict, err := log.Apply(entry, rowsSource); err != nil || !verdict.Accepted() {
			t.Fatalf("reader refused config %d: %v, %v", version, verdict.Refusal, err)
		}
		local, protected, err := acl.compileLocal(digest)
		if err != nil {
			t.Fatal(err)
		}
		acl.local.Store(&aclFollowerLocal{headSha256: digest, local: local, head: protected})
		if !acl.installWithLock(config.State()) {
			t.Fatalf("the ACL for config %d did not install", version)
		}
		if got, err := client.currentSources().networkSettings(); err != nil || got == nil || *got != step.want {
			t.Fatalf("network settings at config %d = %+v, %v, want %+v", version, got, err, step.want)
		}
		if grant, err := indexer.SupportIndexerGrant(); err != nil || (grant == nil) != (step.grant == nil) || grant != nil && *grant != *step.grant {
			t.Fatalf("the indexer enclave's grant at config %d = %+v, %v, want %+v", version, grant, err, step.grant)
		}
	}
	if state, err := client.State(); err != nil || state == nil || state.Open || state.Reason != SupportStateReleaseOff {
		t.Fatalf("support state with the release switch off = %+v, %v", state, err)
	}
}

// The protected head reader binds the complete head files to the digest in each signed base.
type testSupportNetworkHead struct {
	version uint64
	head    *ConfigHead
}

func (self *testSupportNetworkHead) digest() ([sha256.Size]byte, error) {
	files, err := self.head.ReadFiles()
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	encoded, err := json.Marshal(files)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256(encoded), nil
}

func (self *testSupportNetworkHead) ReadConfigHead(_ context.Context, version uint64, chain []byte) (*ConfigHead, error) {
	if version != self.version {
		return nil, ErrConfigHeadMismatch
	}
	digest, err := self.digest()
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(chain, digest[:]) {
		return nil, ErrConfigHeadMismatch
	}
	return self.head, nil
}
