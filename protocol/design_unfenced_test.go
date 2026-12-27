// What the package declares that no fence in DESIGN.md does, written as a fence would be, so one parser and one
// comparison hold it: a field or value changed here without changing the proto, or there without changing this, fails
// TestDeclarationsMatchTheirFences. This is the repository's own addition to the design's wire, so a reviewer reads
// it here, and a new field of one of these has to pass through this file on its way to a release. Where a server
// reads the field, it needs its §2.8 row first (I-18), which §22.7's guard holds it to.
//
// The design gives most of these as field lists or names without numbers. They take numbers in the order written,
// which the answers to the questions that asked, among them protos-bridge-unwritten-numbers,
// protos-services-unwritten-numbers, keys-wire-route-bodies, mail-proto-format-readings and plan-TLS-small-readings,
// ratify as landed. They freeze with their formats, and as design-records writes each into the design as a fence, it
// leaves this file.
//
// During the draft its compute entries are the exception (S-GOV-8, QD-1677): a difference in a declaration of compute's
// own files (testComputeProtoFiles) or in what testComputeEntryNames names, and a declaration a compute file adds with no
// line here, is reported rather than failed, until compute-amendments-fold (QD-1483) reconciles code and fences once
// (design_fence_report_test.go). Everything else here fails as it always has.

package protocol

import (
	"fmt"
	"maps"
	"slices"
)

// Each block names its file, as a fence does, and each declaration says where the design writes it. A declaration
// that gains a real fence is then written twice, which says to take it out of here.
const testUnfencedFence = `
// sidecar/protocol/attest.proto
// DESIGN-COMPUTE.md §5.4's freshness tickets, which it gives as field lists without numbers: deterministic protobuf in
// attest.proto by compute-plan-ticket-distribution's answer (QD-1379), numbered in the order written (ATTEST-M12-01).
message ComputePolicyTicketBatch { bytes batch_id = 1; int64 signed_at_ms = 2; int64 expires_ms = 3; }
message ComputePolicyTicket {
  uint32 format = 1; ComputePolicyTicketBatch batch = 2; uint64 policy_version = 3; int64 not_before_ms = 4;
  int64 not_after_ms = 5;
}
message ComputePolicyTicketFile { bytes ticket = 1; bytes signature = 2; }
// sidecar/protocol/compute_disclosure.proto
// DESIGN-COMPUTE.md §2.8's network acknowledgment, which the design gives as a field list without numbers: numbered in
// the order written, then the signing device and the AuthPin it signed at, the plan's proposal for "when it signed"
// (CTRUST-M12-02).
message DisclosureAck {
  bytes network_id = 1; string disclosure_id = 2; uint32 version = 3; string locale = 4; uint32 revision = 5;
  bytes member_id = 6; bytes sidecar_id = 7; AuthPin auth_pin = 8;
}
// sidecar/protocol/harness.proto
// DESIGN-COMPUTE.md §7.10's and §12.5's attach origin, which the design gives as a field list without numbers: numbered
// in the order written (HARN-M14-01), the device target HARN-M14-11 gives it joining after them.
enum HarnessAttachMode {
  HARNESS_ATTACH_MODE_UNSPECIFIED = 0; HARNESS_ATTACH_MODE_CARRIED = 1; HARNESS_ATTACH_MODE_STAMPED = 2;
}
enum HarnessOriginKind {
  HARNESS_ORIGIN_KIND_UNSPECIFIED = 0; HARNESS_ORIGIN_KIND_PERSON = 1; HARNESS_ORIGIN_KIND_RUN = 2;
  HARNESS_ORIGIN_KIND_UNKNOWN = 3;
}
message HarnessOrigin { HarnessOriginKind kind = 1; bytes run_id = 2; bytes agent_id = 3; bool tainted = 4; }
message HarnessAttachOrigin {
  bytes network_id = 1; bytes sidecar_id = 2; bytes enclave_id = 3; uint64 incarnation = 4; bytes exchange_hash = 5;
  HarnessAttachMode mode = 6; HarnessOrigin origin = 7; bytes device_sidecar_id = 8;
}
// sidecar/protocol/envelope.proto
// §6.5: each result has its request's fields.
message HelloResult {
  uint32 min_version = 1; uint32 max_version = 2; uint32 secure_version = 3; uint64 features = 4;
  uint32 max_body_byte_count = 5; uint32 initial_window = 6; bytes binding = 7; bytes session_proof = 8;
}
message HeadCheckResult {
  bytes network_id = 1; AuthPin auth = 2; repeated GroupHead groups = 3; repeated GenHead gens = 4;
  repeated RefHead refs = 5; repeated bytes vetoes = 6; AuthPin proven = 7;
  repeated UnverifiedPin unverified = 8;
}

// sidecar/protocol/config.proto
// plan-SOCK-ksock-rotation #2's K_sock file, which the owner's answer gives with its numbers, and what its newest
// rotation covered, which outlives the overlap so that no later head rotates again for the same departure.
message SocketKeyFile { bytes current_key = 1; bytes previous_key = 2; int64 rotated_at_ms = 3; uint64 covered_n = 4; int64 covered_ms = 5; }
// Whether the members' Go apps join the network (CO-201; DESIGN-COMPUTE.md §58.6).
enum GoAppsMode { GO_APPS_MODE_UNSPECIFIED = 0; GO_APPS_MODE_ON = 1; GO_APPS_MODE_OFF = 2; }
// Whether two devices of the network reach each other directly (owner decision 296; D-BRIDGE-5; §17.5).
enum DirectLinksMode { DIRECT_LINKS_MODE_UNSPECIFIED = 0; DIRECT_LINKS_MODE_ON = 1; DIRECT_LINKS_MODE_OFF = 2; }
// What a device of the person signs for api alone before it ends a member's access, gives it back or removes other
// people's clients (§7.10; owner decision 1590). Never in the log, and not told in the design yet.
message MemberAct {
  bytes network_id = 1; bytes sidecar_id = 2; MemberActKind kind = 3; bytes member_id = 4; bytes clients_sha256 = 5;
  uint32 client_count = 6; bytes nonce = 7; int64 not_after_ms = 8;
}
enum MemberActKind {
  MEMBER_ACT_KIND_UNSPECIFIED = 0; MEMBER_ACT_KIND_REMOVE = 1; MEMBER_ACT_KIND_SUSPEND = 2; MEMBER_ACT_KIND_RESTORE = 3;
  MEMBER_ACT_KIND_REMOVE_CLIENTS = 4;
}
// plan-TEAM-config-head-format #1's fold records, which the owner's answer gives with their numbers.
message ConfigRecord { bytes id = 1; uint64 n = 2; int64 time_ms = 3; uint32 kind = 4; bytes body = 5; }
message ConfigFold { uint64 after = 1; uint64 folded_through = 2; repeated ConfigRecord records = 3; }
// §7.7's names file: the resolution names it a deterministically encoded protobuf and gives no fields, so these
// are TEAM-M2-08's reading, open until §7.9's records freeze.
message ConfigNameTable { repeated ConfigName names = 1; repeated ConfigAuthKeyName auth_keys = 2; repeated ConfigRepoName repos = 3; }
message ConfigName { bytes sidecar_id = 1; string name = 2; }
// QD-1763's names, which §7.5 keeps under each auth key's id in the encrypted config and gives no fields.
// delegation_id names the Delegation that a pre-approved key's devices were let in by, empty for any other key.
message ConfigAuthKeyName { bytes auth_key_id = 1; string name = 2; bytes delegation_id = 3; }
// The repos' display names (§11.12), kept beside them and given no fields there.
message ConfigRepoName { bytes repo_id = 1; string name = 2; }
// plan-TEAM-config-head-format #1's tags, groups, rules, labels and resolve files, which the answers name as
// deterministically encoded protobufs: the tables plan-ACL-atom-and-rule-ids #1 and #3 and
// plan-ACL-selector-resolution describe, ACL-M2-04's reading of their fields, open until §7.9's records freeze.
message ConfigAtomTable { repeated ConfigAtomName atoms = 1; }
message ConfigAtomName { string name = 1; bytes atom_id = 2; }
message ConfigRuleTable { repeated ConfigRuleId rules = 1; }
message ConfigRuleId { bytes canonical_sha256 = 1; bytes rule_id = 2; }
message ConfigLabelTable { repeated ConfigRepoLabel labels = 1; }
message ConfigRepoLabel { string label = 1; bytes repo_id = 2; }
message ConfigResolution {
  repeated ConfigMemberResolution members = 1; repeated ConfigNetworkResolution networks = 2;
  repeated ConfigClientResolution clients = 3;
}
message ConfigMemberResolution { string email = 1; bytes member_id = 2; }
message ConfigNetworkResolution { string text = 1; bytes network_id = 2; }
message ConfigClientResolution { bytes client_id = 1; bytes sidecar_id = 2; }
// The bridge ledger's fold files beside fold/<d>/<i>, DESIGN-DETAILS 12.2.2's proto block's own numbers (complete
// 2026-11-11, QD-667), pending its fold into §17.8 and §7.9.
message BridgeLedgerManifest {
  uint32 format = 1; uint64 folded_through = 2; int64 time_ms = 3; uint32 rule_shard_bits = 4;
  repeated BridgeLedgerFile files = 5;
}
message BridgeLedgerFile { string path = 1; bytes sha256 = 2; uint64 row_count = 3; }
message BridgeLedgerAddresses { repeated BridgeLedgerAddressRow rows = 1; }
message BridgeLedgerAddressRow {
  uint32 host_bits = 1; bytes sidecar_id = 2; uint64 claimed_at = 3; uint64 released_at = 4; int64 released_ms = 5;
}
message BridgeLedgerRules { repeated BridgeLedgerRuleRow rows = 1; }
message BridgeLedgerRuleRow {
  bytes rule_id = 1; uint32 signed_type = 2; bytes owner = 3; uint64 first_at = 4; int64 first_ms = 5;
  uint64 newest_at = 6; int64 newest_ms = 7; BridgeLedgerDisposition disposition = 8; BridgeRouteBody route = 9;
  BridgeMapBody map = 10; repeated bytes route_rule_ids = 11; int64 expires = 12; bool standing = 13;
  bytes approval_id = 14; int64 approval_not_after_ms = 15; uint32 approval_uses = 16; uint64 withdrawn_at = 17;
  int64 withdrawn_ms = 18; BridgeWithdrawMode withdraw_mode = 19; bytes withdrawn_by = 20;
  bool withdrawn_by_admin = 21; int64 retain_until_ms = 22;
}
enum BridgeLedgerDisposition {
  BRIDGE_LEDGER_DISPOSITION_UNSPECIFIED = 0; BRIDGE_LEDGER_DISPOSITION_ACTIVE = 1; BRIDGE_LEDGER_DISPOSITION_VOID = 2;
  BRIDGE_LEDGER_DISPOSITION_WITHDRAWN = 3; BRIDGE_LEDGER_DISPOSITION_RESERVED = 4;
}
message BridgeLedgerEgressSpecs { repeated BridgeLedgerEgressRow rows = 1; }
message BridgeLedgerEgressRow {
  bytes subject = 1; BridgeEgressMode mode = 2; repeated bytes exit_sidecar_ids = 3; bytes exit_tag_id = 4;
  uint64 at = 5;
  // QD-1053 (question ur-tun-default-egress-admin-lock): the exits body's requirement, kept through a fold.
  bool require_default_egress = 6;
}
message BridgeLedgerAliases { repeated BridgeLedgerAliasRow rows = 1; }
message BridgeLedgerAliasRow {
  BridgeAliasBody body = 1; bytes signer = 2; uint64 at = 3; uint64 released_at = 4; int64 released_ms = 5;
}
// §7.8's client-only bundle, a field list without numbers, holder_sidecar_id last as the field list writes it (owner
// decision 816; storage-plan-wire-numbers, QD-1580).
message AuthKeyBundle {
  uint32 version = 1; bytes genesis_sha256 = 2; AuthPin head = 3; bytes delegation_id = 4;
  bytes delegation_signing_seed = 5; bytes delegation_reader_seed = 6; repeated bytes tag_ids = 7;
  bytes holder_sidecar_id = 8;
}

// sidecar/protocol/bridge/auth.proto
// DESIGN-COMPUTE.md §11.4's claim of tag:enclave-<id> by its first admission, which the design names without bytes, as
// question enc-m14-01-enclave-tag-atoms' answer (QD-1531) keeps it in rows, numbered in the order written (ENC-M14-03).
message TagClaimRow { bytes tag_id = 1; bytes member_id = 2; bool admins = 3; bytes sidecar_id = 4; uint64 at = 5; }
// §7.5's rights of a Team's own role (owner decisions 1286, 1290, 1315), the statement and its row, whose fields the
// design lists without numbers.
message RoleRights {
  StatementHeader header = 1; bytes role_id = 2; uint32 rights = 3; repeated bytes member_ids = 4; uint64 replaces_at = 5;
}
message RoleRightsRow {
  bytes role_id = 1; uint32 rights = 2; repeated bytes member_ids = 3; uint64 at = 4; repeated bytes signers = 5;
  uint64 left_at = 6;
}
// §7.5's role that follows a group at the company's sign-in provider: the two statements by which one signature alone
// takes a person out of it, and the row a verifier holds them to. The design does not tell of them yet: numbered as
// auth.proto writes them.
message RoleFollow {
  StatementHeader header = 1; bytes role_id = 2; MemberRole built_in = 3; bytes group_sha256 = 4; uint64 replaces_at = 5;
}
message RoleLeave {
  StatementHeader header = 1; bytes member_id = 2; bytes role_id = 3; MemberRole built_in = 4; uint64 follow_at = 5;
}
message RoleFollowRow {
  bytes role_id = 1; MemberRole built_in = 2; bytes group_sha256 = 3; uint64 at = 4; repeated bytes signers = 5;
}
// §5.5's identity binding, as plan-CORE-binding-wire #1 numbers it.
message SidecarIdentityBinding {
  bytes network_id = 1; bytes sidecar_id = 2; bytes client_id = 3; int64 generation = 4;
  bytes client_public_key = 5; bytes identity_public_key = 6; int64 issued_at_ms = 7;
  bool browser = 8; // owner decision 1436
}
message SignedSidecarIdentityBinding { bytes body = 1; bytes client_signature = 2; bytes identity_signature = 3; }
// A renewal of a share's signer with nobody at the device, which ProjectionHeader's fence tells in a comment (§17.9;
// decisions 1434, 1438).
message ConfigShareRenewal { bytes share_id = 1; bytes replaced_file_sha256 = 2; }

// sidecar/protocol/bridge/bridge.proto
// Forwarding's setup messages between an app's VPN component and its sidecar role, DESIGN-DETAILS 4.2.2's proto
// block's own numbers (owner decision 197; §18.6).
message ForwardingKeys {
  bytes key_set_id = 1; bytes forward_public_key = 2; bytes reader_xwing_public_key = 3;
  bytes client_public_key = 4; bytes host_client_id = 5; bytes host_client_public_key = 6;
}
message ForwardingHandOff {
  Pending pending = 1; bytes key_set_id = 2; bytes forward_client_id = 3; string forward_client_jwt = 4;
  int64 strict_exp_ms = 5; bytes config_repo_id = 6; bytes config_group_id = 7; bytes signed_delegation = 8;
  AuthPin delegation_at = 9;
  // §12.9's zones for the component's own names (owner decisions 85, 197)
  repeated string name_zones = 10;
}

// sidecar/protocol/bridge/bridge.proto
// A device whose word on a share the other network takes (§17.9; owner decision 1593), in the fenced BridgeShareTargets
// and BridgeShareSigner (testFenceAdditions).
message BridgeShareVoucher { bytes sidecar_id = 1; bytes identity_key_sha256 = 2; }

// sidecar/protocol/bridge/share_statement.proto
// What a network says of one share it gives or takes, by which our servers admit the share's connections where a
// network's own devices hold its log (§8.10, §8.11, §17.9; owner decision 1593). Ids, ends and hashes alone. The design
// does not tell of it yet: numbered as share_statement.proto writes it.
enum BridgeShareSide {
  BRIDGE_SHARE_SIDE_UNSPECIFIED = 0; BRIDGE_SHARE_SIDE_GIVEN = 1; BRIDGE_SHARE_SIDE_TAKEN = 2;
}
message BridgeShareDevice { bytes sidecar_id = 1; int64 ends_ms = 2; }
message BridgeShareStatement {
  bytes share_id = 1; BridgeShareSide side = 2; bytes network_id = 3; bytes other_network_id = 4;
  repeated BridgeShareDevice devices = 5; bytes target_table_sha256 = 6; bytes alias_table_sha256 = 7;
  uint64 log_version = 8; int64 issued_ms = 9; repeated BridgeShareVoucher vouchers = 10; bytes vouched_by = 11;
}

// sidecar/protocol/bridge/bridge.proto
// §17.8's opaque BridgeState.rules as BridgeRules and its rows, numbered as BRIDGE-M4-06 first wrote them
// (plan-BRIDGE-small-readings #2), and untagged as DESIGN-DETAILS 12.2.2 writes it (bridge-m4-09-other-client-rows).
// They never reach a server, so no §2.8 row.
message BridgeRules {
  BridgeIpv4Prefix block = 1; BridgeIpv4Prefix previous_block = 2; int64 previous_block_drain_until = 3;
  repeated fixed32 addresses = 4; repeated BridgeRuleEntry entries = 5; repeated BridgeRuleMap maps = 6;
  repeated BridgeRuleServed served = 7; repeated BridgeRuleSubject subjects = 8; BridgeRuleEgress egress = 9;
  BridgeRuleSubject untagged = 10; repeated BridgeRuleShare shares = 11;
  // QD-1478 (question exit-own-addresses-egress-exit-link-delegation): the compute block's exits as links, by the
  // selector each tool's exits names, in-process as the rest; design-records folds it into §17.9's link targets.
  repeated BridgeRuleComputeExit compute_exits = 12;
  // QD-2105. Only a matching private SSH consumer reads these optional witnesses.
  repeated BridgeRuleEntry harness_targets = 13;
  repeated BridgeRuleSubject harness_callers = 14;
  // §17.4: a paired Community device's unclaimed address, where device SSH alone is answered.
  fixed32 paired_ssh_address = 15;
}
message BridgeRuleComputeExit { string exit = 1; repeated BridgeRuleLink links = 2; }
message BridgeRuleEntry {
  BridgeIpv4Prefix prefix = 1; BridgeRuleEntryKind kind = 2; repeated BridgeRuleLink links = 3;
}
message BridgeRuleLink {
  bytes target_client_id = 1; bytes target_sidecar_id = 2; bytes target_identity_key_sha256 = 3;
  bytes target_member_id = 4; bytes rule_id = 5; uint32 weight = 6; bytes site_id = 7; int64 draining_since = 8;
  int64 drain_until = 9; bytes share_id = 10; bytes target_network_id = 11; bytes target_client_public_key = 12;
  bool direct = 13;
}
message BridgeRuleMap {
  bytes map_id = 1; BridgeIpv4Prefix match_prefix = 2; uint32 protocol = 3; repeated BridgePortRange ports = 4;
  bytes target = 5; uint32 target_port = 6; int64 expires = 7; int64 draining_since = 8; int64 drain_until = 9;
}
message BridgeRuleServed {
  bytes route_id = 1; BridgeRouteKind kind = 2; BridgeIpv4Prefix prefix = 3; BridgeIpv4Prefix exposed_prefix = 4;
  int64 draining_since = 5; int64 drain_until = 6;
}
message BridgeRuleSubject {
  bytes sidecar_id = 1; bytes member_id = 2; repeated bytes client_ids = 3; bool tagged = 4;
  repeated BridgeRuleReach dial = 5; repeated BridgeRuleReach route = 6; repeated BridgeRuleReach exit = 7;
  // DESIGN-COMPUTE §26.7's listeners rule, which it names without numbers: its rows (LSTN-M13-07), and the subject's
  // own overlay addresses, which a delivered flow's source keeps only to be (LSTN-M13-09), in-process as the rest
  repeated BridgeRuleReach listener = 8; repeated fixed32 addresses = 9;
}
message BridgeRuleReach {
  bytes grant_id = 1; BridgeIpv4Prefix prefix = 2; uint32 protocol = 3; repeated BridgePortRange ports = 4;
  int64 expires = 5;
}
message BridgeRuleEgress {
  BridgeEgressMode mode = 1; repeated BridgeRuleLink exits = 2;
  // QD-1053 (question ur-tun-default-egress-admin-lock): the spec's requirement of default egress, for ur tun.
  bool require_default_egress = 3;
}
// §17.9's shares as the rows a host compiles a share to, as DESIGN-DETAILS 12.2.2 writes them (QD-077, QD-108,
// QD-670), landing with BridgeRules' shares; §17.9's fences write X's pin and the share seal's bodies. In-process
// rows: none reaches a server.
message BridgeRuleShare {
  bytes share_id = 1; bytes accepting_network_id = 2; bytes share_key_sha256 = 3; bytes grant_id = 4;
  int64 expires = 5; repeated BridgeRuleShareTarget targets = 6;
}
message BridgeRuleShareTarget {
  uint32 index = 1; uint32 alias_host_bits = 2; uint32 length = 3; BridgeIpv4Prefix target = 4;
  uint32 protocol = 5; repeated BridgePortRange ports = 6;
}
enum BridgeRuleEntryKind {
  BRIDGE_RULE_ENTRY_KIND_UNSPECIFIED = 0; BRIDGE_RULE_ENTRY_KIND_LINK = 1; BRIDGE_RULE_ENTRY_KIND_UNASSIGNED = 2;
  BRIDGE_RULE_ENTRY_KIND_CARVED = 3; BRIDGE_RULE_ENTRY_KIND_SERVICE = 4;
}

// sidecar/protocol/gkm.proto
// §10.5's list; not_after holds ms, so it stays 64 bits.
message ReaderKey { bytes sidecar_id = 1; bytes xwing_public_key = 2; int64 not_after = 3; }
// §10.14's list and kinds.
message GkmHint { bytes group_id = 1; uint64 epoch = 2; GkmHintKind kind = 3; bytes recipient = 4; }
enum GkmHintKind {
  GKM_HINT_KIND_UNSPECIFIED = 0; GKM_HINT_COMMIT = 1; GKM_HINT_PENDING = 2; GKM_HINT_WELCOME = 3;
  GKM_HINT_KEY_PACKAGES_LOW = 4; GKM_HINT_WRAP_PENDING = 5;
}
// §10.14's routes: POST /gkm/key-packages and .../claim; POST /gkm/groups, as KF1 writes it; POST
// /gkm/repos/<id>/forms, with 10.8's epoch 0; GET /gkm/groups/<id>; POST .../epochs/<n>; GET .../epochs, with sizes.
message GkmKeyPackagesRequest { repeated bytes key_packages = 1; }
message GkmKeyPackageClaimRequest { bytes group_id = 1; bytes target = 2; }
message GkmKeyPackageClaimReply { bytes key_package_ref = 1; bytes key_package = 2; }
message GkmGroupCreateRequest {
  Signed form = 1; Signed gen_rotate = 2; bytes gen_wrap = 3; bytes sealed_group_info = 4;
  uint32 cipher_suite = 5;
}
message GkmGroupReformRequest {
  Signed form = 1; bytes gen_wrap = 2; bytes sealed_group_info = 3; uint32 cipher_suite = 4;
}
message GkmGroupReply { Signed form = 1; }
message GkmEpochRequest {
  bytes commit = 1; bytes gen_wrap = 2; bytes sealed_group_info = 3; uint64 group_info_generation = 4;
}
message GkmEpochEntry { uint64 epoch = 1; uint64 size = 2; GkmEpochObject object = 3; }
message GkmEpochsReply { repeated GkmEpochEntry epochs = 1; }
// §10.14's GET .../gen and .../drop-key; GET /gkm/repos/<id>/forms, which §10.14 lacks and members need; POST
// .../ladder, which a re-form's ladder needs; and POST /gkm/reader-keys, for a rotator's batches.
message GkmGenerationsReply { repeated Signed generations = 1; }
message GkmFormsReply { repeated Signed forms = 1; }
// §10.14's GET /gkm/repos/<id>/holder: who else has a repo's keys, before a lost device's copy of it is given up.
enum GkmHolder { GKM_HOLDER_UNSPECIFIED = 0; GKM_HOLDER_NONE = 1; GKM_HOLDER_FOUND = 2; }
message GkmHolderReply { GkmHolder holder = 1; bytes sidecar_id = 2; }
message GkmLadderRequest { repeated Signed generations = 1; }
message GkmReaderKeysRequest { repeated bytes sidecar_ids = 1; }
message GkmReaderKeysReply { repeated Signed reader_keys = 1; }
// POST /gkm/delegation-keys (QD-637), a config rotator's batches of forwarding Delegations' reader keys.
message GkmDelegationKeysRequest { repeated bytes delegation_ids = 1; }
message GkmDelegationKeysReply { repeated bytes reader_keys = 1; }
// §10.14's POST .../wraps/<g>/<c8>, batched, and GET .../wraps/<g>; POST .../welcome/<n>, for gkm-5's recipients, and
// GET /gkm/welcomes; POST .../ack, for gkm-10; GET and POST /gkm/recovery/<member_id>/wraps, for gkm-8; and POST
// .../recovery-wraps/<g>/<c8>, a rotator's batches.
message GkmWrapBatch { repeated bytes deliveries = 1; }
message GkmWrapResult { uint32 status = 1; bytes winner = 2; }
message GkmWrapBatchReply { repeated GkmWrapResult results = 1; }
message GkmWrapsReply { repeated Signed wraps = 1; }
message GkmWelcomeRecipient { bytes sidecar_id = 1; bytes key_package_ref = 2; }
message GkmWelcomeRequest { bytes welcome = 1; repeated GkmWelcomeRecipient recipients = 2; }
message GkmWelcomeEntry { bytes key_package_ref = 1; GkmWelcomePointer pointer = 2; bytes welcome = 3; }
message GkmWelcomesReply { repeated GkmWelcomeEntry welcomes = 1; }
message GkmAckRequest { uint64 epoch = 1; }
message GkmRecoveryWrap {
  bytes group_id = 1; uint64 generation = 2; bytes commitment_prefix = 3; bytes binding_prefix = 4;
  bytes ciphertext = 5;
}
message GkmRecoveryWrapsReply { repeated GkmRecoveryWrap wraps = 1; }
message GkmRecoveryWrapItem { bytes member_id = 1; bytes binding_prefix = 2; bytes ciphertext = 3; }
message GkmRecoveryWrapBatch { repeated GkmRecoveryWrapItem items = 1; }

// sidecar/protocol/evs.proto
// §11.10's list.
message EvsHeadChanged { bytes ref_id = 1; uint64 version = 2; bytes chain = 3; bytes push_id = 4; }
// EvsPush.flags', EvsLocator.kind's and EvsEntryVersion.versioning's comments and §11.8's entry row, numbers as
// written, so that D-PHASE-9's reservations are numbers a lint can read.
enum EvsPushFlag {
  EVS_PUSH_FLAG_NONE = 0; EVS_PUSH_FORCE = 1; EVS_PUSH_DELETE = 2; EVS_PUSH_BASE = 4; EVS_PUSH_IMMUTABLE = 8;
  EVS_PUSH_CONSUME = 16; EVS_PUSH_PATH_EPOCH = 32; EVS_PUSH_ERASE = 64; EVS_PUSH_CLOSURE = 128;
  EVS_PUSH_DROP = 256; EVS_PUSH_CUT = 512; EVS_PUSH_COMPLETION = 1024; EVS_PUSH_EXACT_HEAD = 2048;
}
enum EvsLocatorKind {
  EVS_LOCATOR_KIND_UNSPECIFIED = 0; EVS_LOCATOR_SEGMENT = 1; EVS_LOCATOR_INLINE = 2;
  reserved 3, 4;
  EVS_LOCATOR_VERSIONLESS_SEGMENT = 5;
}
enum EvsVersioning { EVS_VERSIONING_KEPT = 0; EVS_VERSIONING_VERSIONLESS = 1; EVS_VERSIONING_INDEX = 2; }
enum EvsWindowFlag {
  EVS_WINDOW_FLAG_NONE = 0; EVS_WINDOW_CREATES_PATH = 1; EVS_WINDOW_CHANGES_IN_PAYLOAD = 2;
  EVS_WINDOW_PATH_EPOCH = 4; EVS_WINDOW_REWRITES_HISTORY = 8; EVS_WINDOW_VERSIONLESS_REPLACED = 16;
  EVS_WINDOW_DROP = 32;
}
// plan-EVS1-format-bytes's answer, rows 3 and 6 to 9, the answers EVS-FORMAT.md cites beside it, and what that file
// proposes past them, as it says: 11.8's refs table, EvsPush.ref_mode's comment, the kinds of entries, records, key
// refs and oids, 11.8's record row, 11.6's payload row, 11.12's state row, 11.8's code table and 503, 11.9's states and
// request row.
enum EvsRefKind {
  EVS_REF_KIND_UNSPECIFIED = 0; EVS_REF_SHARED = 1; EVS_REF_OWNED = 2; EVS_REF_DEPOSIT = 3; EVS_REF_ERASURE = 4;
}
enum EvsRefMode { EVS_REF_MODE_UNSPECIFIED = 0; EVS_REF_GIT = 1; EVS_REF_FILE = 2; }
enum EvsEntryKind { EVS_ENTRY_KIND_UNSPECIFIED = 0; EVS_ENTRY_FILE = 1; EVS_ENTRY_DIRECTORY = 2; }
enum EvsRecordKind {
  EVS_RECORD_KIND_UNSPECIFIED = 0; EVS_RECORD_CHECKPOINT = 1; EVS_RECORD_DIFF = 2; EVS_RECORD_CHUNK = 3;
}
enum EvsKeyRefKind { EVS_KEY_REF_CONTAINER = 0; EVS_KEY_REF_SLOT = 1; }
enum EvsOidKind { EVS_OID_KIND_UNSPECIFIED = 0; EVS_OID_SHA1 = 1; EVS_OID_SHA256 = 2; }
enum EvsBatchRecordType {
  EVS_BATCH_RECORD_TYPE_UNSPECIFIED = 0; EVS_BATCH_PUSH = 1; EVS_BATCH_PART = 2; EVS_BATCH_SEAL = 3;
  EVS_BATCH_RESEED = 4;
}
enum EvsPayloadSection {
  EVS_PAYLOAD_SECTION_UNSPECIFIED = 0; EVS_PAYLOAD_ENTRY_VERSIONS = 1; EVS_PAYLOAD_SEALED_METADATA = 2;
  EVS_PAYLOAD_INLINE_RECORDS = 3; EVS_PAYLOAD_CHANGE_LIST = 4; EVS_PAYLOAD_PART_HASHES = 5;
  EVS_PAYLOAD_NEW_OBJECTS = 6; EVS_PAYLOAD_SLOT_BODIES = 7; EVS_PAYLOAD_ERASED_LIST = 8; EVS_PAYLOAD_DROP_BODY = 9;
  EVS_PAYLOAD_DROP_LISTS = 10; EVS_PAYLOAD_TAIL_MOVES = 11; EVS_PAYLOAD_SOURCE_PATHS = 12;
  EVS_PAYLOAD_REUSE_LIST = 13; EVS_PAYLOAD_MERKLE_PROOFS = 14;
  // DESIGN-DETAILS 8.2.2's sections row: a creating push's sealed ref name and overlay base (question
  // evs1-m2-01-ref-creation-fields, option 1)
  EVS_PAYLOAD_REF_NAME = 15; EVS_PAYLOAD_OVERLAY_BASE = 16;
}
// DESIGN-DETAILS 8.2.2's git update shapes.
enum EvsGitShape { EVS_GIT_SHAPE_UNSPECIFIED = 0; EVS_GIT_UPDATE = 1; EVS_GIT_DELETE = 2; EVS_GIT_REKEY = 3; }
enum EvsNewObjectKind {
  EVS_NEW_OBJECT_KIND_UNSPECIFIED = 0; EVS_NEW_OBJECT_SEGMENT = 1; EVS_NEW_OBJECT_STAGED_SEGMENT = 2;
  EVS_NEW_OBJECT_SLOT = 3;
}
enum EvsRepoState {
  EVS_REPO_STATE_UNSPECIFIED = 0; EVS_REPO_KEYING = 1; EVS_REPO_ACTIVE = 2; EVS_REPO_DELETED = 3;
  EVS_REPO_SHREDDING = 4; EVS_REPO_SHREDDED = 5;
  // 11.12's Migration's three states, in the order written (owner decision 816; storage-plan-wire-numbers, QD-1580)
  EVS_REPO_ARRIVING = 6; EVS_REPO_MOVING = 7; EVS_REPO_MOVED = 8;
  // 11.13.1's hidden copies, a merge's and a whole arrival's, as the design's enums row numbers them (QD-1555)
  EVS_REPO_MERGE_ARRIVING = 9; EVS_REPO_MERGE_SEALED = 10; EVS_REPO_WHOLE_ARRIVING = 11; EVS_REPO_WHOLE_SEALED = 12;
}
// 11.13.1's three stores a moved repo's destination may be (storage-plan-wire-numbers, QD-1580).
enum EvsStoreMode {
  EVS_STORE_MODE_UNSPECIFIED = 0; EVS_STORE_HOSTED = 1; EVS_STORE_NETWORK = 2; EVS_STORE_ISLAND = 3;
}
// 11.12's Migration: how far a moved repo's frees have come.
enum EvsMovedFrees { EVS_MOVED_FREES_UNSPECIFIED = 0; EVS_MOVED_FREES_BEGUN = 1; EVS_MOVED_FREES_DONE = 2; }
enum EvsRefusalCode {
  EVS_REFUSAL_CODE_UNSPECIFIED = 0; EVS_REFUSAL_SCOPE = 1; EVS_REFUSAL_TIME_STALE = 2; EVS_REFUSAL_REPO_KEYING = 3;
  EVS_REFUSAL_REPO_DELETED = 4; EVS_REFUSAL_QUOTA_PAYMENT = 5; EVS_REFUSAL_QUOTA_LIMIT = 6;
  EVS_REFUSAL_CLUSTER_FULL = 7; EVS_REFUSAL_GATE_CLOSED = 8; EVS_REFUSAL_INDEX_EPOCH = 9; EVS_REFUSAL_MAP_PARTS = 10;
  EVS_REFUSAL_EPOCH_SOURCES_FULL = 11; EVS_REFUSAL_PATH_EPOCH_DUE = 12; EVS_REFUSAL_DIRECTORY_FULL = 13;
  EVS_REFUSAL_SEGMENT_GONE = 14; EVS_REFUSAL_VERSIONING = 15; EVS_REFUSAL_SLOT_UNKNOWN = 16;
  EVS_REFUSAL_SLOT_STALE = 17; EVS_REFUSAL_NOTHING_TO_ERASE = 18; EVS_REFUSAL_DROPPED = 19;
  EVS_REFUSAL_DROP_PATH = 20; EVS_REFUSAL_DROP_CONSENT = 21; EVS_REFUSAL_DROP_STATE = 22;
  EVS_REFUSAL_DROP_BOUNDARY = 23; EVS_REFUSAL_DROP_LIST = 24; EVS_REFUSAL_FORMAT_UNSUPPORTED = 25;
  EVS_REFUSAL_REF_MODE = 64; EVS_REFUSAL_PUSH_ID_REUSED = 65; EVS_REFUSAL_NON_FAST_FORWARD = 66;
  EVS_REFUSAL_BASE_STALE = 67; EVS_REFUSAL_PATH_CONFLICT = 68; EVS_REFUSAL_PATH_EPOCH = 69;
  EVS_REFUSAL_SHREDDING = 70; EVS_REFUSAL_DROP_KIND = 71; EVS_REFUSAL_SEGMENT_STALE = 72;
  EVS_REFUSAL_STATEMENT_MISSING = 73; EVS_REFUSAL_GROUP_NOT_READY = 74; EVS_REFUSAL_MAP_SOURCE = 75;
  // 11.8's codes row: the placement's 409 and every 401 (owner decision 411; question
  // evs1-m2-07-placement-refusal-code, QD-927)
  EVS_REFUSAL_REPO_PLACED = 76;
  EVS_REFUSAL_INVALID = 128; EVS_REFUSAL_NOT_FOUND = 129; EVS_REFUSAL_PARTS_MISSING = 130; EVS_REFUSAL_BUSY = 131;
  EVS_REFUSAL_FOLD_BEHIND = 132; EVS_REFUSAL_TIME_AHEAD = 133; EVS_REFUSAL_RESOURCE_EXHAUSTED = 134;
  EVS_REFUSAL_WAIT = 135; EVS_REFUSAL_UNAVAILABLE = 136; EVS_REFUSAL_UNAUTHENTICATED = 137;
  // 11.12's Migration's 409s (owner decision 816; storage-plan-wire-numbers, QD-1580): MOVED final, the next of its
  // range, and MOVING refusing nothing, the write queue keeping the same statement, the next of its
  // (storage-wire-readings, QD-1714)
  EVS_REFUSAL_MOVED = 77; EVS_REFUSAL_MOVING = 138;
}
enum EvsPushOutcome { EVS_PUSH_OUTCOME_SETTLED = 0; EVS_PUSH_OUTCOME_UNKNOWN = 1; }
enum EvsReadPathState {
  EVS_READ_PATH_STATE_UNSPECIFIED = 0; EVS_READ_PATH_COLLECTED = 1; EVS_READ_PATH_DROP_PENDING = 2;
  EVS_READ_PATH_DROPPED = 3;
}
enum EvsReadObjectKind {
  EVS_READ_OBJECT_KIND_UNSPECIFIED = 0; EVS_READ_OBJECT_SEGMENT = 1; EVS_READ_OBJECT_SLOT = 2;
  EVS_READ_OBJECT_MAP_PART = 3; EVS_READ_OBJECT_LOG_PAGE = 4; EVS_READ_OBJECT_BATCH_RECORD = 5;
  // QD-725 (question evsb-m2-19-reseed-route-body): the ref's Signed EvsReseed, served with the head.
  EVS_READ_OBJECT_RESEED = 6;
  // 11.13.1's older row: the repo's EvsImported from reseed-import/<repo>/_.
  EVS_READ_OBJECT_IMPORTED = 7;
}
// 11.8's repo/, place and slot/ rows, by plan-EVS1-format-bytes#9 and plan-EVSB-repo-network, with 11.12's
// Migration's migration_id and destination mode (owner decision 816; storage-plan-wire-numbers, QD-1580), and
// 11.13.1's cross-log and whole-move fields, as the design's objects row numbers them (QD-1555).
message EvsRepoObject {
  bytes repo_id = 1; RepoKind kind = 2; bytes owner_member_id = 3; EvsRepoState state = 4; int64 state_ms = 5;
  bytes state_signer = 6; bytes deletion_id = 7; uint32 format = 8; bytes sealed_name = 9; bytes network_id = 10;
  bytes migration_id = 11; EvsStoreMode moved_to = 12;
  bytes migration_source_genesis = 13; bytes migration_witness_update = 14; uint64 moved_gkm_floor = 15;
  uint64 migration_witness_revision = 16; bytes migration_group_forms = 17; bytes migration_activation_receipt = 18;
  bytes migration_source_cut = 19; EvsMovedFrees moved_frees = 20; EvsMoveProof move_proof = 22;
}
// §11.13.1's move to a store of the network's own: how far the mover proved, key by key, what the destination holds
// before the source lets the repo go, and the route that takes each run of keys. Not told in the design yet.
message EvsMoveProof { bytes migration_id = 1; string through = 2; bool whole = 3; }
message EvsMoveProofRequest {
  bytes migration_id = 1; string after = 2; string through = 3; uint64 object_count = 4; bytes sha256 = 5;
  repeated string unnamed = 6;
}
message EvsMoveProofReply { string through = 1; bool whole = 2; bool differs = 3; }
message EvsRepoPlacement { string cluster_id = 1; bytes creator_sidecar_id = 2; }
// 11.13's index row, by EVSB-M2-10's plan line: pidx/ entries and the containers they name.
message EvsPidxEntry {
  EvsContainerKind container_kind = 1; bytes container_id = 2; uint64 first_version = 3; uint64 last_version = 4;
  repeated EvsPidxRecord records = 5; repeated EvsPidxLogPage log_pages = 6; repeated bytes segment_ids = 7;
}
message EvsPidxRecord { uint64 version = 1; EvsBatchRecordType type = 2; uint64 offset = 3; uint32 length = 4; EvsPlace place = 5; }
message EvsPidxLogPage { uint64 page = 1; uint64 offset = 2; uint32 length = 3; }
enum EvsContainerKind { EVS_CONTAINER_KIND_UNSPECIFIED = 0; EVS_CONTAINER_PACK = 1; EVS_CONTAINER_PARCEL = 2; }
message EvsSlotObject { repeated EvsSlotKey keys = 1; }
message EvsSlotKey { uint32 key_index = 1; uint64 generation = 2; bytes wrapped = 3; }
// 11.7's index entries, removal row and drop mark, by plan-EVS1-format-bytes#9.
message EvsIndexEntry {
  repeated EvsIndexVersion versions = 1; EvsNameTable names = 2; uint64 names_through = 3;
  EvsRemovalMarker marker = 4; EvsDropMark drop_mark = 5; uint32 names_leaf_part = 7; uint32 names_leaf_index = 8;
}
// DESIGN-DETAILS 9.2.2's leaf places, on the versions, markers and tables a fold writes (question
// details-9-index-leaf).
message EvsIndexVersion {
  bytes push_id = 1; uint64 commit_version = 2; bytes entry_version = 3; bool elided = 4; uint32 leaf_part = 5;
  uint32 leaf_index = 6;
}
message EvsRemovalMarker {
  bytes push_id = 1; uint64 removal_version = 2; uint64 path_version = 3; repeated bytes segment_ids = 4;
  repeated bytes slot_ids = 5; uint32 leaf_part = 6; uint32 leaf_index = 7;
}
message EvsDropMark { bytes drop_id = 1; uint64 through_version = 2; }
// 11.8's log/ row.
message EvsLogPage {
  uint64 page = 1; bytes first_chain = 2; bytes last_chain = 3; bytes window = 4; repeated bytes statements = 5;
}
// What EvsEntryVersion.sealed_fields opens to, by its comment and plan-EVS1-format-bytes#9, and the messages a push's
// sealed metadata holds, from EvsPush.sealed_metadata_sha256's comment, 11.6's records row and 11.7's mapping to git;
// §11.6's fence writes EvsSealedMetadata itself.
message EvsSealedFields {
  bytes file_id = 1; uint32 mode = 2; bytes git_oid = 3; EvsOidKind oid_kind = 4; uint64 size = 5;
  bytes content_sha256 = 6;
}
message EvsGitUpdate {
  EvsGitShape shape = 1; bytes old_tip = 2; bytes new_tip = 3; repeated bytes tags = 4;
  repeated EvsOverlay sources = 5; repeated bytes segment_ids = 6; repeated EvsSealedBlob blobs = 7;
}
message EvsSealedBlob {
  bytes git_oid = 1; uint64 size = 2; bytes base_oid = 3; bytes file_id = 4; repeated EvsHistoryLocator records = 5;
}
message EvsHistoryLocator { uint32 segment = 1; uint32 offset = 2; uint32 length = 3; }
message EvsProvenance {
  bytes agent_id = 1; bool tainted = 2; bytes agent_cert = 3; bytes agent_key_id = 4; bytes agent_signature = 5;
  // DESIGN-COMPUTE.md §25.10's limited_use bit beside tainted, which Appendix D's §11.6 row adds (CONN-M13-07).
  bool limited_use = 6;
}
// DESIGN-DETAILS 8.2.2 adds trees: a commit's trees that do not rebuild from names, modes and oids.
message EvsSealedCommit { bytes object = 1; repeated EvsSealedChange changes = 2; repeated EvsSealedTree trees = 3; }
message EvsSealedTree { repeated bytes path = 1; bytes object = 2; }
message EvsSealedChange { repeated bytes path = 1; uint32 mode = 2; bytes git_oid = 3; }
// 11.8's push, parts, seal and lease rows and 11.20's refusals, by plan-EVS1-format-bytes#8, with
// plan-EVS1-deposit-head's and plan-RECORD-depositor-spool's deposit head and §20.7's QuotaRefusal.
message EvsPushRequest {
  bytes statement = 1; bytes payload = 2; repeated EvsUploadReceipt receipts = 3; bytes staged = 4;
  repeated EvsPlace part_places = 5;
  // QD-819 (question push-record-no-slot-bodies-part-slot-bodies): a seal's slot bodies, section 7, in no part.
  bytes slot_bodies = 6;
}
message EvsPartRequest {
  bytes statement = 1; bytes part = 2; repeated EvsUploadReceipt receipts = 3; bytes staged = 4;
}
// 11.13's re-seed row's body, the owner's answer to evsb-m2-19-reseed-route-body (QD-725).
message EvsReseedRequest {
  bytes statement = 1; bytes payload = 2; repeated bytes parts = 3; bytes slot_id = 4; bytes slot = 5;
  // QD-836 (question evs-reseed-parts-request-bound): a push in parts goes one part a call, then a seal naming the
  // parts' places.
  uint32 part_number = 6; repeated EvsPlace part_places = 7;
  // EVS2-M10-22: what a DROP took of an earlier push is proven by the DROP itself.
  repeated EvsReseedDrop drops = 8;
}
message EvsReseedDrop { bytes statement = 1; bytes body = 2; }
// 11.12's Migration's take, list, cut and store rows (owner decision 816), the storage plan's bodies
// (storage-plan-wire-numbers, QD-1580): take is the re-seed body with the merge's Signed EvsMoved after it, the list
// pages logical keys hashed as served (QD-1558), and the cut is the row's {migration_id, to} with the destination's mode
// a move to moved names (storage-wire-readings, QD-1714).
message EvsMigrateRequest {
  bytes statement = 1; bytes payload = 2; repeated bytes parts = 3; bytes slot_id = 4; bytes slot = 5;
  uint32 part_number = 6; repeated EvsPlace part_places = 7; bytes moved = 8; repeated EvsReseedDrop drops = 9;
  EvsImported imported = 10;
}
// 11.13.1's older row: an import's Signed EvsReseed over the whole repo and the refs it covers.
message EvsImported { bytes statement = 1; bytes refs = 2; }
message EvsObjectsReply { repeated EvsListedObject objects = 1; string after = 2; }
message EvsListedObject { string key = 1; uint64 byte_count = 2; bytes sha256 = 3; string entry_state = 4; }
message EvsMoveRequest { bytes migration_id = 1; EvsRepoState to = 2; EvsStoreMode moved_to = 3; }
message EvsStoreObjectsReply { repeated EvsListedObject objects = 1; string after = 2; }
message EvsLeaseRequest { bytes ref_id = 1; uint64 base_version = 2; uint32 ms = 3; }
// 11.6's map and block rows and 11.10's lease row, whose bodies plan-EVS1-format-bytes#8 does not list: proposed by
// EVS1-M2-15 and EVS1-M2-16, in the order the rows write their fields.
message EvsPathMapRequest { bytes path_map_sha256 = 1; bytes part = 2; }
message EvsPathEpochBlockRequest { bytes ref_id = 1; uint32 ms = 2; }
message EvsSubscriptionRequest {
  bytes repo_id = 1; bytes ref_id = 2; uint64 path_epoch = 3; repeated EvsTokenPath prefixes = 4;
}
message EvsSubscription { bytes ref_id = 1; uint64 path_epoch = 2; EvsTokenPath prefix = 3; int64 expires_ms = 4; }
message EvsSubscriptionsReply { repeated EvsSubscription subscriptions = 1; }
// Which of a network's repos a store holds, while its storage moves (11.12's Migration).
message EvsActiveReposRequest { repeated bytes repo_ids = 1; }
message EvsActiveReposReply { repeated bytes repo_ids = 1; }
message EvsPushReply { uint64 version = 1; EvsPlace place = 2; EvsDepositHead deposit_head = 3; }
message EvsRefusalReply {
  bytes push_id = 1; EvsRefusalCode code = 2; bool recorded = 3; uint32 retry_after_ms = 4;
  repeated EvsTokenPath paths = 5; EvsPushOutcome outcome = 6; uint32 needs_format = 7; EvsQuotaRefusal quota = 8;
  EvsDepositHead deposit_head = 9;
  // 11.12's 409 MOVED naming the destination's mode (storage-plan-wire-numbers, QD-1580)
  EvsStoreMode moved_to = 10;
  // 11.12's 409 REPO_KEYING of a whole move's arrival (e2e-open-1)
  bool arriving = 11;
}
message EvsQuotaRefusal {
  string limit_key = 1; int64 limit = 2; int64 used = 3; uint32 retry_after_ms = 4; bool upgrade = 5;
}
message EvsDepositHead { uint64 version = 1; bytes chain = 2; uint64 consumed_through = 3; }
// 11.9's request, streams and reply rows, by plan-EVS1-format-bytes#8 and protos-services-read-states; held_drops is
// DESIGN-DETAILS 10.2.2's.
message EvsReadRequest {
  bytes ref_id = 1; uint64 pin_version = 2; bool fresh = 3; repeated EvsReadPath paths = 4;
  repeated EvsReadRange ranges = 5; repeated bytes slot_ids = 6; repeated EvsReadMap maps = 7;
  repeated uint64 log_pages = 8; repeated EvsReadPush pushes = 9; repeated EvsReadRef refs = 10;
  repeated uint64 held_drops = 11; bool imported = 12;
}
// DESIGN-DETAILS 9.2.2: a read's commit_version.
message EvsReadPath { repeated EvsSourcePath token_paths = 1; uint64 version = 2; uint64 commit_version = 3; }
message EvsReadRange { bytes segment_id = 1; uint32 offset = 2; uint32 length = 3; }
message EvsReadMap { uint64 path_epoch = 1; bytes map_sha256 = 2; uint32 part = 3; }
message EvsReadPush { bytes push_id = 1; uint64 version = 2; uint32 part = 3; }
message EvsReadRef { bytes ref_id = 1; uint64 pin_version = 2; }
message EvsHeadSummary {
  bytes ref_id = 1; uint64 version = 2; bytes chain = 3; bytes push_id = 4; EvsRefKind ref_kind = 5;
  EvsRefMode ref_mode = 6; bytes owner_sidecar_id = 7; bytes sealed_ref_name = 8; EvsOverlay base = 9;
  AuthPin auth = 10; bytes group_id = 11; uint64 generation = 12; bytes generation_commitment = 13;
  EvsPathEpoch path_epoch = 14; uint64 index_epoch = 15; bool deleted = 16; uint64 push_sequence = 17;
  bool supports_exact_head = 18;
}
message EvsReadStatement { uint64 version = 1; bytes statement = 2; }
message EvsMerkleProof { bytes leaf = 1; uint64 index = 2; uint64 size = 3; repeated bytes path = 4; }
message EvsReadObject {
  EvsReadObjectKind kind = 1; bytes id = 2; uint64 number = 3; uint32 offset = 4; bytes body = 5; bool missing = 6;
}
// 11.9's moved row and 11.10's sequence and gap rows.
message EvsRefsReply { uint32 format = 1; uint64 push_sequence = 2; repeated EvsHeadSummary refs = 3; bool all = 4; }
message EvsLogReply { repeated EvsReadStatement statements = 1; uint64 next_version = 2; }
// Format 2's chapter (EVS-FORMAT.md, EVS2-M10-01): 11.13's purge row and 11.20's drop routes, with 11.9's dropped
// row's DROP statement and body above, proposed until M10's entry review; replaced, EVS_DROP_HORIZON, map_parts and
// linked are DESIGN-DETAILS 10.2.2's.
message EvsPurgeList { repeated EvsPurgeCandidate candidates = 1; bool marked = 2; bool replaced = 3; }
message EvsPurgeCandidate {
  repeated bytes token_path = 1; uint64 replaced_version = 2; repeated bytes segment_ids = 3;
  repeated bytes staged_segment_ids = 4; repeated bytes slot_ids = 5;
}
enum EvsDropState {
  EVS_DROP_STATE_UNSPECIFIED = 0; EVS_DROP_PENDING = 1; EVS_DROP_CANCELLED = 2; EVS_DROP_EXECUTING = 3;
  EVS_DROP_DONE = 4; EVS_DROP_REFUSED = 5; EVS_DROP_OBSERVED = 6;
}
enum EvsDropPhase {
  EVS_DROP_PHASE_UNSPECIFIED = 0; EVS_DROP_RESOLVE = 1; EVS_DROP_MARK = 2; EVS_DROP_VERIFY = 3; EVS_DROP_DELETE = 4;
  EVS_DROP_HORIZON = 5;
}
enum EvsDropRefusal {
  EVS_DROP_REFUSAL_UNSPECIFIED = 0; EVS_DROP_REFUSAL_LOCKED = 1; EVS_DROP_REFUSAL_MISMATCH = 2;
  EVS_DROP_REFUSAL_VERIFY = 3; EVS_DROP_REFUSAL_UNPROVEN = 4;
}
enum EvsDropPreviewState {
  EVS_DROP_PREVIEW_STATE_UNSPECIFIED = 0; EVS_DROP_PREVIEW_QUEUED = 1; EVS_DROP_PREVIEW_RUNNING = 2;
  EVS_DROP_PREVIEW_DONE = 3; EVS_DROP_PREVIEW_FAILED = 4;
}
message EvsDropStatus {
  bytes drop_id = 1; bytes ref_id = 2; bytes push_id = 3; uint64 version = 4; int64 not_before_ms = 5;
  EvsDropState state = 6; EvsDropPhase phase = 7; uint64 progress = 8; uint64 progress_total = 9;
  EvsDropRefusal reason = 10; uint64 freed_bytes = 11; bytes preview_id = 12;
}
message EvsDropsReply { repeated EvsDropStatus drops = 1; }
message EvsDropPreviewRequest { bytes ref_id = 1; repeated EvsDropPath paths = 2; }
message EvsDropPreviewReply {
  bytes preview_id = 1; EvsDropPreviewState state = 2; uint64 progress = 3; uint64 progress_total = 4;
  repeated EvsDropPreviewPath paths = 5; uint64 freed_bytes = 6; uint64 shared_bytes = 7; uint64 inline_bytes = 8;
  uint64 packed_bytes = 9; uint64 young_bytes = 10; uint64 snapshot_version = 11; int64 snapshot_ms = 12;
}
message EvsDropPreviewPath { bool list_match = 1; uint32 count = 2; repeated uint32 map_parts = 3; bool linked = 4; }

// sidecar/protocol/socket.proto
// §9.5's Claim, the tuple its comment lists, in that order, its name or token path written as SocketTicket's two, and
// store_genesis the tuple's last (owner decision 816's answer 23; storage-plan-wire-numbers, QD-1580).
message SocketRegistrationClaim {
  bytes network_id = 1; string name = 2; bytes name_token = 3; bytes listen_id = 4; string protocol = 5;
  string app_mode = 6; bytes store_genesis = 7;
}

// sidecar/protocol/core.proto
// plan-CORE-core-hint-body #1's CoreHint and its kinds, PushHint.hint's body on topic core, and QD-159's agent subkey
// certificate, its fields in the order the owner's answer lists them.
message CoreHint { CoreHintKind kind = 1; bytes sidecar_id = 2; uint32 min_secure_version = 3; }
enum CoreHintKind {
  CORE_HINT_KIND_UNSPECIFIED = 0; CORE_HINT_KIND_REVOCATION = 1; CORE_HINT_KIND_RESYNC = 2; CORE_HINT_KIND_WAKE = 3;
  CORE_HINT_KIND_MIN_SECURE = 4; CORE_HINT_KIND_GATES = 5;
}
message AgentCert { bytes sidecar_id = 1; bytes agent_id = 2; bytes public_key = 3; int64 not_after_ms = 4; }

// sidecar/protocol/support.proto
// DESIGN-COMPUTE.md §28.9's support push hint, {product, entry, seq}, which it writes as a field list without numbers:
// numbered in the order written, as question support-push-topic-hint-bytes recommends (support-push-topic).
message SupportHint { string product = 1; string entry = 2; uint32 seq = 3; }

// sidecar/protocol/listeners.proto
// DESIGN-COMPUTE.md §26.6's file, which it writes as JSON whose fields are listeners.proto's, and §26.8's live ask,
// LISTENERS {device_scope, include_own_view} and LISTENERS_RESULT {file, own_view_entries}, written without numbers:
// compute-plan-lstn-file-fields' answer (QD-1249), desc_by an enum of every source §26.4 names and v4_uncertain §26.5's
// Windows mark, numbered in the order written, the file's in its example's key order (LSTN-M13-01).
enum ListenersEntryKind {
  LISTENERS_ENTRY_KIND_UNSPECIFIED = 0; LISTENERS_ENTRY_KIND_SOCKET = 1; LISTENERS_ENTRY_KIND_MAP = 2;
  LISTENERS_ENTRY_KIND_FORWARD = 3; LISTENERS_ENTRY_KIND_SOCK = 4; LISTENERS_ENTRY_KIND_TLS = 5;
  LISTENERS_ENTRY_KIND_SSH = 6;
}
enum ListenersProtocol { LISTENERS_PROTOCOL_UNSPECIFIED = 0; LISTENERS_PROTOCOL_TCP = 1; LISTENERS_PROTOCOL_UDP = 2; }
enum ListenersDescriptionSource {
  LISTENERS_DESCRIPTION_SOURCE_UNSPECIFIED = 0; LISTENERS_DESCRIPTION_SOURCE_LABEL = 1;
  LISTENERS_DESCRIPTION_SOURCE_PROGRAM = 2; LISTENERS_DESCRIPTION_SOURCE_OTHER_USER = 3;
  LISTENERS_DESCRIPTION_SOURCE_SYSTEM = 4; LISTENERS_DESCRIPTION_SOURCE_TARGET_PROGRAM = 5;
  LISTENERS_DESCRIPTION_SOURCE_TARGET = 6; LISTENERS_DESCRIPTION_SOURCE_FIXED = 7;
}
enum ListenersWithheld {
  LISTENERS_WITHHELD_UNSPECIFIED = 0; LISTENERS_WITHHELD_DISCLOSURE = 1; LISTENERS_WITHHELD_DEVICE = 2;
  LISTENERS_WITHHELD_NETWORK_ACK = 3; LISTENERS_WITHHELD_HIDDEN = 4; LISTENERS_WITHHELD_NETWORK = 5;
}
enum ListenersOwnView {
  LISTENERS_OWN_VIEW_UNSPECIFIED = 0; LISTENERS_OWN_VIEW_LOOPBACK = 1; LISTENERS_OWN_VIEW_ONE_ADDRESS = 2;
  LISTENERS_OWN_VIEW_IPV6_ONLY = 3; LISTENERS_OWN_VIEW_DAEMON = 4; LISTENERS_OWN_VIEW_HIDDEN = 5;
  LISTENERS_OWN_VIEW_CONTAINER = 6;
}
message ListenersEntry {
  ListenersEntryKind kind = 1; ListenersProtocol proto = 2; uint32 port = 3; string bind = 4; string target = 5;
  string to = 6; string desc = 7; ListenersDescriptionSource desc_by = 8; int64 until = 9; bool shared = 10;
  bool v4_uncertain = 11; string name = 12; AclAudience audience = 13; bool shadowed = 14;
  ListenersOwnView own_view = 15;
}
message ListenersFile {
  uint32 v = 1; bytes sidecar = 2; int64 updated = 3; ListenersWithheld withheld = 4; bool truncated = 5;
  repeated ListenersEntry entries = 6;
}
message ListenersRequest { bytes device_scope = 1; bool include_own_view = 2; }
// asker_view, §26.8's Community island row's answer to an asker outside the host's store (D-LSTN-14), which it names
// {overlay_address, derivation_i, private_name, badges} without numbers: numbered in the order written, its badge §26.7's
// words (storage-plan-wire-numbers, QD-1580; storage-listeners-community).
message ListenersResult {
  bytes file = 1; repeated ListenersEntry own_view_entries = 2; ListenersAskerView asker_view = 3;
}
enum ListenersAskerBadgeKind {
  LISTENERS_ASKER_BADGE_KIND_UNSPECIFIED = 0; LISTENERS_ASKER_BADGE_KIND_REACHABLE = 1;
  LISTENERS_ASKER_BADGE_KIND_BLOCKED = 2; LISTENERS_ASKER_BADGE_KIND_SHARED_PORT = 3;
  LISTENERS_ASKER_BADGE_KIND_NO_ADDRESS = 4;
}
enum ListenersAskerAdmits {
  LISTENERS_ASKER_ADMITS_UNSPECIFIED = 0; LISTENERS_ASKER_ADMITS_NO_POLICY = 1;
  LISTENERS_ASKER_ADMITS_LISTENERS_RULE = 2; LISTENERS_ASKER_ADMITS_RULE = 3; LISTENERS_ASKER_ADMITS_AUDIENCE = 4;
  LISTENERS_ASKER_ADMITS_SOCKET_RULE = 5;
}
enum ListenersAskerFix {
  LISTENERS_ASKER_FIX_UNSPECIFIED = 0; LISTENERS_ASKER_FIX_NO_LISTENERS_RULE = 1; LISTENERS_ASKER_FIX_NARROWED = 2;
  LISTENERS_ASKER_FIX_NETWORK_ACK = 3; LISTENERS_ASKER_FIX_UNEVALUATED = 4;
}
message ListenersAskerBadge {
  ListenersAskerBadgeKind kind = 1; ListenersAskerAdmits admits = 2; bytes grant_id = 3; ListenersAskerFix fix = 4;
}
message ListenersAskerView {
  string overlay_address = 1; uint32 derivation_i = 2; string private_name = 3; repeated ListenersAskerBadge badges = 4;
}

// sidecar/protocol/compute.proto
// DESIGN-COMPUTE.md §14.3's POST compute/v1/budget/raise, §16.3's kind 21, whose bodies the design gives no fence:
// deterministic protobuf by compute-plan-infer-wire-format's answer (QD-1246), in compute.proto, which BAL holds
// (CONTRACTS C-36), numbered in the order written (BAL-M12-16).
message ComputeBudgetRaiseRequest { repeated bytes decisions = 1; bytes action = 2; }
message ComputeBudgetRaiseAnswer {
  bytes approval_id = 1; uint32 use_index = 2; bytes subject_id = 3; uint32 period = 4; uint64 amount = 5;
  int64 expire_ms = 6; bool device_only = 7; int64 create_ms = 8;
}

// sidecar/protocol/enclave.proto
// DESIGN-COMPUTE.md §11.6's states, §11.7's bootstrap B, create, evidence answer and keys, step 7's bundle and the
// setup statement, §11.11's causes and Appendix D's EVIDENCE call, which §11 writes as field lists without numbers or
// names without bytes: compute-plan-enc-readings' answer (QD-1243), numbered in the order written (ENC-M14-01); the
// role's and cause's numbers are record.proto's EnclaveEntryBody's. The evidence answer's certificate_table joins after
// them by ctest-m14-01-enclave-vlek-table's answer (QD-1627; ENC-M14-10). B's cloud, the person's own cloud in place of
// a broker url (§11.7's steps in the person's own cloud; D-ENC-20), joins after them as STORAGE-814.md's names fix it,
// EnclaveBootstrap.cloud = 9 (cloud-enclave-provider).
enum EnclaveRole { ENCLAVE_ROLE_UNSPECIFIED = 0; ENCLAVE_ROLE_AGENTS = 1; ENCLAVE_ROLE_INDEXER = 2; }
enum EnclaveState {
  ENCLAVE_STATE_UNSPECIFIED = 0; ENCLAVE_STATE_REQUESTED = 1; ENCLAVE_STATE_CREATING = 2; ENCLAVE_STATE_ATTESTING = 3;
  ENCLAVE_STATE_PROVISIONED = 4; ENCLAVE_STATE_JOINING = 5; ENCLAVE_STATE_RUNNING = 6; ENCLAVE_STATE_STOPPING = 7;
  ENCLAVE_STATE_STOPPED = 8; ENCLAVE_STATE_DELETING = 9; ENCLAVE_STATE_DELETED = 10; ENCLAVE_STATE_FAILED = 11;
}
enum EnclaveStopCause {
  ENCLAVE_STOP_CAUSE_UNSPECIFIED = 0; ENCLAVE_STOP_CAUSE_PERSON = 1; ENCLAVE_STOP_CAUSE_RUN = 2;
  ENCLAVE_STOP_CAUSE_BALANCE = 3; ENCLAVE_STOP_CAUSE_LOSS = 4; ENCLAVE_STOP_CAUSE_KEEPER = 5; ENCLAVE_STOP_CAUSE_AGE = 6;
}
message EnclaveBootstrap {
  bytes enclave_id = 1; uint64 incarnation = 2; bytes network_id = 3; EnclaveRole role = 4; string image_version = 5;
  bytes payload_root_sha256 = 6; string broker_url = 7; bytes sidecar_id = 8; string cloud = 9;
}
message EnclaveCreateRequest {
  string shape = 1; repeated string provider_preference = 2; EnclaveRole role = 3; bytes bootstrap = 4;
  bytes bootstrap_sha256 = 5; repeated bytes decisions = 6; bytes action = 7; uint32 start_authority = 8;
}
message EnclaveView {
  bytes enclave_id = 1; uint64 incarnation = 2; EnclaveState state = 3; int64 state_ms = 4; string shape = 5;
  string provider = 6; string label = 7; uint64 price_per_hour = 8; EnclaveRole role = 9; bytes bootstrap_sha256 = 10;
  bool unreachable = 11; string failure = 12; string setup_host = 13; uint32 setup_port = 14; int64 created_ms = 15;
}
message EnclavePublicKeys {
  bytes provisioning_public_key = 1; bytes ssh_host_public_key = 2; bytes identity_public_key = 3;
  bytes client_public_key = 4; bytes reader_public_key = 5;
}
message EnclaveEvidenceAnswer {
  bytes evidence = 1; repeated bytes gpu_evidence = 2; EnclavePublicKeys keys = 3; Signed setup_statement = 4;
  bytes event_log = 5; bytes certificate_table = 6; bytes identity_public_key = 7; EnclaveVtpmQuote vtpm_quote = 8;
}
message EnclaveVtpmQuote {
  bytes ak_certificate = 1; repeated bytes ak_chain = 2; bytes attest = 3; bytes signature = 4;
  repeated EnclaveVtpmPcr pcrs = 5;
}
message EnclaveVtpmPcr { uint32 index = 1; bytes value = 2; }
message EnclaveProvisionBundle {
  string auth_key = 1; bytes genesis_sha256 = 2; AuthPin head = 3; bytes enclave_settings = 4; bytes harness_config = 5;
  bytes sidecar_id = 6;
}
message EnclaveSetupStatement {
  bytes enclave_id = 1; uint64 incarnation = 2; bytes bootstrap_sha256 = 3; bytes payload_root_sha256 = 4;
  bytes keys_sha256 = 5; bytes evidence_sha256 = 6; bytes ssh_keys_sha256 = 7;
}
message EnclaveEvidenceRequest { bytes nonce = 1; bool offline_input = 2; bool egress = 3; }
// An agents' incarnation's word on the untrusted input it took while its egress was none (§11.8, QD-1991).
enum EnclaveOfflineInput {
  ENCLAVE_OFFLINE_INPUT_UNSPECIFIED = 0; ENCLAVE_OFFLINE_INPUT_NONE = 1; ENCLAVE_OFFLINE_INPUT_TAKEN = 2;
}
// What an agents' incarnation says of its egress, read back from its firewall and its tun (§11.8).
message EnclaveEgressNow { string mode = 1; string exit = 2; string reason = 3; }
message EnclaveEvidenceResult {
  EnclaveEvidenceAnswer answer = 1; bytes bootstrap = 2; bool mail_receiver_up = 3; bool search_up = 4;
  bool harness_serving = 5; bool cards_taken_over = 6; EnclaveOfflineInput offline_input = 7;
  reserved 8; bool mail_receiving = 9; EnclaveEgressNow egress = 10;
}
// The settings sealed to P that the device that made B sends an admitted incarnation in the person's own cloud over the
// overlay, ENCLAVE_SETTINGS (0x1408) and ENCLAVE_SETTINGS_RESULT (0x1409), storage-plan-cloud-settings-rpc's answer
// (QD-1543), a design addition (cloud-enclave-provider).
message EnclaveSettingsRequest { bytes sealed_bundle = 1; }
message EnclaveSettingsResult { bytes sealed_bundle_sha256 = 1; }
// plan-m14-01-enclave-model-stream (QD-2023)
message EnclaveModelOpen { string host = 1; }
// POST compute/v1/enclaves/{id}/evidence's body and long-poll answer, which §14.3 gives no body: the VM's post carries
// the nonce its answer is for, and the poll a nonce or the sealed bundle (ENC-M14-10; QD-1243, QD-1246), or B for a room
// launched without it (QD-1703).
message EnclaveVmEvidencePost { bytes nonce = 1; bytes answer = 2; }
message EnclaveVmEvidencePoll { bytes nonce = 1; bytes sealed_bundle = 2; bytes bootstrap = 3; }
message EnclaveList {
  repeated EnclaveView enclaves = 1;
}
message EnclaveProvisionRequest {
  uint64 incarnation = 1;
  bytes bootstrap_sha256 = 2;
  bytes sealed_bundle = 3;
  EnclaveReadyReport ready = 4;
}
message EnclaveReadyReport {
  EnclaveRole role = 1;
  bool host_key_verified = 2;
  bool harness_serving = 3;
  bool cards_taken_over = 4;
  bool mail_receiver_up = 5;
  bool search_up = 6;
}
// §6.3's enclave section, the catalog's machines (§11.3), a design addition of §6.3's "The enclave section"
message EnclaveCatalogSection { repeated EnclaveCatalogShape shapes = 1; }
message EnclaveCatalogShape {
  string provider = 1; string shape_id = 2; string cpu = 3; string label = 4; int64 hour_nano_usd = 5;
  string region_claim = 6;
}

// sidecar/protocol/infer.proto
// DESIGN-COMPUTE.md §6.3's remote catalog, its fields, sources and version rows written as field lists without numbers:
// GET compute/v1/catalog's deterministic protobuf answer by compute-plan-infer-wire-format's answer (QD-1246), kept per
// version by compute-plan-catalog-versions' (QD-1237), numbered in the order written (INFER-M12-01).
enum InferCatalogModelKind {
  INFER_CATALOG_MODEL_KIND_UNSPECIFIED = 0; INFER_CATALOG_MODEL_KIND_TEE = 1; INFER_CATALOG_MODEL_KIND_DIRECT = 2;
}
message InferCatalogAnswer {
  uint64 version = 1; int64 published_ms = 2; int64 broker_time_ms = 3; repeated InferCatalogModel models = 4;
  repeated InferCatalogSection sections = 5;
}
message InferCatalogTarget { string method = 1; string path = 2; }
message InferCatalogSection { string name = 1; bytes body = 2; }
// DESIGN-SECOND-PASS.md entry 25 §50.11's catalog cache (D-CACHE-16, Q-CACHE-12), which the entry gives as a list
// without fields until its fold as DESIGN-COMPUTE.md §50: per model, how it matches, its minimum prefix and reporting
// step, its lifetimes, shortest first, with a write's price at each, whether a read renews them, its routing key, and a
// TEE seller's salt, affinity and billing facts, numbered in the order written; its read price stays
// cached_input_nano_usd_per_million (cache-write-prices).
enum InferCatalogCacheMode {
  INFER_CATALOG_CACHE_MODE_UNSPECIFIED = 0; INFER_CATALOG_CACHE_MODE_AUTOMATIC = 1; INFER_CATALOG_CACHE_MODE_MARKED = 2;
}
enum InferCatalogCacheRoutingKey {
  INFER_CATALOG_CACHE_ROUTING_KEY_UNSPECIFIED = 0; INFER_CATALOG_CACHE_ROUTING_KEY_PROMPT_CACHE_KEY = 1;
}
enum InferCatalogCacheAffinity {
  INFER_CATALOG_CACHE_AFFINITY_UNSPECIFIED = 0; INFER_CATALOG_CACHE_AFFINITY_NONE = 1;
  INFER_CATALOG_CACHE_AFFINITY_CLIENT_PINNING = 2; INFER_CATALOG_CACHE_AFFINITY_SERVER_KEYING = 3;
}
message InferCatalogCacheLifetime { int64 seconds = 1; int64 write_nano_usd_per_million = 2; }
message InferCatalogCache {
  InferCatalogCacheMode mode = 1; int64 min_prefix_tokens = 2; int64 step_tokens = 3;
  repeated InferCatalogCacheLifetime lifetimes = 4; bool read_renews = 5; InferCatalogCacheRoutingKey routing_key = 6;
  bool honors_salt = 7; InferCatalogCacheAffinity affinity = 8; bool reports_cached = 9; bool bills_cached = 10;
}
// DESIGN-SECOND-PASS.md entry 25 §50.11's cached-price check (D-CACHE-25), which the entry gives in words until its fold
// as DESIGN-COMPUTE.md §50: a TEE model's cached price follows the seller's bill once the broker's monthly check
// confirms it, so the entry carries the month whose bill did and the price the seller's catalog listed then, numbered
// in the order written (cache-price-check-dcache25).
message InferCatalogCachedPriceCheck { int64 month_ms = 1; int64 listed_nano_usd_per_million = 2; }
// DESIGN-COMPUTE.md §6.6's direct path, step 2: POST compute/v1/infer/authorize's request, the fields its diagram lists
// ({catalog_version, model, request_id, agent_id, max tokens, body hash, nonce}), and its answer, btauth/1's six headers,
// the target they sign, the operation key and the settlement tag with the broker's clock, which the design writes
// without fences: deterministic protobuf by compute-plan-infer-wire-format's answer (QD-1246), numbered in the order
// written (INFER-M12-04).
message InferAuthorizeRequest {
  uint64 catalog_version = 1; string model = 2; bytes request_id = 3; bytes agent_id = 4; uint32 max_input_tokens = 5;
  uint32 max_output_tokens = 6; bytes body_sha256 = 7; int64 nonce = 8;
}
message InferBtauthHeaders {
  string version = 1; string hotkey = 2; string receiver = 3; int64 nonce = 4; string crypto = 5; string signature = 6;
}
message InferAuthorizeAnswer {
  InferBtauthHeaders headers = 1; string method = 2; string target = 3; bytes op_key = 4; bytes settlement_tag = 5;
  uint64 settlement_epoch = 6; int64 broker_time_ms = 7;
}
// DESIGN-COMPUTE.md §6.6's direct path, step 4: the device's settlement on POST compute/v1/infer/settle, the route
// compute-plan-direct-settle-route's answer adds (QD-1241), carrying what the step names (the receipt, the nonce, the
// hash and the settlement tag) with the call's name, version, request id and operation key, and the broker's answer of
// where the call stands, its usage and its charge with what URnetwork covered (§9.7), which the design writes without
// fences: deterministic protobuf by compute-plan-infer-wire-format's answer (QD-1246), numbered in the order written
// (INFER-M12-05).
message InferSettleRequest {
  string model = 1; uint64 catalog_version = 2; bytes request_id = 3; bytes op_key = 4; int64 nonce = 5;
  bytes body_sha256 = 6; bytes settlement_tag = 7; uint64 settlement_epoch = 8; bytes receipt = 9;
}
enum InferSettleState {
  INFER_SETTLE_STATE_UNSPECIFIED = 0; INFER_SETTLE_STATE_SETTLED = 1; INFER_SETTLE_STATE_RELEASED = 2;
  INFER_SETTLE_STATE_PENDING = 3;
}
message InferSettleUsage {
  uint64 input_tokens = 1; uint64 output_tokens = 2; uint64 cached_tokens = 3; uint64 reasoning_tokens = 4;
  uint64 cache_write_tokens = 5; uint64 cache_write_long_tokens = 6;
}
message InferSettleAnswer {
  InferSettleState state = 1; InferSettleUsage usage = 2; string served_model = 3; int64 provider_charge_nano_usd = 4;
  int64 charge_nano_usd = 5; int64 covered_nano_usd = 6; int64 retry_after_ms = 7;
  // overrun-second-pass-usage, §44.4. URnetwork covers nothing.
  int64 overrun_nano_usd = 8;
  // the budget the usage event names, §44.4 and QD-1979
  string binding_budget = 9;
}
// DESIGN-COMPUTE.md §6.7's charge_mismatch on POST compute/v1/infer/dispute: compute-8's fields, the request id with
// the device's and the provider's usage numbers, and the provider and the charge they name, which the design writes
// without a fence: deterministic protobuf by compute-plan-infer-wire-format's answer (QD-1246), numbered in the order
// written (INFER-M12-06).
message InferDispute {
  bytes request_id = 1; string provider = 2; bytes charge_id = 3; InferDisputeUsage device_usage = 4;
  InferDisputeUsage provider_usage = 5;
}
message InferDisputeUsage {
  uint64 input_tokens = 1; uint64 output_tokens = 2; uint64 cached_tokens = 3; uint64 searches = 4;
  uint64 cache_write_tokens = 5; uint64 cache_write_long_tokens = 6;
}
message InferDisputeAnswer { bool recorded = 1; }
// DESIGN-COMPUTE.md §6.6's TEE path, steps 2 and 5: POST compute/v1/infer/prepare's request and answer, "prepare(model)"
// and the "instance E2E keys and one-use nonces" with their lifetime and nonce authority; POST compute/v1/infer's body,
// "body the envelope", its ComputeInferHeader in a request header as INFER-M15-02's plan entry carries it; and the
// ur_usage event's charge, which the design writes without fences: deterministic protobuf by
// compute-plan-infer-wire-format's answer (QD-1246), numbered in the order written
// (teep-m12b-broker-relay-prepare-invoke-wire).
message InferPrepareRequest {
  uint64 catalog_version = 1; string model = 2; bytes request_id = 3; bytes agent_id = 4; uint64 policy_version = 5;
  InferNonceAuthority nonce_authority = 6;
}
enum InferNonceAuthority {
  INFER_NONCE_AUTHORITY_UNSPECIFIED = 0; INFER_NONCE_AUTHORITY_DEVICE = 1; INFER_NONCE_AUTHORITY_BEACON = 2;
}
message InferPrepareAnswer {
  repeated InferPreparedInstance instances = 1; uint64 nonce_lifetime_ms = 2; InferNonceAuthority nonce_authority = 3;
  repeated InferBeaconEvidence beacon_evidence = 4;
}
message InferBeaconEvidence {
  string instance_id = 1; uint64 round = 2; bytes round_signature = 3; bytes document = 4;
}
message InferPreparedInstance {
  string instance_id = 1; bytes e2e_public_key = 2; repeated string nonces = 3; uint32 load_hint_milli = 4;
}
message InferInvokeRequest { bytes envelope = 1; }
message InferInvokeUsage {
  bytes request_id = 1; bytes charge_id = 2; InferSettleUsage usage = 3; int64 charge_nano_usd = 4;
  uint64 catalog_version = 5;
}

// sidecar/protocol/websearch.proto
// DESIGN-COMPUTE.md §21.5's, §21.8's and §6.3's search messages that it names without fields: the broker's answer to
// an authorize, the device's daily outcomes, the search signer's API, which the broker alone calls, and the catalog's
// search section, numbered in the order written (SRCH-M13-01). §21.5's five fenced messages are its own fence's.
message ComputeSearchAuthorizeResponse { bytes sealed_authorization = 1; }
message ComputeSearchOutcomesRequest { SearchOutcomes outcomes = 1; }
enum SearchSignRefusal {
  SEARCH_SIGN_REFUSAL_UNSPECIFIED = 0; SEARCH_SIGN_REFUSAL_PAYEE_REFUSED = 1; SEARCH_SIGN_REFUSAL_NONCE_REUSED = 2;
  SEARCH_SIGN_REFUSAL_RATE_LIMITED = 3; SEARCH_SIGN_REFUSAL_UNSETTLED_CAP = 4; SEARCH_SIGN_REFUSAL_DAY_CAP = 5;
  SEARCH_SIGN_REFUSAL_CEILING = 6; SEARCH_SIGN_REFUSAL_LISTS_STALE = 7; SEARCH_SIGN_REFUSAL_STOPPED = 8;
  SEARCH_SIGN_REFUSAL_SEAL_INVALID = 9; SEARCH_SIGN_REFUSAL_ENGINE_CLOSED = 10;
}
message SearchSignRequest { bytes ticket = 1; uint64 amount = 2; int64 minute_s = 3; bytes sealed_payee = 4; string engine = 5; }
message SearchSignResponse { bytes sealed_authorization = 1; SearchSignRefusal refusal = 2; bytes payee = 3; }
enum SearchSignerReportKind {
  SEARCH_SIGNER_REPORT_KIND_UNSPECIFIED = 0; SEARCH_SIGNER_REPORT_KIND_SETTLED = 1; SEARCH_SIGNER_REPORT_KIND_LAPSED = 2;
  SEARCH_SIGNER_REPORT_KIND_OUT_OF_BAND = 3;
}
message SearchSignerReport {
  bytes ticket = 1; SearchSignerReportKind kind = 2; int64 minute_s = 3; bytes payee = 4; bytes transaction = 5;
}
message SearchSignerReports { repeated SearchSignerReport reports = 1; }
enum SearchReportAnswer {
  SEARCH_REPORT_ANSWER_UNSPECIFIED = 0; SEARCH_REPORT_ANSWER_CHARGED = 1; SEARCH_REPORT_ANSWER_RELEASED = 2;
  SEARCH_REPORT_ANSWER_UNKNOWN = 3;
}
message SearchSignerAnswer { bytes ticket = 1; SearchReportAnswer answer = 2; }
message SearchSignerAnswers { repeated SearchSignerAnswer answers = 1; }
// QD-2004 and QD-2147. Both directions must distinguish no decision from revision zero.
message SearchSignerOperatorStop { optional int64 revision = 1; }
message SearchSignerOperatorAnswer { optional int64 revision = 1; bool automatic_stop = 2; }
message SearchSignerDayRequest { int64 day_s = 1; }
message SearchSignerDay {
  int64 day_s = 1; uint64 issued_count = 2; uint64 issued_value = 3; uint64 settled_count = 4; uint64 settled_value = 5;
  uint64 attributed_count = 6; uint64 attributed_value = 7; uint64 unattributed_count = 8;
  uint64 unattributed_value = 9;
}
message WebSearchCatalogSection { repeated WebSearchCatalogEntry entries = 1; }
message WebSearchCatalogEntry { string engine = 1; string mode = 2; int64 nano_usd_per_search = 3; }

// sidecar/protocol/mail.proto
// MailAuthEvidence's comments, which name each result's fields in this order.
message SpfResult { SpfVerdict result = 1; string domain = 2; bytes ip = 3; repeated string records = 4; }
message DkimResult { string domain = 1; string selector = 2; DkimVerdict result = 3; bytes public_key = 4; }
message DmarcResult {
  string p = 1; string adkim = 2; string aspf = 3; uint32 alignment = 4; DmarcVerdict result = 5;
}
message ArcSet { string domain = 1; string selector = 2; bytes public_key = 3; }
message ArcResult { ArcVerdict cv = 1; repeated ArcSet sets = 2; }
enum SpfVerdict {
  SPF_VERDICT_UNSPECIFIED = 0; SPF_PASS = 1; SPF_FAIL = 2; SPF_SOFTFAIL = 3; SPF_NEUTRAL = 4; SPF_NONE = 5;
  SPF_TEMPERROR = 6; SPF_PERMERROR = 7; SPF_INCOMPLETE = 8;
}
enum DkimVerdict {
  DKIM_VERDICT_UNSPECIFIED = 0; DKIM_PASS = 1; DKIM_FAIL = 2; DKIM_PERMERROR = 3; DKIM_TEMPERROR = 4;
  DKIM_INCOMPLETE = 5;
}
enum DmarcVerdict {
  DMARC_VERDICT_UNSPECIFIED = 0; DMARC_PASS = 1; DMARC_FAIL = 2; DMARC_NONE = 3; DMARC_TEMPERROR = 4;
}
enum ArcVerdict { ARC_VERDICT_UNSPECIFIED = 0; ARC_NONE = 1; ARC_PASS = 2; ARC_FAIL = 3; ARC_INCOMPLETE = 4; }
// §15.15's field list and kinds, with plan-MAIL-format-bytes#2's host.
message MailHint { MailHintKind kind = 1; string host = 2; }
enum MailHintKind { MAIL_HINT_KIND_UNSPECIFIED = 0; MAIL_HINT_DEPOSIT = 1; MAIL_HINT_RECEIVER_NEEDED = 2; MAIL_HINT_RECORDS = 3; }
// §15.7's deposit list.
message MailDeposit {
  uint32 version = 1; MailIngress ingress = 2; MailAuthEvidence evidence = 3; bytes mail_from = 4;
  bool require_tls = 5; repeated string recipients = 6; uint32 tls_version = 7; uint32 tls_suite = 8;
  bytes receiver_sidecar_id = 9;
  // 11.12's mail merge: the source repo's row of the message (storage-plan-mail-merge-label, QD-1552)
  IndexEntry merged = 10;
}
// §15.7's addr/ and burner/ lists, with their kinds and states; a burner's name, predecessor, successor, rotated and
// ends are §15.9's Rotation (owner decisions 911, 912; sdk-ui-mail-rotate), numbered in the order written.
message MailAddress {
  MailAddressKind kind = 1; bytes mailbox = 2; repeated bytes members = 3; bytes creator = 4;
  bytes effect_key = 5;
}
enum MailAddressKind {
  MAIL_ADDRESS_KIND_UNSPECIFIED = 0; MAIL_ADDRESS_ADMIN = 1; MAIL_ADDRESS_ID = 2; MAIL_ADDRESS_GROUP = 3;
  MAIL_ADDRESS_AGENT = 4; MAIL_ADDRESS_BURNER = 5; MAIL_ADDRESS_BOUNCE = 6;
}
message MailBurner {
  bytes mailbox = 1; MailBurnerState state = 2; bool replying = 3; uint64 created = 4; bytes effect_key = 5;
  string name = 6; string predecessor = 7; string successor = 8; uint64 rotated = 9; uint64 ends = 10;
}
enum MailBurnerState {
  MAIL_BURNER_STATE_UNSPECIFIED = 0; MAIL_BURNER_LIVE = 1; MAIL_BURNER_PAUSED = 2; MAIL_BURNER_BURNED = 3;
}
// §15.9's word that burned labels take no mail, signed by the device and posted to /mail/burned.
message MailBurned { bytes network_id = 1; bytes sidecar_id = 2; repeated string labels = 3; bool taken_back = 4; }
// §15.7's i/ list and attachments; auth_results as MAIL-FORMAT.md reads it; §15.5's labels and D-MAIL-8's signature;
// §15.7's tls_basis list and rules; and the i/ row's container, which MAIL-FORMAT.md states.
message IndexEntry {
  bytes id = 1; string address = 2; uint64 time = 3; string from = 4; string subject = 5; string snippet = 6;
  string message_id = 7; bytes thread_key = 8; uint64 size = 9; repeated MailAttachment attachments = 10;
  MailAuthResults auth_results = 11; MailTlsLabel tls_label = 12; MailTlsBasis tls_basis = 13;
  uint32 spam_score = 14; string one_time_code = 15;
  // carried from another store by a merge, its labels the source's (11.12's mail row; QD-1552)
  bool merged = 16;
  // the files a message names, and whom a sent copy went to, which finding a file by an email about it reads
  repeated string file_names = 17; repeated fixed64 sent_to = 18;
}
message MailAttachment { string name = 1; string type = 2; uint64 size = 3; }
message MailAuthResults {
  SpfVerdict spf = 1; DkimVerdict dkim = 2; DmarcVerdict dmarc = 3; ArcVerdict arc = 4;
  bool checks_incomplete = 5; bool evidence_unavailable = 6;
}
enum MailTlsLabel {
  MAIL_TLS_LABEL_UNSPECIFIED = 0; MAIL_TLS_VALIDATED = 1; MAIL_TLS_OPPORTUNISTIC = 2;
  MAIL_TLS_MEMBER_SIGNED = 3;
}
enum MailTlsRule { MAIL_TLS_RULE_UNSPECIFIED = 0; MAIL_TLS_RULE_REQUIRETLS = 1; MAIL_TLS_RULE_OPERATOR = 2; }
message MailTlsBasis {
  MailTlsRule rule = 1; string operator_id = 2; uint32 list_version = 3; bool strict_custom_mx = 4;
}
message MailIndexSegment { repeated IndexEntry entries = 1; }
// §15.7's f/ kinds, and the f/ row's op and container, as plan-MAIL-format-bytes#5 numbers them, one clock field
// holding its hlc_ms and hlc_count.
enum MailFlagKind {
  MAIL_FLAG_KIND_UNSPECIFIED = 0; MAIL_FLAG_SEEN = 1; MAIL_FLAG_FLAGGED = 2; MAIL_FLAG_LABEL = 3;
  MAIL_FLAG_TRASH = 4;
}
message MailFlagOp {
  reserved 6;
  bytes message_id = 1; MailFlagKind op = 2; bool set = 3; string label = 4; uint64 hlc = 5;
  bytes sidecar_id = 7;
}
message MailFlagSegment { repeated MailFlagOp ops = 1; }
// §15.7's r/ row, as plan-MAIL-format-bytes#5 names it.
message MailGroupRef { bytes repo_id = 1; bytes message_id = 2; }
// §15.8's list, its state, whose burned is §15.9's, its totp list, by RFC 6238's hashes, and its used_at list; its
// passkey is §15.8's Categories' one passkey per site (owner decisions 911, 917; sdk-ui-mail-passkeys), which joins
// mail.proto with its code, numbered in the order written. trashed is §15.9's "Done with this login" (UI-157).
message VaultEntry {
  bytes entry_id = 1; string address = 2; string title = 3; string username = 4; string password = 5;
  repeated string password_history = 6; VaultTotp totp = 7; repeated string urls = 8; string notes = 9;
  repeated VaultUsedAt used_at = 10; uint64 created = 11; uint64 updated = 12; VaultEntryState state = 13;
  VaultPasskey passkey = 14; uint64 trashed = 15;
}
message VaultPasskey {
  bytes credential_id = 1; string rp_id = 2; bytes user_handle = 3; string user_name = 4; bytes private_key = 5;
  uint64 created = 6;
}
enum VaultEntryState { VAULT_ENTRY_STATE_UNSPECIFIED = 0; VAULT_ENTRY_LIVE = 1; VAULT_ENTRY_BURNED = 2; }
message VaultTotp { bytes secret = 1; VaultTotpAlgorithm algorithm = 2; uint32 digits = 3; uint32 period = 4; }
enum VaultTotpAlgorithm {
  VAULT_TOTP_ALGORITHM_UNSPECIFIED = 0; VAULT_TOTP_SHA1 = 1; VAULT_TOTP_SHA256 = 2; VAULT_TOTP_SHA512 = 3;
}
message VaultUsedAt { string registrable_domain = 1; uint64 first = 2; uint64 last = 3; }
// §15.7's forward and ra/ rows.
message MailForward {
  string address = 1; repeated string burners = 2; uint64 verified_time_ms = 3; repeated string addresses = 4;
  uint32 day = 5; uint32 day_count = 6; uint32 day_left_count = 7; repeated bytes recent = 8; MailForwardPause pause = 9;
  uint64 pause_time_ms = 10;
}
enum MailForwardPause {
  MAIL_FORWARD_PAUSE_UNSPECIFIED = 0; MAIL_FORWARD_PAUSE_REFUSED = 1; MAIL_FORWARD_PAUSE_STOPPED = 2;
}
message MailReverseAlias { string original_sender = 1; string burner_address = 2; }
// The reverse aliases' key in vault/ and rcpt/'s record, which the answers to mail-m9-04-reverse-alias-key (QD-1095)
// and mail-m9-01-recipient-approval-bytes (QD-1094) give with their numbers.
message MailBlockKey { bytes key = 1; }
message MailReverseAliasKey { bytes key = 1; }
message MailRecipientApproval { string alias = 1; string recipient = 2; bytes decision = 3; bytes action = 4; }
// §15.7's o/ row, §14's D-SMTP-18 and plan-SMTP-wire-gaps#4, with mail-proto-format-readings' approval_not_after.
message SmtpOutboxEntry {
  bytes effect_key = 1; bytes message_sha256 = 2; string sender = 3; repeated string recipients = 4;
  uint32 flags = 5; repeated string tl4_domains = 6; uint64 create_time_ms = 7; uint64 approval_not_after = 8;
  uint64 send_before_ms = 9;
}
// §14.5's modes, numbered as SmtpProof.mode, and its outcomes, in the order written; §15.7's or/ row, one file a send.
enum MailSendMode { MAIL_SEND_MODE_UNSPECIFIED = 0; MAIL_SEND_BDAT = 1; MAIL_SEND_DATA = 2; }
enum MailOutcomeKind {
  MAIL_OUTCOME_KIND_UNSPECIFIED = 0; MAIL_OUTCOME_SENT = 1; MAIL_OUTCOME_QUEUED = 2; MAIL_OUTCOME_DEFERRED = 3;
  MAIL_OUTCOME_TOO_LARGE = 4; MAIL_OUTCOME_REFUSED = 5; MAIL_OUTCOME_TLS_REFUSED = 6; MAIL_OUTCOME_FAILED = 7;
  MAIL_OUTCOME_CANCELLED = 8; MAIL_OUTCOME_UNCONFIRMED = 9;
}
message MailOutcome {
  string domain = 1; MailSendMode mode = 2; uint64 byte_count = 3; uint64 cap_byte_count = 4;
  MailOutcomeKind outcome = 5; uint32 reply_code = 6; uint32 retry_after_ms = 7; uint64 update_time_ms = 8;
  uint32 tls_level = 9; string limit_key = 10; uint64 limit = 11; uint64 used = 12; bool upgrade = 13;
}
// The record's send_id is QD-1122's (question mail-m9-06-send-result-owner): the send its o/ entry's Message-ID names.
message MailOutcomeRecord { repeated MailOutcome outcomes = 1; bytes send_id = 2; repeated MailRecipientProgress recipient_progress = 3; }
// Optional private progress for partially answered recipient domains, bound to the signed outbox envelope.
message MailRecipientProgress {
  string domain = 1; bytes envelope_sha256 = 2; repeated uint32 delivered = 3; repeated uint32 refused = 4;
  bytes offer_send_id = 5; bool offer_answered = 6; bytes sidecar_id = 7;
}
// §15.7's p/ row, with DESIGN-DETAILS 3.7's fields for SMTP-M9-09 in the order it writes them.
message MailProverRecord {
  uint64 smtp_data_proof_bytes = 1; uint64 data_bytes_per_s = 2; uint64 measure_time_ms = 3;
  uint64 unit_millis = 4; uint64 head_byte_count = 5; uint64 header_record_byte_count = 6;
  uint64 envelope_group_count = 7; bytes key_set_id = 8; repeated uint32 ready_suites = 9;
}
// §15.7's s/model row and plan-MAIL-format-bytes#5's two fields, counts MAIL-M7-12's.
message MailSpamModel { uint32 version = 1; repeated uint32 counts = 2; }
// QD-1727's s/inboxes file in the member's sealed mailbox. Its four fields are numbered in their documented order.
message MailInboxPreferences { repeated MailInboxPreferenceEntry entries = 1; MailReportPreferences reports = 2; }
message MailInboxPreferenceEntry { string address = 1; string display_name = 2; bool exclude_from_all = 3; bool mute_notifications = 4; }
// The member's spam report switches and the notice read (§15.9's Mail tools item 3, QD-1768).
message MailReportPreferences { bool network_off = 1; bool provider_on = 2; uint64 notice_time_ms = 3; }

// sidecar/protocol/record.proto
// record-m2-01-canonical-action-detail's answer (QD-740): what CanonicalAction.sealed_detail opens to, a dial or
// route grant's prefixes and ports and a version-3 access request's, with the numbers the answer gives.
message CanonicalActionDetail { repeated string cidrs = 1; uint32 target_port = 2; repeated string grant_dst = 3; }
// Owner decision 573's per-request notice at a/<approval_id> (DESIGN-COMPUTE.md §24.7), to which the design gives no
// bytes: compute-plan-approval-notice-bytes' answer (QD-1234), shaped as §16.11's DirectoryNotice (CTXH-M11-01).
message ApprovalNotice {
  bytes approval_id = 1; bytes requester_sidecar_id = 2; uint64 entry_seq = 3; int64 not_after_millis = 4;
  uint32 state = 5; uint32 kind = 6;
}
// DESIGN-COMPUTE.md §27.6's reasons and §27.7's rules, which its fences carry as uint32s and number only clean:
// numbered in the order the design lists them, 0 unspecified, private_data and attachment after inputs_unknown
// (compute-plan-safe-enum-numbers, QD-1371; CO-45), then harness_run, floor and untrusted_target (QD-2129, QD-2140),
// and marked, for an act like one the person said should have been asked.
enum AutoReason {
  AUTO_REASON_UNSPECIFIED = 0; AUTO_REASON_CLEAN = 1; AUTO_REASON_INJECTION = 2; AUTO_REASON_HIDDEN_TEXT = 3;
  AUTO_REASON_RULE = 4; AUTO_REASON_LIMIT = 5; AUTO_REASON_RUN_FLAGGED = 6; AUTO_REASON_UNAVAILABLE = 7;
  AUTO_REASON_INPUTS_UNKNOWN = 8; AUTO_REASON_NOT_ACKNOWLEDGED = 9; AUTO_REASON_MARKED = 10;
}
enum AutoRule {
  AUTO_RULE_UNSPECIFIED = 0; AUTO_RULE_OTHER_MEMBER = 1; AUTO_RULE_REACHES_PEOPLE = 2; AUTO_RULE_UNCLASSIFIED = 3;
  AUTO_RULE_OWN_DEFINITION = 4; AUTO_RULE_INTERACTIVE = 5; AUTO_RULE_CONTINUE_RUN = 6;
  AUTO_RULE_PRIVATE_CONTAINER = 7; AUTO_RULE_AMOUNT = 8; AUTO_RULE_SECRET = 9; AUTO_RULE_HIDDEN_TEXT = 10;
  AUTO_RULE_NEW_DESTINATION = 11; AUTO_RULE_AUDIENCE = 12; AUTO_RULE_FLAGGED_URL = 13; AUTO_RULE_INPUTS_UNKNOWN = 14;
  AUTO_RULE_PRIVATE_DATA = 15; AUTO_RULE_ATTACHMENT = 16; AUTO_RULE_HARNESS_RUN = 17;
  AUTO_RULE_FLOOR = 18; AUTO_RULE_UNTRUSTED_TARGET = 19;
}

// sidecar/protocol/record.proto
// DESIGN-COMPUTE.md §29.10's standing decision basis (QD-1520).
message StandingBasis { bytes approval_id = 1; bytes payload_sha256 = 2; }

// sidecar/protocol/program.proto
message ProgramEdgeBody {
  string from = 1;
  string to = 2;
  string kind = 3;
}

message ProgramInputBody {
  string name = 1;
  string kind = 2;
  string prompt = 3;
}

message ProgramScheduleBody {
  bytes schedule_id = 1;
  bytes program_id = 2;
  bytes replaces = 3;
  string trigger = 4;
  string zone = 5;
  bytes runner_sidecar_id = 6;
  uint32 catch_up_minutes = 7;
  uint32 pause_limit_minutes = 8;
  bytes approval_id = 9;
  bytes manifest_sha256 = 10;
  uint32 state = 11;  // 1 active, 2 paused, 3 off
  string off_reason = 12;
  bytes last_run_id = 13;
  string last_outcome = 14;
  int64 last_time_millis = 15;
}

message ProgramShareBody {
  bytes share_id = 1;
  bytes program_id = 2;
  bytes replaces = 3;
  string host = 4;
  uint32 piece = 5;  // 1 whole, 2 for a goal
  bool history = 6;
  bytes agentx_sha256 = 7;
  uint64 agentx_size = 8;
  repeated bytes blob_entry_ids = 9;
  string description = 10;
  int64 created_millis = 11;
  int64 revoked_millis = 12;
  uint32 audience = 13;  // 1 any URnetwork account, 2 the network's members
}

// sidecar/protocol/git_host.proto
// DESIGN-COMPUTE.md §57: the ask of an agents' enclave to a device of its sponsor, for git on an outside host by SSH
// (owner decisions 1146, 1147, 1593). The section does not tell of the ask yet: numbered as git_host.proto writes it.
message GitHostRequest { string address = 1; GitHostRead read = 2; GitHostSign sign = 3; GitHostAllow allow = 4; }
message GitHostRead { bool person_wanted = 1; }
message GitHostSign {
  bytes key_id = 1; bytes data = 2; string algorithm = 3; bytes host_key = 4; bytes host_signature = 5;
  string program = 6; GitHostApproval approval = 7;
}
message GitHostAllow { GitHostApproval approval = 1; }
message GitHostApproval { bytes request = 1; repeated bytes decisions = 2; }
message GitHostResult { string refusal = 1; GitHostSetUp set_up = 2; bytes signature = 3; }
message GitHostSetUp {
  bytes repository = 1; bytes host = 2; bytes public_key = 3; string not_ready = 4; string person_name = 5;
  string person_email = 6;
}

// sidecar/protocol/acl.proto
// A role's folders in a repository's folder rules (§8.8; owner decision 1593), in the fenced PrefixRuleSet
// (testFenceAdditions). Not told in the design yet.
message PrefixRole { bytes role = 1; repeated bytes member_ids = 2; repeated PrefixRolePath paths = 3; }
message PrefixRolePath { repeated bytes path = 1; }
// How far a grant to use one agent of a teammate goes (decision 1490)
enum AclAgentLevel { ACL_AGENT_LEVEL_UNSPECIFIED = 0; ACL_AGENT_LEVEL_LOOK = 1; ACL_AGENT_LEVEL_PROMPT = 2; }
`

// This file's compute entries outside compute's own files (testComputeProtoFiles, whose declarations here need no
// line): a declaration testUnfencedFence writes, a Message.field or Enum.VALUE of one, or a field or value
// testFenceAdditions or testFenceValueAdditions adds to the design's fences, each compute's wire by DESIGN-COMPUTE.md or
// an owner's answer for it. During the draft a difference in one is reported rather than failed (S-GOV-8, QD-1677),
// until compute-amendments-fold (QD-1483) reconciles code and fences once. A name this file does not write is itself
// reported, and what DESIGN.md or RECORD.md fences is never marked by a line here.
var testComputeEntryNames = []string{
	// DESIGN-COMPUTE.md §11.4's claim of an enclave's tag (bridge/auth.proto)
	"TagClaimRow",
	// QD-1478's compute exits as links, DESIGN-COMPUTE-AMENDMENTS.md's (bridge/bridge.proto)
	"BridgeRules.compute_exits", "BridgeRuleComputeExit",
	// QD-2105's private agents' enclave SSH witnesses.
	"BridgeRules.harness_targets", "BridgeRules.harness_callers",
	// DESIGN-COMPUTE §26.7's listeners rule (bridge/bridge.proto)
	"BridgeRuleSubject.listener", "BridgeRuleSubject.addresses",
	// DESIGN-COMPUTE.md §25.10's limited_use bit (evs.proto)
	"EvsProvenance.limited_use",
	// DESIGN-COMPUTE.md §24.7's per-request notice, and §27.6's reasons and §27.7's rules (record.proto)
	"ApprovalNotice", "AutoReason", "AutoRule",
	// DESIGN-COMPUTE.md §11.4 (testFenceAdditions)
	"ProjectionRows.tag_claims",
	// Program wire in record.proto (QD-1516, QD-1520).
	"StandingBasis", "ApprovalDecision.basis", "ApprovalChannel.APPROVAL_CHANNEL_STANDING",
	"SessionEntryBody.program_id", "SessionEntryBody.schedule_id",
}

// Fields the owner's answers add to messages the design fences, ahead of design-records' fold, each with the question
// that holds its answer. Each joins the fence it extends, so both directions stay exact, and one the design comes to
// write fails until its line here leaves.
var testFenceAdditions = []struct {
	message  string
	field    testFenceField
	question string
}{
	// DESIGN-COMPUTE.md §11.4's claimed tag:enclave-<id>, kept in rows (ENC-M14-03)
	{message: "ProjectionRows", field: testFenceField{name: "tag_claims", number: 11, typeName: "TagClaimRow", repeated: true}, question: "enc-m14-01-enclave-tag-atoms"},
	{message: "ApprovalDecision", field: testFenceField{name: "basis", number: 17, typeName: "StandingBasis"}, question: "compute-plan-prog-standing-basis (QD-1520)"},
	{message: "SessionEntryBody", field: testFenceField{name: "program_id", number: 13, typeName: "bytes"}, question: "compute-plan-prog-record-formats (QD-1516)"},
	{message: "SessionEntryBody", field: testFenceField{name: "schedule_id", number: 14, typeName: "bytes"}, question: "compute-plan-prog-record-formats (QD-1516)"},
	{message: "AclComputeRows", field: testFenceField{name: "direct_stopped", number: 9, typeName: "string", repeated: true}, question: "overrun-second-pass-provider-state"},
	// a schedule's narrowing, written by the person's device with no approval, until dr29-fold writes RECORD.md's row
	{message: "ProgramScheduleBody", field: testFenceField{name: "narrowed_scope_json", number: 16, typeName: "bytes"}, question: "prog-m13-12-narrowed-scope (QD-1790)"},
	// a Team's own roles (§7.5, §7.9)
	{message: "ProjectionRows", field: testFenceField{name: "role_rights", number: 12, typeName: "RoleRightsRow", repeated: true}, question: "owner decision 1286"},
	{message: "ProjectionRows", field: testFenceField{name: "role_follows", number: 14, typeName: "RoleFollowRow", repeated: true}, question: "§7.5, a role that follows a group"},
	// an Owner's recovery by their code alone, and how long a report keeps it from that
	{message: "ProposalRow", field: testFenceField{name: "alone", number: 10, typeName: "bool"}, question: "owner decision 1392"},
	{message: "RecoveryBindingRow", field: testFenceField{name: "kept_at", number: 5, typeName: "uint64"}, question: "owner decision 1381"},
	{message: "RecoveryBindingRow", field: testFenceField{name: "time_ms", number: 6, typeName: "int64"}, question: "owner decision 1381"},
	{message: "RecoveryBindingRow", field: testFenceField{name: "contested_at", number: 7, typeName: "uint64"}, question: "owner decision 1381"},
	// Go apps on the network, and a Go app's own Delegation (DESIGN-COMPUTE.md §58.6)
	{message: "ServiceSettings", field: testFenceField{name: "go_apps", number: 14, typeName: "GoAppsMode"}, question: "CO-201"},
	{message: "ProjectionSettings", field: testFenceField{name: "go_apps", number: 4, typeName: "uint32"}, question: "CO-201"},
	// direct links between the network's own devices, on unless this says off
	{message: "ServiceSettings", field: testFenceField{name: "direct_links", number: 15, typeName: "DirectLinksMode"}, question: "owner decision 296"},
	{message: "ProjectionSettings", field: testFenceField{name: "direct_links", number: 5, typeName: "uint32"}, question: "owner decision 296"},
	{message: "Delegation", field: testFenceField{name: "go_app", number: 8, typeName: "bytes"}, question: "CO-200"},
	{message: "DelegationRow", field: testFenceField{name: "go_app", number: 17, typeName: "bytes"}, question: "CO-200"},
	// the privacy tiers that a network's members may use (DESIGN-COMPUTE.md §59.5)
	{message: "AclComputeRows", field: testFenceField{name: "tiers", number: 12, typeName: "string", repeated: true}, question: "DESIGN-COMPUTE.md §59.5"},
	// an address made ahead for Apple's AutoFill extension, which runs where no Sidecar can (15.9; Q-UI-127)
	{message: "MailBurner", field: testFenceField{name: "spare", number: 11, typeName: "bytes"}, question: "Q-UI-127"},
	// sharing with another network: the block its targets were chosen in, and who asked for it
	{message: "BridgeShareGrant", field: testFenceField{name: "block", number: 10, typeName: "BridgeIpv4Prefix"}, question: "§17.9; decision 1434"},
	{message: "AclRule", field: testFenceField{name: "maker_sidecar_id", number: 19, typeName: "bytes"}, question: "§17.9; decision 1434"},
	// a repository's folder rules: who writes where nothing names them, and the folders of a role
	{message: "PrefixRuleSet", field: testFenceField{name: "others_write", number: 2, typeName: "bool"}, question: "§8.8; owner decision 1593"},
	{message: "PrefixRuleSet", field: testFenceField{name: "roles", number: 3, typeName: "PrefixRole", repeated: true}, question: "§8.8; owner decision 1593"},
	// whose statements of a share the other network takes
	{message: "BridgeShareTargets", field: testFenceField{name: "vouchers", number: 2, typeName: "BridgeShareVoucher", repeated: true}, question: "§17.9; owner decision 1593"},
	{message: "BridgeShareSigner", field: testFenceField{name: "vouchers", number: 5, typeName: "BridgeShareVoucher", repeated: true}, question: "§17.9; owner decision 1593"},
	// what a template's last run came to, which its runner writes with the run's end
	{message: "ProgramScheduleBody", field: testFenceField{name: "last_result_json", number: 17, typeName: "bytes"}, question: "DESIGN-COMPUTE.md §41.8 (TMPL-3, TMPL-4)"},
	// a review's rating and a fix check's answer, which the card shows the person (DESIGN-MCP.md §51.24)
	{message: "SupportFields", field: testFenceField{name: "rating", number: 10, typeName: "uint32"}, question: "Q-AG-24 (CO-164)"},
	{message: "SupportFields", field: testFenceField{name: "worked", number: 11, typeName: "uint32"}, question: "Q-AG-24 (CO-164)"},
}

// Numbers an owner's answer reserves in a message the design fences, ahead of design-records' fold, each with the
// question that holds its answer.
type testFenceReservedAddition struct {
	message  string
	numbers  []int32
	question string
}

// Numbers the owner's answers reserve in messages the design fences, ahead of design-records' fold. Each joins the
// reservations of the fence it extends, as testFenceAdditions' fields join its fields, and one the design comes to
// write or reserve fails until its line here leaves.
var testFenceReservedAdditions = []testFenceReservedAddition{}

// Numbers an owner's answer reserves in an enum the design fences, ahead of design-records' fold, with the question or
// decision that holds its answer.
type testFenceEnumReservedAddition struct {
	enum     string
	numbers  []int32
	question string
}

// Numbers the owner's answers reserve in enums the design fences, ahead of design-records' fold: a value withdrawn from
// an enum whose fence writes only some of its values, as SignedType's writes its zero and a comment (§6.11), so
// testFenceValueReservations, which takes out a value the fence writes, cannot hold it. Each joins the reservations of
// the fence it extends, and one the design comes to write or reserve fails until its line here leaves.
var testFenceEnumReservedAdditions = []testFenceEnumReservedAddition{}

// One field an owner's answer takes out of a message the design fences, its number reserved.
type testFenceReservation struct {
	message  string
	name     string
	number   int32
	question string
}

// Fields the owner's answers take out of messages the design fences, ahead of design-records' fold, each with the
// question that holds its answer. Each leaves the fence that writes it and its number joins that fence's
// reservations, so both directions stay exact, and one the design comes to reserve, or stops writing, fails until its
// line here leaves.
var testFenceReservations = []testFenceReservation{}

// One value an owner's answer adds to an enum the design fences.
type testFenceValueAddition struct {
	enum     string
	name     string
	number   int32
	question string
}

// Values the owner's answers add to enums the design fences, ahead of design-records' fold, each with the question
// that holds its answer. Each joins the fence it extends, as testFenceAdditions' fields do, and one the design comes
// to write fails until its line here leaves.
var testFenceValueAdditions = []testFenceValueAddition{
	{enum: "ApprovalChannel", name: "APPROVAL_CHANNEL_STANDING", number: 5, question: "compute-plan-prog-standing-basis (QD-1520)"},
	{enum: "MessageType", name: "ENCLAVE_MODEL_OPEN", number: 0x140A, question: "plan-m14-01-enclave-model-stream (QD-2023)"},
	{enum: "MessageType", name: "STORAGE_COPY", number: 0x140D, question: "full copies of a network's storage (owner decision 1593)"},
	{enum: "MessageType", name: "STORAGE_COPY_RESULT", number: 0x140E, question: "full copies of a network's storage (owner decision 1593)"},
}

// One value an owner's answer takes out of an enum the design fences, its number reserved.
type testFenceValueReservation struct {
	enum     string
	name     string
	number   int32
	question string
}

// Values the owner's answers take out of enums the design fences, ahead of design-records' fold, each with the
// question that holds its answer. Each leaves the fence that writes it and its number joins that fence's
// reservations, as testFenceReservations' fields do, and one the design comes to reserve, or stops writing, fails
// until its line here leaves.
var testFenceValueReservations = []testFenceValueReservation{}

// Fields an owner's answer renames in a message the design fences, ahead of design-records' fold, each with the
// question that holds its answer: the number and type stay, and the fence's name gives way to the answer's. One the
// design comes to write under its new name, or stops writing under its old, fails until its line here leaves.
var testFenceRenames = []struct {
	message  string
	from     string
	to       string
	number   int32
	question string
}{}

// A field whose implementation follows the folded design entry.
type testSecondPassField struct {
	message string
	future  testFenceField
	entry   string
}

// A message whose implementation follows the folded design entry.
type testSecondPassMessage struct {
	name  string
	path  string
	entry string
}

// Fields a folded entry of DESIGN-SECOND-PASS.md writes into a message the design fences, ahead of the second pass's
// implementation, each with its entry. On 2026-12-15 the owner folded every entry into the design, whose folded text
// governs from then on, and each entry is still built in the second pass (QD-1838). Each is held to the fence as
// written, then left out of the copy the two-way comparison reads, so the current wire is held exact to the rest; a
// file that declares one early fails, and so does a fence that stops writing it, until its line here leaves, as
// testOwner821Fields' do.
var testSecondPassFields = []testSecondPassField{}

// Messages a folded entry of DESIGN-SECOND-PASS.md writes whole ahead of the second pass's implementation, each with
// the file its fence places it in and its entry. Each must stay undeclared until its line here leaves.
var testSecondPassMessages = []testSecondPassMessage{}

// Holds testSecondPassFields and testSecondPassMessages to the fences as written and returns the copy the two-way
// comparison reads: the pending fields left out of their messages, and the pending messages marked so.
func testSecondPassWireFences(fences *testFences, fields []testSecondPassField, messages []testSecondPassMessage) (*testFences, []string) {
	current := *fences
	current.messages = maps.Clone(fences.messages)
	findings := []string{}
	for _, gap := range fields {
		message := current.messages[gap.message]
		if message == nil {
			findings = append(findings, fmt.Sprintf("second-pass %s: the fence for %s is missing", gap.entry, gap.message))
			continue
		}
		index := slices.IndexFunc(message.fields, func(field testFenceField) bool {
			return field.name == gap.future.name && field.number == gap.future.number &&
				field.typeName == gap.future.typeName && field.repeated == gap.future.repeated
		})
		if index < 0 {
			findings = append(findings, fmt.Sprintf("second-pass %s: %s.%s differs from the folded field at %d, or the design no longer writes it: drop or correct its line in testSecondPassFields",
				gap.entry, gap.message, gap.future.name, gap.future.number))
			continue
		}
		copy := *message
		copy.fields = slices.Delete(slices.Clone(message.fields), index, index+1)
		current.messages[gap.message] = &copy
	}
	for _, pending := range messages {
		message := current.messages[pending.name]
		if message == nil || message.path != pending.path {
			findings = append(findings, fmt.Sprintf("second-pass %s: no fence writes %s in %s: drop or correct its line in testSecondPassMessages",
				pending.entry, pending.name, pending.path))
			continue
		}
		copy := *message
		copy.pendingEntry = pending.entry
		current.messages[pending.name] = &copy
	}
	return &current, findings
}

// A field owner decision 821 writes ahead of its implementation track: the message, the field as the fence writes it,
// the current name (empty for an addition) and the track.
type testOwner821Field struct {
	message string
	future  testFenceField
	current string
	track   string
}

// Fields owner decision 821 writes ahead of the named implementation tracks. A rename keeps the current field's
// number and type under test until the implementation lands. Every one has landed (sig-tickets' SignedSocketTicket.mac
// last), so the list is empty; TestWireDifferencesCatchPlantedFaults puts a landed line back to show that a line left
// here after its field is declared fails.
var testOwner821Fields = []testOwner821Field{}

// Check the future shape against the written fence first. The ordinary two-way comparison then holds the
// current wire to the exact remaining fields, so an early declaration or any other drift still fails.
func testOwner821WireFences(fences *testFences) (*testFences, []string) {
	current := *fences
	current.messages = maps.Clone(fences.messages)
	current.enums = maps.Clone(fences.enums)
	findings := []string{}
	for _, gap := range testOwner821Fields {
		message := current.messages[gap.message]
		if message == nil {
			findings = append(findings, fmt.Sprintf("owner decision 821: the fence for %s is missing (%s)", gap.message, gap.track))
			continue
		}
		index := slices.Index(message.fields, gap.future)
		if index < 0 {
			findings = append(findings, fmt.Sprintf("owner decision 821: %s.%s differs from the planned field at %d (%s)",
				gap.message, gap.future.name, gap.future.number, gap.track))
			continue
		}
		copy := *message
		copy.fields = slices.Clone(message.fields)
		if gap.current == "" {
			copy.fields = slices.Delete(copy.fields, index, index+1)
		} else {
			copy.fields[index].name = gap.current
		}
		current.messages[gap.message] = &copy
	}

	return &current, findings
}
