//go:build sidecar_check

// §22.7's list is generated: metadata_list.yml is §2.8's fenced block, byte for byte, comments
// included, so a row changes in the design and reaches the repository through make metadata. A hand
// edit here, or a design change that skipped make metadata, fails. sidecartest's strict reader reads
// the same bytes in go test ./..., and this package imports nothing of ours, so this reads only bytes.
//
// The one hand edit that passes is a line an owner's answer adds to the list ahead of design-records'
// fold of §2.8, named in metadataListAdditions with the question that holds the answer: the list is
// then §2.8's block with exactly those edits, byte for byte.

package check

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The list moves with the root module on a release branch, so it is relative to the module. design/
// stays at the repository's top, beside that module (§4.9), so the section is relative to the top.
const (
	metadataListFileName    = "metadata_list.yml"
	metadataListSectionPath = "design/source/sections/02-TRUST.md"
)

// What opens the block in §2.8, and what closes it.
const (
	metadataListHeading = "**The list**"
	metadataFenceOpen   = "```yaml"
	metadataFenceClose  = "```"
)

// The fenced block after §2.8's heading, without its fence lines, each line with its newline.
func metadataListBlock(section []byte) ([]byte, bool) {
	block := bytes.Buffer{}
	headingSeen := false
	fenceOpen := false
	for _, line := range bytes.SplitAfter(section, []byte("\n")) {
		text := strings.TrimSuffix(string(line), "\n")
		switch {
		case fenceOpen && text == metadataFenceClose:
			return block.Bytes(), true
		case fenceOpen:
			block.Write(line)
		case headingSeen && text == metadataFenceOpen:
			fenceOpen = true
		case strings.HasPrefix(text, metadataListHeading):
			headingSeen = true
		}
	}
	return nil, false
}

// Text an owner's answer adds to the list ahead of design-records' fold of §2.8: the block's text as the
// design writes it, which the block holds exactly once, the text the list holds in its place, and the
// question that holds the answer. Each applies to the block before the comparison, so the list stays
// exact in both directions: a list without the text fails, and so does an entry whose text the block no
// longer holds once, which is how one the design comes to write fails until its entry here leaves.
type metadataListAddition struct {
	question string
	block    string
	list     string
}

// Design-records wrote every entry before these into §2.8's block with the folds of 2026-11-16 (owner decision 252),
// QD-857's with §10's, QD-199's with §11's, QD-990's with §13's (owner decision 424), QD-996's with §20's, QD-1015's
// with the second fold of §7 (owner decision 557), QD-950's with the second fold of §11 (owner decision 408) and
// QD-1034's with the late sweep's (owner decision 592), QD-1137's, QD-1130's and QD-1154's with the fifth late
// sweep's (owner decisions 658, 656 and 655), QD-1165's with the fourth late fold's (owner decision 680),
// QD-1186's with the sixth late fold's (owner decision 709), and DESIGN-COMPUTE.md's rows with the eighth late
// fold's, which takes its Appendix D: compute-1 to compute-11 and api-7's and evs-1's compute words, which
// CARCH-M11-03 published as v68 (QD-1252, QD-1367), QD-1237's compute-7 words and QD-1434's api-7 words, which
// INFER-M12-01 and SKILL-M11-01 published, with the sixteenth fold's (v74), and QD-1438's compute-3 and compute-5
// words, which CARCH-M12-01 published, with the seventeenth fold's (v75). Each entry here waits for the next fold.
var metadataListAdditions = []metadataListAddition{
	{
		// connect-1 records the platform's sidecar mark alongside the source subject (QD-1872).
		question: "bridge-d-acl-27-sdk-provider-sidecar-clients",
		block:    "roles, principal, source subject and source network, the contract class",
		list:     "roles, principal, source subject, whether that subject is a sidecar client (source_subject_sidecar_held), source network, the contract class",
	},
	{
		// connect-1 includes the Redis retry record and its existing lifetime (QD-1965).
		question: "connect-c13-subject-seal-request-replay",
		block:    "the Redis contract-hole projection (existing)",
		list:     "the Redis contract-hole projection (existing) and the Redis contract_create_request record for retries",
	},
	{
		// connect-1 includes the Redis retry record and its existing lifetime (QD-1965).
		question: "connect-c13-subject-seal-request-replay",
		block:    "the contract-hole projection's client pairs",
		list:     "the contract-hole projection's client pairs, and for a repeated CreateContract the client and request ids, request fingerprint, claim token or created contract facts and seals including the sidecar mark, only the presence of a window delegation",
	},
	{
		// connect-1 includes the Redis retry record and its existing lifetime (QD-1965).
		question: "connect-c13-subject-seal-request-replay",
		block:    "projection keys with their contract, and in ops-3's bundles",
		list:     "projection keys with their contract, and in ops-3's bundles, request claims 20 seconds and created request records one minute by default",
	},
	{
		question: "CO-86", // §15.9.1, including CO-87 and CO-88
		block:    "e customer's CNAME (§13.8's delegated DNS-01); SCIM changes awa",
		list:     "e customer's CNAME (§13.8's delegated DNS-01), its mail delegation's state (none, copied or through Domain Connect) and time, its DNS host's Domain Connect provider id, read from the public _domainconnect record, and its DMARC management under Manage for me (off, managed or leaving), with the policy it started from, its step and since when (§15.9.1); SCIM changes awa",
	},
	{
		question: "CO-86", // §15.9.1, including CO-87 and CO-88
		block:    "_restore_incident, dns_canary_verdict, dns_ns; Redis {dns}serial:",
		list:     "_restore_incident, dns_canary_verdict, dns_ns, mail_dns_check; Redis {dns}serial:",
	},
	{
		question: "CO-86", // §15.9.1, including CO-87 and CO-88
		block:    "on 79; §12.7), each Team network's delegated _domainkey.<domain> apexes (§14.6; owner decision 623), challenge TXT values, strong-mode probes' CAA canaries (the customer's pin plus a nonce; §12.8), custom-host maps with each custom host's state (pending, active, or withheld while a downgrade keeps a web host out of the map; §20.7, QD-840), CAA mode (strong or weak), full-chain check result, map version and readiness (§12.8); the map's versions and digests, and each lb interface's reported version, digest and nginx master and its route probes' results (§13.4); the sending lb addresses, listed in _spf.<root> and named in their reverse zones by PTRs under bringyour.com (owner decision 124); zone suspensions (network, reason, until) and host suspensions (network, host, creation time; §12.9), each record's creation time, an expiring record's expiry and a withheld record's withheld time; the journal of diffs; serials; each user or key write also as an admin event (api-8); after a restore, the RRsets (network_id, owner, type) that differ between an edge's replaced snapshot and the restored zone, and the custom hosts W1's regeneration adds or drops (§12.6), and each reclaimable name's CT leaf SHA-256; each lb interface's public addresses, router flag and the health an edge derives from its probes; each connect block's host and block names, the NS it answers behind, its served serial, whether its host's signer answers, and its probe verdict on each lb interface (owner decisions 808 to 810); each monitor source's canary verdict (source, serial, ok, time), overwritten in place; each NS's state, stopped time and reason; each network's report token, public in _dmarc",
		list:     "on 79; §12.7), each Team network's delegated ur._domainkey.<domain> apexes, or a _domainkey.<domain> one delegated before §15.9.1 (§14.6; owner decision 623), challenge TXT values, strong-mode probes' CAA canaries (the customer's pin plus a nonce; §12.8), custom-host maps with each custom host's state (pending, active, or withheld while a downgrade keeps a web host out of the map; §20.7, QD-840), CAA mode (strong or weak), full-chain check result, map version and readiness (§12.8); the map's versions and digests, and each lb interface's reported version, digest and nginx master and its route probes' results (§13.4); the sending lb addresses, listed in _spf.<root> and named in their reverse zones by PTRs under bringyour.com (owner decision 124); zone suspensions (network, reason, until) and host suspensions (network, host, creation time; §12.9), each record's creation time, an expiring record's expiry and a withheld record's withheld time; the journal of diffs; serials; each user or key write also as an admin event (api-8); after a restore, the RRsets (network_id, owner, type) that differ between an edge's replaced snapshot and the restored zone, and the custom hosts W1's regeneration adds or drops (§12.6), and each reclaimable name's CT leaf SHA-256; each lb interface's public addresses, router flag and the health an edge derives from its probes; each connect block's host and block names, the NS it answers behind, its served serial, whether its host's signer answers, and its probe verdict on each lb interface (owner decisions 808 to 810); each monitor source's canary verdict (source, serial, ok, time), overwritten in place; each NS's state, stopped time and reason; each network's report token, public in _dmarc; for each record of each mail domain's set, a URnetwork zone's or a Team custom domain's (§15.9.1), the mail records check's state, a reason code, the first failure, the last check and pass, the failure count, and the last fix with its time and who made it (server, device or person), public DNS facts, a replying burner's label only as the zone already holds it; and each Team domain's managed DMARC record under Manage for me, at <acme_token>._dmarc.<net>.<root> (§15.9.1)",
	},
	{
		question: "CO-86", // §15.9.1, including CO-87 and CO-88
		block:    "port tokens with their network_dns_zone row; {dns}edges: each b",
		list:     "port tokens with their network_dns_zone row; mail_dns_check rows while their domain is the network's, and a departed custom domain's for 90 days; a managed DMARC record while managed, then until the check finds the CNAME gone, at most 90 days; {dns}edges: each b",
	},
	{
		question: "CO-86", // §15.9.1, including CO-87 and CO-88
		block:    "plaint (with sealed_report), smtp_dmarc_daily",
		list:     "plaint (with sealed_report), smtp_dmarc_daily, smtp_dmarc_source",
	},
	{
		question: "CO-86", // §15.9.1, including CO-87 and CO-88
		block:    "whose counts are split by header_from's label",
		list:     "whose counts are split by header_from's label; for a Team domain under Manage for me, each aggregate row's source as its /24 or /48, with its message count, its DMARC, DKIM and SPF results and alignment, and the reporter's override reason, which its ramp reads (§15.9.1)",
	},
	{
		question: "CO-86", // §15.9.1, including CO-87 and CO-88
		block:    "other third-party IPs and bodies never stored",
		list:     "other third-party IPs and bodies never stored, but a managed Team domain's report sources, as /24s or /48s, 60 d (§15.9.1)",
	},
	{
		question: "CO-86", // §15.9.1, including CO-87 and CO-88
		block:    "T /network/dns, by api's own lookup of <sel>._domainkey.<domain>, whether a Team custom domain answers each of its published selectors, which the read lists as owed CNAMEs until it does and never stores (owner decision 656)",
		list:     "T /network/dns, by api's own lookup of <sel>.ur._domainkey.<domain>, or of <sel>._domainkey.<domain> under a delegation made before §15.9.1, whether a Team custom domain answers each of its published selectors, which the read lists as owed CNAMEs until it does (owner decision 656), the mail records check keeping each selector's state since the second pass (dns-1's mail_dns_check; §15.9.1)",
	},
	{
		// tls-signin-plan-metadata-rows (QD-1504): what sign-in at the TLS edge stores beyond §2.8's api-11 and tls-5 (owner
		// decisions 811 to 813; the plan's section 7), ahead of the columns tls-signin-issuer and tls-signin-charge-api create
		// (I-18): api-11's store gains the authorization code's two columns
		question: "tls-signin-plan-metadata-rows",
		block:    "auth_code (api_key_id), admin_token_use; Redis {dpop_<client_id>}",
		list:     "auth_code (api_key_id), admin_token_use, oauth_authorization_code (ur_client_id, charge_grant_seal); Redis {dpop_<client_id>}",
	},
	{
		// api-11's sees: edge logins for accounts and invited audiences, the visitor's network name and signing-in client, and a
		// code's client and sealed charge grant until its redemption
		question: "tls-signin-plan-metadata-rows",
		block:    "edge logins for members audiences (member, network, published origin, time, nonce)",
		list:     "edge logins for members, accounts and invited audiences (member or visitor user, network, network name and signing-in client, published origin, time, nonce); an authorization code's signing-in client, and for an accept-charge consent its charge grant sealed under a key derived from the code, until the code's redemption",
	},
	{
		// api-11's ttl: the seal until the code's redemption or expiry
		question: "tls-signin-plan-metadata-rows",
		block:    "auth codes die with their api_key_id; tokens never stored",
		list:     "auth codes die with their api_key_id; a code's seal until its redemption or expiry; tokens never stored",
	},
	{
		// tls-5's store gains the remembered sign-ins (tls-signin-plan-remembered-sign-ins, QD-1507)
		question: "tls-signin-plan-metadata-rows",
		block:    "store: network_tls_charge_grant; Redis {tcr_<grant_id>}",
		list:     "store: network_tls_charge_grant, network_tls_sign_in; Redis {tcr_<grant_id>}",
	},
	{
		// tls-5's sees: the remembered sign-ins, this month's bytes per grant (tls-signin-plan-month-bytes, QD-1505), and that the
		// grant row holds no address (I-13)
		question: "tls-signin-plan-metadata-rows",
		block:    "at tlsedge, each grant a front binds (owner decisions 812, 813)",
		list:     "at tlsedge, each grant a front binds (owner decisions 812, 813); per visitor and published origin a remembered sign-in (network, signing-in client, first and last sign-in, whether it consented to accept_charge); this month's bytes per grant, which tls-3's roll-up adds; the grant row holds no address, the /64 or /32 riding only the signed grant",
	},
	{
		// tls-5's ttl: a remembered sign-in 90 days after its last
		question: "tls-signin-plan-metadata-rows",
		block:    "ttl: a grant's row 30 days past its expiry or revocation; the Redis mark until the grant's expiry",
		list:     "ttl: a grant's row 30 days past its expiry or revocation; the Redis mark until the grant's expiry; a remembered sign-in 90 days after its last",
	},
	{
		// storage-plan-metadata-rows (QD-1556): evs-1's repo/ during a migration (owner decision 816; §11.12's Migration),
		// which hosted evs sees in an upgrade's move up and a grace's move down (storage-wire): the states arriving,
		// moving and moved, each with the migration's id, and moved with the destination's mode, words the owner's answer
		// to storage-wire-readings takes as written (QD-1714)
		question: "storage-plan-metadata-rows",
		block:    "state (keying, active, deleted, shredding, shredded, each with time, signer and deletion id)",
		list:     "state (keying, active, deleted, shredding, shredded, each with time, signer and deletion id; arriving, moving and moved, a migration's, each with the migration's id, and moved with its destination's mode, hosted, network or island, which every route's 409 MOVED names; owner decision 816)",
	},
	{
		// evs-1's ttl: a moved repo's tombstone, kept for its store's life where a shredded one is kept for the network's
		question: "storage-plan-metadata-rows",
		block:    "then repo/<repo> becomes a shredded tombstone for the network's life (owner decision 133; §11.12)",
		list:     "then repo/<repo> becomes a shredded tombstone for the network's life (owner decision 133; §11.12); a repo a migration moves out is freed by the same phases once its destination verifies it, its repo/<repo> kept as a moved tombstone for the store's life (owner decision 816)",
	},
	{
		// storage-plan-metadata-rows (QD-1556), with storage-plan-tls-grant-expiry (QD-1576): sock-1's sees gains the
		// expiry a tls/ registration states, SocketRegistration.grant_expire_millis, which Community's time box reads
		// in place of a publish grant's (D-TLS-16; owner decision 816; storage-community-tls). The service judges it at
		// each registration call and keeps the newest with the lease (m:<L>), which a Community ticket carries as its
		// grant's end; Pro and Team, whose time box is the grant's, read it nowhere
		question: "storage-plan-metadata-rows",
		block:    "and the names it holds an ACME claim for with the claim sequence; per lease the listener's sidecar_id",
		list:     "and the names it holds an ACME claim for with the claim sequence, and the expiry its registration states, which a Community network's time box reads at each call (D-TLS-16; owner decision 816); per lease the listener's sidecar_id",
	},
	{
		// GAMMA-M12-01 (track gamma-m12-01): compute-7 as the owner's simplification of 2026-12-02 leaves the treasury, ahead
		// of design-records' fold of §2.8 (CONTRACTS C-49; COMPUTE-AMENDMENTS.md CA-152). simplify-s-money-1 (QD-1637), with
		// simplify-s-money-2 (QD-1636): compute-7's jobs are the hourly balance check, the price reads and reconciliation;
		// the mint, spend, watch and payout jobs go, gamma's top-up and the recorded payment being an operator's commands
		question: "simplify-s-money-1",
		block:    "compute (K_P's signer and the catalog route) and taskworker (compute_gamma_mint, compute_gamma_spend, compute_gamma_watch, compute_payout, compute_provider_prices, compute_reconcile)",
		list:     "compute (K_P's signer and the catalog route) and taskworker (compute_provider_balance, compute_provider_prices, compute_reconcile)",
	},
	{
		// simplify-s-money-2 (QD-1636): deposits stay empty between top-ups, so no compute_gamma_deposit is built
		question: "simplify-s-money-2",
		block:    "compute_provider_ledger, compute_gamma_deposit, compute_gamma_op and compute_payout (MG-C2)",
		list:     "compute_provider_ledger, compute_gamma_op and compute_payout (MG-C2)",
	},
	{
		// simplify-s-money-4-6 (QD-1638): no capacity check, so no {cmpv_<provider_id>}
		question: "simplify-s-money-4-6",
		block:    "and compute_payout (MG-C2); Redis {cmpv_<provider_id>} (each provider's capacity)",
		list:     "and compute_payout (MG-C2)",
	},
	{
		// simplify-s-money-2 (QD-1636): what gamma's top-up records, each TAO buy with its venue, order and price, its withdrawal
		// to the mint coldkey, and the mint's cap beside its mint and spend (compute_gamma_op)
		question: "simplify-s-money-2",
		block:    "URnetwork's provider balances, gamma deposits, mints, spends and hotkeys (public on chain);",
		list:     "URnetwork's provider balances as each provider answers them, and its gamma deposits, mints, caps, spends and hotkeys (public on chain), with each top-up's TAO bought at the venue, its order, amount, dollars and price, and its withdrawal to the mint coldkey (QD-1636);",
	},
	{
		// simplify-s-money-1 (QD-1637), which supersedes QD-1491's words: compute_payout is one recorded payment, with no rail,
		// asset, chain, deposit address, venue ids or state
		question: "simplify-s-money-1",
		block:    "URnetwork's payouts to providers that take no gamma: each payout's provider, rail, asset, chain, amount and USD cost, the venue's order and withdrawal ids, the provider's deposit address and the transaction (public on chain), the credit the provider reported, and an operator's reference for a card or invoice payment (owner decision 906; QD-1491);",
		list:     "URnetwork's payments to providers, each as the operator who made it recorded it: its provider, its method (card, TAO or USDC to a provider that takes no gamma, or gamma's top-up), the dollars paid, the payment's reference (a receipt, a venue's withdrawal or a transaction, public on chain), who recorded it and why, when it was paid and recorded, and when and for how many dollars the provider credited it, naming no user, network or device (owner decision 906; QD-1637);",
	},
	{
		// simplify-s-money-4-6 (QD-1638): reconciliation in dollars opens a review of a provider's day past 1%, which
		// compute_provider_ledger keeps
		question: "simplify-s-money-4-6",
		block:    "(owner decision 906; QD-1637); per provider, its id",
		list:     "(owner decision 906; QD-1637); reconciliation's reviews of a provider's UTC day in dollars, each its gap, the job's note and an operator's close (QD-1638); per provider, its id",
	},
	{
		// simplify-s-money-4-6 (QD-1638): with the capacity's words gone, the catalog's are the sees' last
		question: "simplify-s-money-4-6",
		block:    "and its hourly price reads; each published version of the remote catalog",
		list:     "and its hourly price reads; and each published version of the remote catalog",
	},
	{
		// simplify-s-money-4-6 (QD-1638): no provider's capacity is kept
		question: "simplify-s-money-4-6",
		block:    "QD-1237); and each provider's account as last read less the cost of what it served and the holds open there since, with no network (DESIGN-COMPUTE §10.4)",
		list:     "QD-1237)",
	},
	{
		// simplify-s-money-1 (QD-1637), with simplify-s-money-2 (QD-1636) and simplify-s-money-4-6 (QD-1638): why compute-7
		// keeps them
		question: "simplify-s-money-1",
		block:    "paying providers in gamma, or by a payout those that take none, and holding no call or enclave past what a provider's account can serve (DESIGN-COMPUTE §10.4, §10.5, §10.7, §10.10)",
		list:     "paying providers, in gamma by an operator's top-up or by an operator's recorded payment those that take none, and paging the compute rota before a provider's account runs low (DESIGN-COMPUTE §10.4, §10.5, §10.7, §10.10; QD-1636, QD-1637, QD-1638)",
	},
	{
		// simplify-s-money-4-6 (QD-1638): no capacity, so compute-7's ttl is its 7 years alone
		question: "simplify-s-money-4-6",
		block:    "ttl: \"7 years; a capacity until the provider's next account read replaces it\"",
		list:     "ttl: 7 years",
	},
	{
		// compute-3's sees: compute_charge's overrun column, what of a direct call's amount ran past its budget
		// reservation, which its network is charged with the rest (Q-BAL-16 by the owner, QD-1678; QD-1713)
		question: "bal-overrun-charge-network-charge-past-room-figure",
		block:    "units, amount, cost and what URnetwork absorbed of it (DESIGN-COMPUTE §9.7), times;",
		list:     "units, amount, cost and what URnetwork absorbed of it (DESIGN-COMPUTE §9.7), and what of a direct call's amount ran past its budget reservation, times;",
	},
	{
		// compute-1 stores the prepaid USDC request independently of the customer ledger.
		question: "teep-m12b-chutes-usdc-durable-store", // QD-1793
		block:    "and compute_direct_mismatch (MG-C1); Redis {cmp_<network_id>}",
		list:     "and compute_direct_mismatch (MG-C1); compute_usdc_request (MG-C2); Redis {cmp_<network_id>}",
	},
	{
		// compute-1 lists the fields retained per prepaid USDC call.
		question: "teep-m12b-chutes-usdc-durable-store", // QD-1793
		block:    "never a direct call's nonce or hash; per direct provider and UTC day",
		list:     "never a direct call's nonce or hash; per call against a prepaid USDC account: request id, the units held and served in the account's unit, and the provider's own request id once its usage matched; per direct provider and UTC day",
	},
	{
		// compute-1 keeps the request for 90 days after its settlement or release.
		question: "teep-m12b-chutes-usdc-durable-store", // QD-1793
		block:    "at most 24 h open; charge rows 90 days; daily rollups",
		list:     "at most 24 h open; charge rows 90 days; prepaid USDC request rows 90 days after settlement or release; daily rollups",
	},
	{
		// The one-use TEE grants and their receipts (compute-1, QD-1966).
		question: "teep-device-broker-path-grant-store",
		block:    "compute_usdc_request (MG-C2); Redis {cmp_<network_id>}",
		list:     "compute_usdc_request and compute_tee_grant (MG-C2); Redis {cmp_<network_id>}",
	},
	{
		// The one-use TEE grants and their receipts (compute-1, QD-1966).
		question: "teep-device-broker-path-grant-store",
		block:    "never a direct call's nonce or hash; per call against a prepaid USDC account:",
		list:     "never a direct call's nonce or hash; for a TEE prepare, the provider-instance-nonce, public key and admission digests and grant times, then a network-request digest, recovery id, operation key, admitted terms, dispatch state, decision and finish time, never a raw key, prompt or answer; per call against a prepaid USDC account:",
	},
	{
		// The one-use TEE grants and their receipts (compute-1, QD-1966).
		question: "teep-device-broker-path-grant-store",
		block:    "prepaid USDC request rows 90 days after settlement or release; daily rollups",
		list:     "prepaid USDC request rows 90 days after settlement or release; unused TEE grants one day past expiry, pending operations through reconciliation, finished receipts 90 days; daily rollups",
	},
	{
		// compute-7 stores the prepaid USDC account under its existing 7-year retention.
		question: "teep-m12b-chutes-usdc-durable-store", // QD-1793
		block:    "compute_provider_ledger, compute_gamma_op and compute_payout (MG-C2)",
		list:     "compute_provider_ledger, compute_gamma_op, compute_payout and compute_usdc_account (MG-C2)",
	},
	{
		// compute-7 names the latest balance in the account's own unit.
		question: "teep-m12b-chutes-usdc-durable-store", // QD-1793
		block:    "(QD-1638); per provider, its id, kind, status and gate results and its hourly price reads; and each published version",
		list:     "(QD-1638); the prepaid USDC account's newest balance in its own unit, with its account and unit ids; per provider, its id, kind, status and gate results and its hourly price reads; and each published version",
	},
	{
		question: "teep-m12b-direct-usd-durable-store", // QD-1797
		block:    "(MG-C1); compute_usdc_request",
		list:     "(MG-C1); compute_direct_usd_request and compute_usdc_request",
	},
	{
		question: "teep-m12b-direct-usd-durable-store", // QD-1797
		block:    "once its usage matched; per direct provider",
		list:     "once its usage matched; per call to a provider paid directly: request id, the nano-USD held and served; per direct provider",
	},
	{
		question: "teep-m12b-direct-usd-durable-store", // QD-1797
		block:    "charge rows 90 days; prepaid USDC",
		list:     "charge rows 90 days; direct USD request rows 90 days after settlement or release; prepaid USDC",
	},
	{
		question: "teep-m12b-direct-usd-durable-store", // QD-1797
		block:    "compute_payout and compute_usdc_account (MG-C2)",
		list:     "compute_payout, compute_usdc_account and compute_direct_usd_account (MG-C2)",
	},
	{
		question: "gamma-m12-16-signer-operator-revision", // QD-2004
		block:    "search_signer_facilitator and search_signer_screen (MG-S1, in its own database)",
		list:     "search_signer_facilitator, search_signer_screen and search_signer_operator_stop (MG-S1, in its own database)",
	},
	{
		question: "gamma-m12-16-signer-operator-revision", // QD-2004
		block:    "attributed and unattributed counts and values, all without a network; a sanctions record",
		list:     "attributed and unattributed counts and values, all without a network; the current operator stop revision and its reason operator while stopped, independent of the signer's own safety stops; a sanctions record",
	},
	{
		question: "gamma-m12-16-signer-operator-revision", // QD-2004
		block:    "the signer's day totals 7 years; sanctions records",
		list:     "the signer's day totals 7 years; the operator stop only at its current revision for the life of the control; sanctions records",
	},
	{
		question: "plans30-stop-flag-home", // QD-1738
		block:    "compute_usdc_account and compute_direct_usd_account (MG-C2)",
		list:     "compute_usdc_account, compute_direct_usd_account and compute_chain_stop (MG-C2)",
	},
	{
		question: "teep-m12b-direct-usd-durable-store", // QD-1797
		block:    "with its account and unit ids; per provider",
		list:     "with its account and unit ids; the directly paid provider's account: its newest balance and whether its calls are paused, with its account id; per provider",
	},
	{
		question: "plans30-two-operators", // QD-1738, QD-1739
		block:    "whether its calls are paused, with its account id; per provider",
		list:     "whether its calls are paused, with its account id; the latest payment stop, its id, revision, reason, operator and time, its clearing operators, key fingerprint and signature times, and the revision acknowledged by the search signer; per provider",
	},
	{
		// QD-1569: the hosted log waits at its frozen pin until a paid renewal's hand-back completes.
		question: "storage-plan-renewal-handback",
		block:    "network_acl_head; Redis {acl_<networkId>}v",
		list:     "network_acl_head, network_config_handback; Redis {acl_<networkId>}v",
	},
	{
		question: "storage-plan-renewal-handback",
		block:    "each network's newest position and statement and base counts per minute and day for the append limits; the config repo",
		list:     "each network's newest position and statement and base counts per minute and day for the append limits; a paid renewal's hand-back id, frozen hosted pin, request SHA-256, config version and adopted pin (QD-1569); the config repo",
	},
	{
		question: "storage-plan-renewal-handback",
		block:    "network_acl_head with its network; {acl_}v",
		list:     "network_acl_head with its network, and the renewal's hand-back receipt until a later renewal replaces it or the head is deleted; {acl_}v",
	}, {
		// acl-no-document-tag-owners-second-half (QD-1801, QD-1754): api-7's rows gain the direct-admission list a base
		// projects for a network with no document once an Owner or Admin activates implicit_tag_owners; the seal of the
		// reviewed inventory rides ServiceSettings in config heads, which evs holds as ciphertext
		question: "acl-no-document-tag-owners-second-half",
		block:    "their AclRows (has_document; the compute block's projected fields",
		list:     "their AclRows (has_document; with no document and implicit_tag_owners on, the direct-admission list, the ordinary tag ids of the implicit tag inventory an Owner or Admin reviewed, which an Owner's or Admin's own device admits a tagged sidecar under (QD-1587, QD-1754, QD-1801); the compute block's projected fields",
	},
	{
		// compute-2 names a crypto lot's invoice id, never its sender (entry 23 item 38; markets 6 and 7).
		question: "design-second-pass-entry-23", // CO-129, CO-139; tier-ledger-schema-1216, ahead of QD-1838's fold
		block:    "its first purchase day and each day's sum (§9.11); per network, the compute terms'",
		list:     "its first purchase day and each day's sum (§9.11); a crypto lot's invoice id, never its sender, whom the rail unlinks once final (§48.8); per network, the compute terms'",
	},
	{
		// compute-4 stores compute_reserve, MG-C1's, an enclave's month and a network's storage retention (§48.17, §48.19).
		question: "design-second-pass-entry-23", // CO-129, CO-139; tier-ledger-schema-1216, ahead of QD-1838's fold
		block:    "store: compute_enclave and compute_enclave_event (MG-C3); Redis {cmpe_<enclave_id>}",
		list:     "store: compute_enclave and compute_enclave_event (MG-C3); compute_reserve (MG-C1); Redis {cmpe_<enclave_id>}",
	},
	{
		// compute-4 sees each month reserved (entry 23 item 39) and the storage retention reserve (§48.11, amended 2026-12-16).
		question: "design-second-pass-entry-23", // CO-129, CO-139; tier-ledger-schema-1216, ahead of QD-1838's fold
		block:    "whether it is the network's indexer, for its reserve and grace (§9.9)\"",
		list:     "whether it is the network's indexer, for its grace (§9.9); each month reserved for it, its period, amount, what it drew and what returned (§48.13); per network, its storage retention reserve: when its hosted store first held bytes, the logical bytes held, live and retained, and the target at the last hourly recompute, what it holds, what storage charges drew and what returned to the balance (§48.11)\"",
	},
	{
		// compute-4's why: credit set aside for an enclave's month and a store's retention.
		question: "design-second-pass-entry-23", // CO-129, CO-139; tier-ledger-schema-1216, ahead of QD-1838's fold
		block:    "why: enclave lifecycles, one owner per enclave, the meter and its holds (DESIGN-COMPUTE §11.6, §9.6, §14.2)",
		list:     "why: enclave lifecycles, one owner per enclave, the meter and its holds (DESIGN-COMPUTE §11.6, §9.6, §14.2); credit set aside for an enclave's month and for a hosted store's retention, which only their own charges draw (§48.11, §48.13)",
	},
	{
		// compute-4 keeps a reserve 400 days (entry 23 item 39).
		question: "design-second-pass-entry-23", // CO-129, CO-139; tier-ledger-schema-1216, ahead of QD-1838's fold
		block:    "ttl: \"life + 90 days; the lease while its orchestrator renews it\"",
		list:     "ttl: \"life + 90 days; a reserve 400 days; the lease while its orchestrator renews it\"",
	},
	{
		// The web setup replaces the threshold route (QD-1948).
		question: "tier-paygo-team-meter-evidence",
		block:    "api (the auto-renew and budget raise routes)",
		list:     "api (the pay as you go and budget raise routes)",
	},
	{
		// compute-6 stores compute_tier and compute_paygo, MG-C1's (§48.17, §48.19).
		question: "design-second-pass-entry-23", // CO-129, CO-139; tier-ledger-schema-1216, ahead of QD-1838's fold
		block:    "store: compute_auto_renew and compute_budget_raise (MG-C1);",
		list:     "store: compute_auto_renew, compute_budget_raise, compute_tier, compute_paygo, compute_paygo_setup and compute_paygo_usage (MG-C1);",
	},
	{
		// compute-6 sees the tier and pay as you go (entry 23 item 40); auto-renew settings stay while compute_auto_renew does.
		question: "design-second-pass-entry-23", // CO-129, CO-139; tier-ledger-schema-1216, ahead of QD-1838's fold
		block:    "sees: \"auto-renew settings and budget amounts by subject id (from the projection),",
		list:     "sees: \"auto-renew settings; the network's compute tier, its market and period, and pay as you go's settings, state and this period's blocks (§48.9); setup and meter references, paying member, keyed payer hash and the invoice and outcome for each block (QD-1948); budget amounts by subject id (from the projection),",
	},
	{
		// compute-6's why: the compute tiers and pay as you go.
		question: "design-second-pass-entry-23", // CO-129, CO-139; tier-ledger-schema-1216, ahead of QD-1838's fold
		block:    "why: the budgets the broker holds every call to, whatever a device says, and the raises a person approved (DESIGN-COMPUTE §16.4); top-ups (§9.8)",
		list:     "why: the budgets the broker holds every call to, whatever a device says, and the raises a person approved (DESIGN-COMPUTE §16.4); top-ups (§9.8); the compute tiers and pay as you go (§48.5, §48.9)",
	},
	{
		// tls-signin-br5-atomic-refile-action (QD-1867): api-7's sees gains what a version-7 tls_publish activation shows, the
		// predecessor grant it retires in the same fold and the publication's 16-byte nonce (CanonicalAction's
		// predecessor_grant_id and publish_generation, 122 and 123)
		question: "tls-signin-br5-atomic-refile-action",
		block:    "the fields §16.8's server row lists, a requested dial",
		list:     "the fields §16.8's server row lists, a TLS re-file's also naming the predecessor grant's id and a 16-byte random nonce for the one live local publication (QD-1867), a requested dial",
	},
	{
		// api-10's sees: a server gate's ApprovalDecision for a TLS re-file shows the same two values api-7 shows (QD-1867)
		question: "tls-signin-br5-atomic-refile-action",
		block:    "and a dns action's name, type, value and ttl), a requested dial",
		list:     "and a dns action's name, type, value and ttl, and for a TLS re-file its already-known predecessor grant id and opaque publication nonce as api-7 shows them, QD-1867), a requested dial",
	},
	{
		// support-1's service: the feedback service in a process of its own (QD-1690) and its triage routes with sidecarctl support (QD-1691); SUP-M13-07
		question: "simplify-plan-feedback-service-home", // QD-1690, QD-1691
		block:    "service: the feedback service and the triage workspace, FB's (sidecar/FEEDBACK-SYSTEM.md, FB's G1)",
		list:     "service: the feedback service, its own process in the server repo deployed by warp (QD-1690), its triage routes and sidecarctl support over them (QD-1691), FB's (sidecar/FEEDBACK-SYSTEM.md, FB's G1)",
	},
	{
		// support-1's store: MG-F1's tables in server's Postgres, the bucket ops names for attachments' bytes, and the service's read counter and stream lease in Redis (QD-1690); SUP-M13-07
		question: "simplify-plan-feedback-service-home", // QD-1690
		block:    "store: FB's entries, their events and attachments (FB section 10.4)",
		list:     "store: FB's entries, their events and attachments (FB section 10.4) in server's Postgres under a migration group of its own, MG-F1, as feedback_entry, feedback_event, feedback_thread and feedback_attachment, the attachments' bytes in the minio bucket ops names; Redis {fbread_<client_id>}, a token's reads in a minute, and {fbstream_<sidecar_id>}, the one event stream a sidecar holds",
	},
	{
		// Keep unconfirmed object removals in support-1 until the bucket confirms absence. QD-1968.
		question: "sup-m13-07-attachment-cleanup",
		block:    "feedback_thread and feedback_attachment, the attachments",
		list:     "feedback_thread, feedback_attachment and feedback_blob_cleanup, the attachments",
	},
	{
		// A coalesced report keeps its own retry key for seven days. QD-1970.
		question: "sup-m13-07-coalesced-report-retry",
		block:    "feedback_thread, feedback_attachment and feedback_blob_cleanup, the attachments",
		list:     "feedback_thread, feedback_attachment, feedback_coalesced_ref and feedback_blob_cleanup, the attachments",
	},
	{
		// support-3's store: the counter's Redis family and its salt, each for 24 hours (QD-1690); SUP-M13-07
		question: "simplify-plan-feedback-service-home", // QD-1690
		block:    "store: a rate counter per salted bucket of source addresses",
		list:     "store: a rate counter per salted bucket of source addresses, Redis {fbsrc_<bucket>}, the bucket an HMAC of the address's /24 or /48 under {fbsalt}, a random salt that lives as long as a counter",
	},
	{
		// QD-1996. Triage attribution and pause state stay outside the member view.
		question: "sup-m13-09-triage-state",
		block:    "feedback_coalesced_ref and feedback_blob_cleanup, the attachments",
		list:     "feedback_coalesced_ref, feedback_blob_cleanup and feedback_pause, the attachments",
	},
	{
		// QD-1996. Triage attribution and pause state stay outside the member view.
		question: "sup-m13-09-triage-state",
		block:    "board links; every body, file, bundle and reply",
		list:     "board links, operator-stated triage author and write identifier, submission pauses by network and optional agent with author and time; every body, file, bundle and reply",
	},
	{
		// QD-1996. Triage attribution and pause state stay outside the member view.
		question: "sup-m13-09-triage-state",
		block:    "a client_ref 7 days; a subprocessor support:urnetwork",
		list:     "a client_ref 7 days, triage author and write identifier until body removal, submission pauses until network removal subject to active holds; a subprocessor support:urnetwork",
	},
	{
		// Keep the fixed category and period only, as the call is booked (§44.4).
		question: "overrun-second-pass-budget", // QD-1979
		block:    "the hold, the budget reservation, the catalog version",
		list:     "the hold, the budget reservation, the category and period of the budget limiting a direct reservation, the catalog version",
	},
	{
		// Keep the fixed category and period only, as the call is booked (§44.4).
		question: "overrun-second-pass-budget", // QD-1979
		block:    "what of a direct call's amount ran past its budget reservation, times;",
		list:     "what of a direct call's amount ran past its budget reservation and the limiting budget's category and period when known, times;",
	},
	{
		// The signed stop is distinct from the broker's unanswered pause (§44.6–7).
		question: "overrun-second-pass-provider-state", // QD-1974
		block:    "the providers allowed, the enclave shapes",
		list:     "the providers allowed, the direct providers stopped, the enclave shapes",
	},
	{
		// A mismatch alone is advisory. Only an unanswered repeat overrun pauses a provider.
		question: "overrun-second-pass-provider-state", // QD-1974
		block:    "a network's direct calls are refused on a reviewed mismatch or a second in 30 days (§9.11)",
		list:     "a network's direct calls to one provider pause on its second unanswered overrun in 30 days (§44.7)",
	},
	{
		// Direct provider decisions and the charges they explain (§44.6–7).
		question: "overrun-second-pass-provider-state", // QD-1974
		block:    "model or shape, units, amount, cost and what URnetwork absorbed of it",
		list:     "model or shape (served id, and the declared id when different), units, amount, cost and what URnetwork absorbed of it",
	},
	{
		// Direct provider decisions and the charges they explain (§44.6–7).
		question: "overrun-second-pass-provider-state", // QD-1974
		block:    "the pay as you go and budget raise routes",
		list:     "the pay as you go, budget raise and provider decision routes",
	},
	{
		// Direct provider decisions and the charges they explain (§44.6–7).
		question: "overrun-second-pass-provider-state", // QD-1974
		block:    "compute_budget_raise, compute_tier, compute_paygo, compute_paygo_setup and compute_paygo_usage (MG-C1);",
		list:     "compute_budget_raise, compute_tier, compute_paygo, compute_paygo_setup, compute_paygo_usage and compute_overrun_question (MG-C1);",
	},
	{
		// Direct provider decisions and the charges they explain (§44.6–7).
		question: "overrun-second-pass-provider-state", // QD-1974
		block:    "the projection's budget amounts by subject id)",
		list:     "the projection's budget amounts by subject id and per-provider pauses)",
	},
	{
		// Direct provider decisions and the charges they explain (§44.6–7).
		question: "overrun-second-pass-provider-state", // QD-1974
		block:    "what each subject's budgets have spent this UTC day and month (§16.4)",
		list:     "what each subject's budgets have spent this UTC day and month (§16.4); per network and direct provider, overrun times, window, counts and total excess, pause, decision, revision, when and which sidecar answered (§44.7)",
	},
	{
		// Direct provider decisions and the charges they explain (§44.6–7).
		question: "overrun-second-pass-provider-state", // QD-1974
		block:    "the compute tiers and pay as you go (§48.5, §48.9)",
		list:     "the compute tiers and pay as you go (§48.5, §48.9); pause a direct provider until answered (§44.7)",
	},
	{
		// Direct provider decisions and the charges they explain (§44.6–7).
		question: "overrun-second-pass-provider-state", // QD-1974
		block:    "a day's counters a day, a month's a month\"",
		list:     "a day's counters a day, a month's a month; provider questions for the network's life, deleted with the network\"",
	},
	{
		// QD-1561 allows a rows-only reader to distinguish an unpairing from a permanent revocation.
		question: "storage-plan-paired-row-reason",
		block:    "admission, revocation and park positions,",
		list:     "admission, revocation and park positions, the reason for a revocation (SidecarRow.revoke_reason, QD-1561),",
	},
	{
		question: "chutes-gamma-first-prepaid-units", // QD-2020
		block:    "per call against a prepaid USDC account",
		list:     "per call against a prepaid USDC or Chutes gamma account",
	},
	{
		question: "chutes-gamma-first-prepaid-units", // QD-2020
		block:    "prepaid USDC request rows",
		list:     "prepaid USDC or Chutes gamma request rows",
	},
	{
		question: "chutes-gamma-first-prepaid-units", // QD-2020
		block:    "the prepaid USDC account's newest balance",
		list:     "the prepaid USDC or Chutes gamma account's newest balance",
	},
}

// §2.8's block with each addition in place, in order, and a finding for each that does not apply.
func applyMetadataListAdditions(block []byte, additions []metadataListAddition) ([]byte, []string) {
	findings := []string{}
	for _, addition := range additions {
		if addition.question == "" || addition.block == "" || addition.block == addition.list {
			findings = append(findings, findingf("the addition for question %q names no question or changes nothing", addition.question))
			continue
		}
		if count := bytes.Count(block, []byte(addition.block)); count != 1 {
			findings = append(findings, findingf("the addition for question %s no longer applies: §2.8's block holds its text %d times, not once; if the design now writes the line, its entry in metadataListAdditions leaves and make metadata brings the block here", addition.question, count))
			continue
		}
		block = bytes.Replace(block, []byte(addition.block), []byte(addition.list), 1)
	}
	return block, findings
}

// The first line two texts differ on, numbered from 1, for a finding a reader can act on.
func firstDifferentLine(a []byte, b []byte) int {
	aLines := bytes.Split(a, []byte("\n"))
	bLines := bytes.Split(b, []byte("\n"))
	for index := 0; index < len(aLines) && index < len(bLines); index += 1 {
		if !bytes.Equal(aLines[index], bLines[index]) {
			return index + 1
		}
	}
	return 1 + min(len(aLines), len(bLines))
}

// Whether the list in moduleDirectory is the block of §2.8 in topDirectory. The two are one directory
// in development and differ on a release branch.
func metadataListFindings(topDirectory string, moduleDirectory string) []string {
	return metadataListFindingsWithAdditions(topDirectory, moduleDirectory, nil)
}

// As metadataListFindings, the block first taking the additions.
func metadataListFindingsWithAdditions(topDirectory string, moduleDirectory string, additions []metadataListAddition) []string {
	section, err := os.ReadFile(filepath.Join(topDirectory, metadataListSectionPath))
	if err != nil {
		return []string{findingf("reading §2.8: %v", err)}
	}
	block, found := metadataListBlock(section)
	if !found {
		return []string{findingf("%s holds no fenced block under %s", metadataListSectionPath, metadataListHeading)}
	}
	list, err := os.ReadFile(filepath.Join(moduleDirectory, metadataListFileName))
	if err != nil {
		return []string{findingf("reading the list: %v; make metadata writes it", err)}
	}
	block, findings := applyMetadataListAdditions(block, additions)
	if 0 < len(findings) {
		return findings
	}
	if !bytes.Equal(list, block) {
		return []string{findingf("%s differs from §2.8's block at line %d: a row changes in the design, and make metadata brings it here", metadataListFileName, firstDifferentLine(list, block))}
	}
	return nil
}

func TestMetadataListIsSection2sBlock(t *testing.T) {
	repository := openThisCheckout(t)
	failFindings(t, "metadata list", metadataListFindingsWithAdditions(repository.topDirectory, repository.moduleDirectory, metadataListAdditions))
}

// An owner's answer ahead of the fold: the list holds the added text and the block does not yet.
func TestMetadataListPassesAnAdditionAheadOfTheFold(t *testing.T) {
	directory := plantMetadataList(t)
	additions := []metadataListAddition{{question: "a-question", block: "withdrawn: gone\n", list: "withdrawn: gone, and more\n"}}
	if err := os.WriteFile(filepath.Join(directory, metadataListFileName), []byte("# metadata_list.yml v1\nevs-1:\n  withdrawn: gone, and more\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	failFindings(t, "metadata list", metadataListFindingsWithAdditions(directory, directory, additions))
	// without its entry the same list is a hand edit
	wantFindings(t, metadataListFindings(directory, directory), "differs from §2.8's block at line 3")
}

// An entry is owed its text: a list still as the block writes it fails.
func TestMetadataListRefusesAListBehindItsAddition(t *testing.T) {
	directory := plantMetadataList(t)
	additions := []metadataListAddition{{question: "a-question", block: "withdrawn: gone\n", list: "withdrawn: gone, and more\n"}}
	wantFindings(t, metadataListFindingsWithAdditions(directory, directory, additions), "differs from §2.8's block at line 3")
}

// Once the design writes the line, or changes the text around it, the entry no longer applies and fails
// until it leaves.
func TestMetadataListRefusesAnAdditionTheBlockNoLongerHolds(t *testing.T) {
	directory := plantMetadataList(t)
	additions := []metadataListAddition{{question: "a-question", block: "withdrawn: went\n", list: "withdrawn: gone\n"}}
	wantFindings(t, metadataListFindingsWithAdditions(directory, directory, additions), "the addition for question a-question no longer applies")
}

// Text the block holds twice names no one place.
func TestMetadataListRefusesAnAdditionThatAppliesTwice(t *testing.T) {
	directory := plantMetadataList(t)
	additions := []metadataListAddition{{question: "a-question", block: "evs-1", list: "evs-2"}}
	section := "**The list**\n\n```yaml\n# metadata_list.yml v1\nevs-1:\n  withdrawn: see evs-1\n```\n"
	if err := os.WriteFile(filepath.Join(directory, metadataListSectionPath), []byte(section), 0o600); err != nil {
		t.Fatal(err)
	}
	wantFindings(t, metadataListFindingsWithAdditions(directory, directory, additions), "holds its text 2 times")
}

// An entry names its question and changes something.
func TestMetadataListRefusesAnEmptyAddition(t *testing.T) {
	directory := plantMetadataList(t)
	for _, addition := range []metadataListAddition{
		{block: "withdrawn: gone\n", list: "withdrawn: gone, and more\n"},
		{question: "a-question", list: "withdrawn: gone, and more\n"},
		{question: "a-question", block: "withdrawn: gone\n", list: "withdrawn: gone\n"},
	} {
		wantFindings(t, metadataListFindingsWithAdditions(directory, directory, []metadataListAddition{addition}), "names no question or changes nothing")
	}
}

// A module directory holding what make metadata reads, and a list it would write.
func plantMetadataList(t *testing.T) string {
	t.Helper()
	directory := t.TempDir()
	if err := os.MkdirAll(filepath.Join(directory, filepath.Dir(metadataListSectionPath)), 0o700); err != nil {
		t.Fatal(err)
	}
	section := "### 2.8\n\n```yaml\nnot: this block\n```\n\n**The list** (the only TTL table):\n\n```yaml\n# metadata_list.yml v1\nevs-1:\n  withdrawn: gone\n```\n\nAfter it.\n"
	if err := os.WriteFile(filepath.Join(directory, metadataListSectionPath), []byte(section), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, metadataListFileName), []byte("# metadata_list.yml v1\nevs-1:\n  withdrawn: gone\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return directory
}

func TestMetadataListPassesTheBlockItself(t *testing.T) {
	directory := plantMetadataList(t)
	failFindings(t, "metadata list", metadataListFindings(directory, directory))
}

// A release branch's shape: the section at the top, and the list one directory down in v2026/.
func TestMetadataListReadsTheSectionBesideAReleaseModule(t *testing.T) {
	topDirectory := plantMetadataList(t)
	moduleDirectory := filepath.Join(topDirectory, "v2026")
	if err := os.Mkdir(moduleDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(topDirectory, metadataListFileName), filepath.Join(moduleDirectory, metadataListFileName)); err != nil {
		t.Fatal(err)
	}
	failFindings(t, "metadata list", metadataListFindings(topDirectory, moduleDirectory))
	wantFindings(t, metadataListFindings(moduleDirectory, moduleDirectory), "reading §2.8")
}

func TestMetadataListRefusesAHandEdit(t *testing.T) {
	directory := plantMetadataList(t)
	if err := os.WriteFile(filepath.Join(directory, metadataListFileName), []byte("# metadata_list.yml v1\nevs-1:\n  withdrawn: edited\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	wantFindings(t, metadataListFindings(directory, directory), "differs from §2.8's block at line 3")
}

func TestMetadataListRefusesAnEditedComment(t *testing.T) {
	directory := plantMetadataList(t)
	if err := os.WriteFile(filepath.Join(directory, metadataListFileName), []byte("# metadata_list.yml v2\nevs-1:\n  withdrawn: gone\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	wantFindings(t, metadataListFindings(directory, directory), "differs from §2.8's block at line 1")
}

func TestMetadataListRefusesAMissingList(t *testing.T) {
	directory := plantMetadataList(t)
	if err := os.Remove(filepath.Join(directory, metadataListFileName)); err != nil {
		t.Fatal(err)
	}
	wantFindings(t, metadataListFindings(directory, directory), "make metadata writes it")
}

func TestMetadataListRefusesASectionWithNoBlock(t *testing.T) {
	directory := plantMetadataList(t)
	if err := os.WriteFile(filepath.Join(directory, metadataListSectionPath), []byte("### 2.8\n\nNo list here.\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	wantFindings(t, metadataListFindings(directory, directory), "holds no fenced block")
}

// A block §2.8 opened and never closed is no block.
func TestMetadataListRefusesAnUnclosedBlock(t *testing.T) {
	directory := plantMetadataList(t)
	if err := os.WriteFile(filepath.Join(directory, metadataListSectionPath), []byte("**The list**\n\n```yaml\nevs-1:\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	wantFindings(t, metadataListFindings(directory, directory), "holds no fenced block")
}

// The real Makefile on a planted section, so make metadata and this rule are shown to read one block.
func runMakeMetadata(t *testing.T, directory string) error {
	t.Helper()
	makefile, err := os.ReadFile(filepath.Join(openThisCheckout(t).moduleDirectory, "Makefile"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "Makefile"), makefile, 0o600); err != nil {
		t.Fatal(err)
	}
	command := exec.Command("make", "metadata")
	command.Dir = directory
	if output, err := command.CombinedOutput(); err != nil {
		return fmt.Errorf("%w\n%s", err, output)
	}
	return nil
}

func TestMakeMetadataRestoresAHandEdit(t *testing.T) {
	directory := plantMetadataList(t)
	if err := os.WriteFile(filepath.Join(directory, metadataListFileName), []byte("edited\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runMakeMetadata(t, directory); err != nil {
		t.Fatal(err)
	}
	failFindings(t, "metadata list", metadataListFindings(directory, directory))
}

// With no block to copy it fails, and an empty list never replaces a real one.
func TestMakeMetadataKeepsTheListWithoutABlock(t *testing.T) {
	directory := plantMetadataList(t)
	if err := os.WriteFile(filepath.Join(directory, metadataListSectionPath), []byte("### 2.8\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runMakeMetadata(t, directory); err == nil {
		t.Errorf("make metadata succeeded with nothing to copy")
	}
	list, err := os.ReadFile(filepath.Join(directory, metadataListFileName))
	if err != nil {
		t.Fatal(err)
	}
	if len(list) == 0 {
		t.Errorf("make metadata emptied the list")
	}
}
