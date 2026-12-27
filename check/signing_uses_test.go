//go:build sidecar_check

// The list §2.6's Algorithms rule holds every bound file to (signing_inventory_test.go; owner decision 821,
// D-TRUST-14): where Ed25519, P-256 and RSA-2048 may still appear, each with the §2.6 row it rests under and why.

package check

// §2.6's Algorithms table's rows, each by the key a use names, as its Use cell reads.
func defaultCurveRows() map[string]string {
	return map[string]string{
		"statements":     "Statements: identity, recovery, Delegation, forwarding and share keys (§6.9)",
		"agent-subkeys":  "Signatures read only inside a double-signed statement: agent subkeys' (§5.5), their `AgentCert` carrying none",
		"session":        "A session between two sidecars (§6.4)",
		"service-tls":    "A device's connections to URnetwork's services",
		"tokens":         "api's tokens and `rev/` objects (§7.8)",
		"socket-tickets": "Socket tickets (§9.6)",
		"presence":       "Presence keys (§16.6)",
		"dkim":           "DKIM (§14.6)",
		"ssh":            "A member's SSH signing key (§16.6's `sshsig`)",
		"vendors":        "TEE evidence, and payments on chains (DESIGN-COMPUTE.md §2.6, §10, §21)",
		"ssh-host":       "SSH host keys (§12.5, §12.6; git's ssh front)",
		"outside":        "What others sign or offer (§14.6, §15.5)",
		"record-log":     "The record log's checkpoints (RECORD.md §10.2)",
		"stack-device":   "A device's key for a stack in the person's own cloud (DESIGN-COMPUTE §11.7, D-ENC-21)",
		"passkey":        "Passkeys for outside sites (§15.8)",
		"wallet-sign-in": "A chain wallet that signs in to its network (DESIGN-MCP.md §51.5)",
	}
}

// Each use is keyed by file and algorithm. Pending uses carry their ledger decision.
func defaultCurveUses() map[string]curveUse {
	return map[string]curveUse{
		"api_dpop.go ed25519": {
			row: "tokens",
			why: "DPoP's proof by the ClientKey, which guards only a stolen token",
		},
		"api_routes_core.go ed25519": {
			row: "session",
			why: "the ClientPublicKey an enrollment sends, connect's ClientKey: connect's own ClientKey proof, on which nothing rests alone",
		},
		"attest_collateral.go p-256": {
			row: "vendors",
			why: "Intel's, AMD's and NVIDIA's collateral, signed as each vendor signs it",
		},
		"attest_gce_vtpm.go p-256": {
			row: "vendors",
			why: "Google's Shielded VM vTPM quote, under an attestation key Google's CA certifies, checked as Google signs it",
		},
		"attest_policy_root.go ed25519": {
			question: "owner decision 1199",
			why:      "reads the compute policy's Ed25519 keys, each beside an ML-DSA-87 one, and refuses a key that signs releases or notices for another use",
		},
		"attest_policy_signature.go ed25519": {
			question: "owner decision 1199",
			why:      "the compute policy's Ed25519 signature line, beside an ML-DSA-87 one, both of which must verify: §2.6's Algorithms names releases, whose keys these are in part, and not the policy",
		},
		"bridge_compile_rows.go ed25519": {
			row: "session",
			why: "a host's ClientKey, refused where it is the identity key's Ed25519 half: connect's own ClientKey proof, on which nothing rests alone",
		},
		"bridge_forward_client.go ed25519": {
			row: "session",
			why: "the forwarding client's ClientKey seed: connect's own ClientKey proof, on which nothing rests alone",
		},
		"bridge_forward_sign.go ed25519": {
			row: "session",
			why: "a forwarding window's ClientKey, which the window delegation names: connect's own ClientKey proof, on which nothing rests alone",
		},
		"bridge_setup_forward.go ed25519": {
			row: "session",
			why: "the forwarding client's ClientKey: connect's own ClientKey proof, on which nothing rests alone",
		},
		"bridge_sign.go ed25519": {
			row: "session",
			why: "a forwarding window's ClientKey, which the window delegation names: connect's own ClientKey proof, on which nothing rests alone",
		},
		"cli/cmd_enclave_daemon.go ed25519": {
			row: "ssh-host",
			why: "an enclave incarnation's ssh-ed25519 host key, registered from the daemon: an SSH host key, for which §2.6's SSH row (a member's sshsig key) is no row",
		},
		"cli/cmd_signup.go ed25519": {
			row: "wallet-sign-in",
			why: "an agent's Solana wallet key signs api's sign-in challenge, as Solana signs; the double key taken from its seed signs the same challenge beside it, and api admits neither alone",
		},
		"cli/cmd_signup_wallet.go ed25519": {
			row: "wallet-sign-in",
			why: "makes and keeps that wallet key, whose seed the double key beside it comes from",
		},
		"cli/presence_fido.go p-256": {
			row: "presence",
			why: "a FIDO authenticator's presence key, a P-256 point",
		},
		"client_key_listing.go ed25519": {
			row: "session",
			why: "this device's own ClientKey, compared with the platform's listing of it and published again: connect's own ClientKey proof, on which nothing rests alone",
		},
		"cloud_aws_link.go p-256": {
			row: "stack-device",
			why: "refuses a stack's device CA unless its key is P-256, the device key's curve (QD-1540)",
		},
		"cloud_aws_sigv4.go p-256": {
			row: "stack-device",
			why: "Roles Anywhere's AWS4-X509-ECDSA-SHA256 signature by the device's P-256 key for the stack, on which that stack's sign-in rests alone",
		},
		"cloud_ca.go p-256": {
			row: "stack-device",
			why: "the device's self-signed CA for a stack over its P-256 key, which the cloud's trust store accepts for that stack alone",
		},
		"cloud_key.go p-256": {
			row: "stack-device",
			why: "the device's P-256 key for a stack, P-256 because the hardware signers (Secure Enclave, StrongBox) sign no other curve (QD-1540)",
		},
		"computeservice/provider_engy.go ed25519": {
			row: "vendors",
			why: "engy's receipt keys, the provider's own",
		},
		"computeservice/provider_form_testhooks.go ed25519": {
			row: "vendors",
			why: "a stand-in provider's receipt key, the provider's own, in a build with sidecar_testhooks alone",
		},
		"config_admin_command.go ed25519": {
			row: "tokens",
			why: "an admin command's DPoP key and its thumbprint, which guard only a stolen token",
		},
		"config_enclave.go ed25519": {
			row: "ssh-host",
			why: "an ssh-ed25519 key a sidecar registers under the enclaves feature: an SSH host key, for which §2.6's SSH row (a member's sshsig key) is no row",
		},
		"config_forwarding.go ed25519": {
			row: "session",
			why: "a forwarding host's ClientKey's size: connect's own ClientKey proof, on which nothing rests alone",
		},
		"config_keys.go ed25519": {
			row: "ssh",
			why: "a member's ssh-ed25519 sshsig key, which the record says rests on a 256-bit curve (SshKeyRestsOn256BitCurve)",
		},
		"daemon_rpc.go ed25519": {
			row: curveUseRestsOnNothing,
			why: "names Ed25519's private key type among those the daemon's JSON-RPC never carries",
		},
		"device/bridge_link.go ed25519": {
			row: "session",
			why: "a host's ClientKey and its client_signature in a binding the identity key double-signs: connect's own ClientKey proof, on which nothing rests alone",
		},
		"device/bridge_rules.go ed25519": {
			row: "session",
			why: "a bridge rule's ClientKey's size: connect's own ClientKey proof, on which nothing rests alone",
		},
		"enclave_broker_source.go ed25519": {
			row: "ssh-host",
			why: "an enclave incarnation's ssh-ed25519 host key, read from its server's handshake to be registered: an SSH host key, for which §2.6's SSH row (a member's sshsig key) is no row",
		},
		"enclave_daemon.go ed25519": {
			row: "ssh-host",
			why: "an enclave incarnation's ssh-ed25519 host key, which the daemon holds: an SSH host key, for which §2.6's SSH row (a member's sshsig key) is no row",
		},
		"enclave_daemon_linux.go ed25519": {
			row: "ssh-host",
			why: "an enclave incarnation's ssh-ed25519 host key, through the daemon's socket: an SSH host key, for which §2.6's SSH row (a member's sshsig key) is no row",
		},
		"enclave_formats.go ed25519": {
			row: "ssh-host",
			why: "an enclave's ssh-ed25519 host key, and its ClientKey: an SSH host key, for which §2.6's SSH row (a member's sshsig key) is no row",
		},
		"enclave_guest.go ed25519": {
			row: "ssh-host",
			why: "an enclave's ssh-ed25519 host key seed, and its ClientKey seed: an SSH host key, for which §2.6's SSH row (a member's sshsig key) is no row",
		},
		"enclave_guest_cloud.go ed25519": {
			row: "ssh-host",
			why: "an enclave incarnation's ssh-ed25519 host key in the person's own cloud: an SSH host key, for which §2.6's SSH row (a member's sshsig key) is no row",
		},
		"evs_local_ssh.go ed25519": {
			row: "ssh-host",
			why: "git's ssh front's per-network ssh-ed25519 host key: an SSH host key, for which §2.6's SSH row (a member's sshsig key) is no row",
		},
		"git_host_person_key.go ed25519": {
			row: "ssh-host",
			why: "the person's own ssh-ed25519 key for a git host outside URnetwork, which signs in there and nowhere else: for which §2.6's SSH row (a member's sshsig key) is no row",
		},
		"harness_remote_list.go ed25519": {
			row: "ssh-host",
			why: "a device's registered ssh-ed25519 key's size, which marks the devices the remote Harness list offers (§12.5): a device's SSH key, for which §2.6's SSH row (a member's sshsig key) is no row",
		},
		"host_edge_identity.go ed25519": {
			row: "session",
			why: "an edge client's connect sequence TLS key, kept as stable as its client id",
		},
		"identity_agent.go ed25519": {
			row: "agent-subkeys",
			why: "an agent's subkey and its certificate, read only inside the identity key's double-signed entry (§5.5)",
		},
		"identity_binding.go ed25519": {
			row: "session",
			why: "the ClientKey and its client_signature in SidecarIdentityBinding, whose identity_signature is double: connect's own ClientKey proof, on which nothing rests alone",
		},
		"identity_binding_retry.go ed25519": {
			row: "session",
			why: "a pending binding's ClientKey seed: connect's own ClientKey proof, on which nothing rests alone",
		},
		"identity_credential.go ed25519": {
			row: "session",
			why: "the ClientKey seed a credential carries beside the identity seed: connect's own ClientKey proof, on which nothing rests alone",
		},
		"identity_keys.go ed25519": {
			row: "session",
			why: "the ClientKey seed the keychain keeps beside the identity seed: connect's own ClientKey proof, on which nothing rests alone",
		},
		"infer_provider_engy.go ed25519": {
			row: "vendors",
			why: "an engy receipt's signature, the provider's own",
		},
		"infer_provider_form_testhooks.go ed25519": {
			row: "vendors",
			why: "a stand-in provider's receipt signature, the provider's own, in a build with sidecar_testhooks alone",
		},
		"infer_tee_seller.go ed25519": {
			row: curveUseRestsOnNothing,
			why: "rejects a seller's price key if its hex encoding has the wrong length for an Ed25519 public key",
		},
		"mail_auth_canon.go ed25519": {
			row: "outside",
			why: "an inbound message's ed25519-sha256 DKIM signature (RFC 8463), the sender's choice",
		},
		"mail_passkey.go p-256": {
			row: "passkey",
			why: "§15.8's passkeys for outside sites, ES256 (COSE -7), the one algorithm every relying party accepts",
		},
		"mls_ciphersuite.go ed25519": {
			question: "QD-1733",
			why:      "MLS's Ed25519 leaf signature keys in the dark code, whose ML-DSA freeze stays later; its credential carries the double key",
		},
		"mls_credential.go ed25519": {
			question: "QD-1733",
			why:      "MLS's Ed25519 leaf signature keys in the dark code, whose ML-DSA freeze stays later; its credential carries the double key",
		},
		"mls_engine_real.go ed25519": {
			question: "QD-1733",
			why:      "MLS's Ed25519 leaf signature keys in the dark code, whose ML-DSA freeze stays later; its credential carries the double key",
		},
		"mls_external.go ed25519": {
			question: "QD-1733",
			why:      "MLS's Ed25519 leaf signature keys in the dark code, whose ML-DSA freeze stays later; its credential carries the double key",
		},
		"mls_framing.go ed25519": {
			question: "QD-1733",
			why:      "MLS's Ed25519 leaf signature keys in the dark code, whose ML-DSA freeze stays later; its credential carries the double key",
		},
		"mls_group.go ed25519": {
			question: "QD-1733",
			why:      "MLS's Ed25519 leaf signature keys in the dark code, whose ML-DSA freeze stays later; its credential carries the double key",
		},
		"mls_groupinfo.go ed25519": {
			question: "QD-1733",
			why:      "MLS's Ed25519 leaf signature keys in the dark code, whose ML-DSA freeze stays later; its credential carries the double key",
		},
		"mls_keypackage.go ed25519": {
			question: "QD-1733",
			why:      "MLS's Ed25519 leaf signature keys in the dark code, whose ML-DSA freeze stays later; its credential carries the double key",
		},
		"mls_leafnode.go ed25519": {
			question: "QD-1733",
			why:      "MLS's Ed25519 leaf signature keys in the dark code, whose ML-DSA freeze stays later; its credential carries the double key",
		},
		"mls_state.go ed25519": {
			question: "QD-1733",
			why:      "MLS's Ed25519 leaf signature keys in the dark code, whose ML-DSA freeze stays later; its credential carries the double key",
		},
		"mls_treekem.go ed25519": {
			question: "QD-1733",
			why:      "MLS's Ed25519 leaf signature keys in the dark code, whose ML-DSA freeze stays later; its credential carries the double key",
		},
		"page_member_presence_browser.go p-256": {
			row: "presence",
			why: "the browser authenticator's presence key, a P-256 point, beside the deciding device's double signature",
		},
		"presence_auth_data.go p-256": {
			row: "presence",
			why: "a new presence key's P-256 credential key, in its authenticator data",
		},
		"protocol/bridge/delegation.go ed25519": {
			row: "session",
			why: "a window delegation's window_client_public_key, a ClientKey: connect's own ClientKey proof, on which nothing rests alone",
		},
		"protocol/bridge/signed.go p-256": {
			row: "presence",
			why: "ecdsa-p256-sha256's check, which VerifySigned takes only for a presence key's own KeyRegister proof (D-MCP-43)",
		},
		"protocol/bridge/signed.go rsa-2048": {
			row: "presence",
			why: "webauthn-rs256's check, the least modulus it takes: Windows Hello's key on many computers, taken where a P-256 one is (D-MCP-43)",
		},
		"protocol/bridge/signed_ticket_evidence.go ed25519": {
			row: "socket-tickets",
			why: "VerifyTicketEvidence, the one check of an Ed25519 signature over a Signed's bytes, a socket ticket's",
		},
		"protocol/bridge/signing_key.go ed25519": {
			row: "statements",
			why: "the double key's Ed25519 half, which never verifies without its ML-DSA-65 half (D-PROTO-27)",
		},
		"pushservice/wake_vendor_apns.go p-256": {
			row: "vendors",
			why: "APNs' ES256 provider token, which Apple requires",
		},
		"record_agent_body.go ed25519": {
			row: "agent-subkeys",
			why: "an agent subkey's signature's size, inside the record entry the identity key double-signs (§5.5)",
		},
		"record_log.go ed25519": {
			row: "record-log",
			why: "a log key's Ed25519 half's size, beside its ML-DSA-44 half",
		},
		"record_log_note.go ed25519": {
			row: "record-log",
			why: "the Ed25519 lines of a checkpoint note and of a witness's cosignature, each beside an ML-DSA-44 line a verifier also needs",
		},
		"record_secret_match.go ed25519": {
			row: curveUseRestsOnNothing,
			why: "derives the Ed25519 forms a leaked seed would show, for the secret matcher (I-7)",
		},
		"record_secret_match_connect.go ed25519": {
			row: curveUseRestsOnNothing,
			why: "recognizes a leaked connect TLS key's Ed25519 form, for the secret matcher (I-7)",
		},
		"rpc_call.go ed25519": {
			row: "session",
			why: "a peer's ClientKey, as connect reports it: connect's own ClientKey proof, on which nothing rests alone",
		},
		"rpc_identity.go ed25519": {
			row: "session",
			why: "a peer's ClientKey, as connect reports it, beside the Hello's double-signed identity: connect's own ClientKey proof, on which nothing rests alone",
		},
		"rpc_peer.go ed25519": {
			row: "session",
			why: "a peer's ClientKey, as connect reports it: connect's own ClientKey proof, on which nothing rests alone",
		},
		"rpc_subprotocol.go ed25519": {
			row: "session",
			why: "a peer's ClientKey, as connect reports it: connect's own ClientKey proof, on which nothing rests alone",
		},
		"service_tls.go rsa-2048": {
			row: "service-tls",
			why: "the least RSA a service's certificate chain may hold, a chain §2.6 has all RSA or P-384",
		},
		"sidecar_new_connect.go ed25519": {
			row: "session",
			why: "connect's sequence TLS key, which every contract to the client commits to",
		},
		"smtp_dkim_keys.go rsa-2048": {
			row: "dkim",
			why: "each sending domain's RSA-2048 DKIM key (§14.6)",
		},
		"smtp_dnssec_chain.go ed25519": {
			row: "outside",
			why: "another zone's DNSSEC algorithm 15 signatures, the zone's choice",
		},
		"smtp_dnssec_chain.go p-256": {
			row: "outside",
			why: "another zone's DNSSEC algorithm 13 signatures, the zone's choice",
		},
		"smtpedgeservice/report_dkim.go ed25519": {
			row: "outside",
			why: "a report's ed25519-sha256 DKIM signature, the sender's choice",
		},
		"smtpproof/checker/transcript.go ed25519": {
			row: "outside",
			why: "a remote MX's TLS CertificateVerify under an Ed25519 certificate, the MX's choice",
		},
		"smtpproof/checker/transcript.go p-256": {
			row: "outside",
			why: "a remote MX's TLS CertificateVerify under a P-256 certificate, the MX's choice",
		},
		"smtpproof/tls_client.go p-256": {
			row: "outside",
			why: "the P-256 key share the prover offers a remote MX that has no ML-KEM",
		},
		"smtpproof/tls_wire.go ed25519": {
			row: "outside",
			why: "a remote MX's TLS CertificateVerify under an Ed25519 certificate, the MX's choice",
		},
		"smtpproof/tls_wire.go p-256": {
			row: "outside",
			why: "a remote MX's TLS CertificateVerify under a P-256 certificate, the MX's choice",
		},
		"socket_ticket.go ed25519": {
			row: "socket-tickets",
			why: "the sockets service's Ed25519 ticket signature, kept as evidence beside the lease key's MAC (D-SOCK-23), which admits",
		},
		"socketsservice/service.go ed25519": {
			row: "socket-tickets",
			why: "the sockets service's ticket signing key, whose signature a ticket keeps as evidence",
		},
		"socketsservice/ticket_keys.go ed25519": {
			row: "socket-tickets",
			why: "the sockets service's ticket signing keys and their rotation, whose signatures tickets keep as evidence",
		},
		"ssh_keys.go ed25519": {
			row: "ssh-host",
			why: "a device's ssh-ed25519 key for the bundled SSH (§12.5), its host key too (QD-1418), registered under the identity key's double-signed KeyRegister but authenticating a login by Ed25519 alone: for which §2.6's SSH row (a member's sshsig key) is no row",
		},
		"stream_conn.go ed25519": {
			row: "session",
			why: "a stream peer's ClientKey, as connect reports it: connect's own ClientKey proof, on which nothing rests alone",
		},
		"stream_peer.go ed25519": {
			row: "session",
			why: "a stream peer's ClientKey, as connect reports it: connect's own ClientKey proof, on which nothing rests alone",
		},
		"stream_session.go ed25519": {
			row: "session",
			why: "the ClientKey a peer's Hello verified under, which a stream held to its session keeps: connect's own ClientKey proof, on which nothing rests alone",
		},
		"tls_alpn_responder.go p-256": {
			row: curveUseRestsOnNothing,
			why: "a TLS-ALPN-01 challenge certificate's own key, read once by the CA's validator",
		},
	}
}
