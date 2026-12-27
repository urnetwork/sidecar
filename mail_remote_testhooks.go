//go:build sidecar_testhooks && !sidecar_http && !sidecar_page && !ios_extension

// Remote mail's two ends for a test outside this package (STORAGE-814 T60; FS-148's mail case on T2,
// sidecartest/mailworld/paired.go): a world that pairs islands without a running Sidecar mounts the receiver's route
// on an island store it holds, judged by the Sidecar's own judge over that island's pairings, and reads each reply as
// the paired device's caller reads one (mail_remote_dial.go). The route, the judge and the reply's framing are the
// shipping code; only where the pairings come from is the world's. For FS-148's send case (STORAGE-814 T77,
// sidecartest/mailworld/paired_send.go) a paired desktop that proves composes its SmtpSender over the mailbox a
// proved send's filing is (mail_remote_prover.go), as the Sidecar's composition does (mail_remote_prover_sidecar.go).
//
// Only the sidecar_testhooks build has it, which no release leg is (§22.4).

package sidecar

import (
	"context"
	"net/http"
)

// The receiver's remote mail route over client, as mountMailRemote mounts it with StorageRoutePairedMail, judged as
// the Sidecar judges it (judgeMailRemote): pairedPeers answers the island's standing bit-5 admissions less the peers
// its pairing engine refuses at once, as Sidecar.PairedPeers does, and peerRefused the refused ones, as
// Sidecar.IslandPairingPeerRefused does.
func MailRemoteTestHandler(client *MailClient, pairedPeers func() []PairedPeer, peerRefused func(peerId Id) bool) http.Handler {
	return client.remoteHandler(mailRemotePairedJudge(pairedPeers, peerRefused), nil)
}

// The reply response carries, as the paired device's caller reads it: a refusal's code as its sentinel, else the
// frame's JSON and its body within settings' bounds, the body's close calling closeIdle after the response's own.
// settings nil takes the defaults, closeIdle nil closes nothing more.
func MailRemoteTestReply(response *http.Response, settings *MailRemoteSettings, closeIdle func()) (*MailRemoteReply, error) {
	if settings == nil {
		settings = DefaultMailRemoteSettings()
	}
	if closeIdle == nil {
		closeIdle = func() {}
	}
	return mailRemoteReplyOf(response, settings, closeIdle)
}

// Installs the receiver's paired wake on a world without a running Sidecar. Its own island supplies
// the admissions and the storage push. The returned callback is the mail component's ingest callback.
func MailRemoteTestWake(ctx context.Context, client *MailClient, peers func() []PairedPeer, push *StorageWakePush) (func(*MailMessage), error) {
	binding, _, err := client.bound()
	if err != nil {
		return nil, err
	}
	var wake *MailRemoteWake
	wake, err = NewMailRemoteWake(ctx, &MailRemoteWakeArgs{
		Peers: func() []Id {
			var ids []Id
			for _, peer := range peers() {
				ids = append(ids, peer.SidecarId)
			}
			return ids
		},
		Send: func(ctx context.Context, ids []Id, topic string, version uint64) error {
			return push.hintPaired(ctx, ids, topic, version, wake.stillNeeded)
		},
		Clock:        client.clock,
		Settings:     client.settings.RemoteWake,
		OwnSidecarId: client.sidecarId,
	})
	if err != nil {
		return nil, err
	}
	client.stateLock.Lock()
	if client.closed || client.pairedWake != nil {
		client.stateLock.Unlock()
		wake.Close()
		return nil, ErrMailRemoteWakeInvalid
	}
	client.pairedWake = wake
	client.stateLock.Unlock()
	return client.ingestArgs(&mailComponentRun{ctx: ctx}, binding, Id{}).Message, nil
}

// The mailbox a paired desktop's SmtpSender and prover host reach for its proved sends, over filing (the receiver's
// outcomes, file_outcomes and file_dsn): or/ and DSNs through the filing, no outbox, and the device's own prover
// record kept in it, as the Sidecar's composition builds it.
func MailRemoteTestSmtpMailbox(filing MailRemoteFiling) SmtpMailbox {
	return newMailRemoteSmtpMailbox(filing)
}
