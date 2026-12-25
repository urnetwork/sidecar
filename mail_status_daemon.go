//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The control protocol's mail.status (§15.6), which ur mail status, ur status and a desktop app's inbox read.
package sidecar

// mail.status's reply: the status, ids and flags only. Receiving to Problem are this device's receiver; Sender is its
// sender, nil from a daemon that says nothing of one, whose status then prints no sender line.
type DaemonMailStatus struct {
	Enabled          bool              `json:"enabled"`
	NetworkKnown     bool              `json:"network_known"`
	StorageFull      bool              `json:"storage_full,omitempty"`
	Spent            bool              `json:"spent,omitempty"`
	DirectMx         bool              `json:"direct_mx,omitempty"`
	Receiving        bool              `json:"receiving"`
	Listening        bool              `json:"listening"`
	Serving          bool              `json:"serving"`
	ApprovalId       *Id               `json:"approval_id,omitempty"`
	Problem          string            `json:"problem,omitempty"`
	Sender           *DaemonMailSender `json:"sender,omitempty"`
	MailIndexer      bool              `json:"mail_indexer"`
	MailIndexerKnown bool              `json:"mail_indexer_known"`
	Prompt           string            `json:"prompt,omitempty"`
	// What the member is told of an indexer enclave that reads their incoming mail (DESIGN-COMPUTE §11.10).
	IndexerNotice *MailIndexerNotice `json:"indexer_notice,omitempty"`
	// The mail apps on other computers that connect without post-quantum protection, or were refused for their TLS
	// (Daemon.MailApps, which the daemon sets).
	MailApps []*MailAppConnection `json:"mail_apps,omitempty"`
	// The receiver's MailClientReceiverStatus.OlderTlsSessionCount.
	OlderTlsSessionCount uint64 `json:"older_tls_session_count,omitempty"`
}

// mail.status's sender part (MailClientSenderStatus): whether this device's sender runs, and why not where it does not.
type DaemonMailSender struct {
	Running bool   `json:"running"`
	Problem string `json:"problem,omitempty"`
}

// The reply of status.
func NewDaemonMailStatus(status *MailClientStatus) *DaemonMailStatus {
	reply := &DaemonMailStatus{
		Enabled:          status.Enabled,
		Receiving:        status.Receiver.Running,
		Listening:        status.Receiver.Listening,
		Serving:          status.Receiver.Serving,
		ApprovalId:       status.Receiver.ApprovalId,
		Problem:          status.Receiver.Problem,
		Sender:           &DaemonMailSender{Running: status.Sender.Running, Problem: status.Sender.Problem},
		MailIndexer:      status.MailIndexer,
		MailIndexerKnown: status.MailIndexerKnown,
		Prompt:           status.Prompt,
		IndexerNotice:    status.IndexerNotice,

		OlderTlsSessionCount: status.Receiver.OlderTlsSessionCount,
	}
	if status.Network != nil {
		reply.NetworkKnown = true
		reply.StorageFull = status.Network.StorageFull
		reply.Spent = status.Network.Spent
		reply.DirectMx = status.Network.DirectMx
	}
	return reply
}
