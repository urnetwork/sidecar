//go:build !ios_extension && !sidecar_http && !js

// The wire of a desktop app's setup of another device as the mail store (daemon_mail_store.go).

package sidecar

const (
	// Whether this device may offer the setup. No other device is asked.
	DaemonMethodMailStoreAllowed = "mail.store.allowed"
	// The one receiver the Owner may choose, asked now.
	DaemonMethodMailStoreReceiver = "mail.store.receiver"
	// The Owner's choice of the receiver shown, in the two calls of an act with a presence check. Confirm methods.
	DaemonMethodMailStoreDesignateBegin  = "mail.store.designate.begin"
	DaemonMethodMailStoreDesignateFinish = "mail.store.designate.finish"
)

// The params of mail.store.allowed and mail.store.receiver.
type DaemonMailStoreParams struct {
	Network string `json:"network"`
}

// mail.store.allowed's reply.
type DaemonMailStoreAllowedReply struct {
	Allowed bool `json:"allowed"`
}

// mail.store.designate.begin's params: the receiver the person was shown.
type DaemonMailStoreDesignateParams struct {
	Network   string `json:"network"`
	SidecarId Id     `json:"sidecar_id"`
}
