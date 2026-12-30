//go:build !ios_extension && !sidecar_http && !js

// The daemon's methods for the pages of bringing files into the network's storage and of its full copies
// (daemon_storage_pages.go), as an app and ur name them:
//
//	storage.join.page        plain: StorageJoinPage
//	storage.join.act         Confirm: StorageJoinAct
//	storage.bring_back.page  plain: StorageBringBackPage
//	storage.bring_back.act   Confirm: StorageBringBackAct, whose Dir is an absolute path. No reply, error or log line holds a word
//	storage.copies.page      plain: StorageCopies
//	storage.copies.act       Confirm: StorageCopiesAct, under the daemon's own presence prompt
//	storage.copies.begin     Confirm: StorageCopiesAct, for an app with a presence key of its own; storage.copies.finish then
//	                         takes the evidence (§5.8's two calls)
//
// A page's reply is the page. An act's is DaemonStoragePageReply: a refusal, or nothing where it was done.

package sidecar

const (
	DaemonMethodStorageJoinPage      = "storage.join.page"
	DaemonMethodStorageJoinAct       = "storage.join.act"
	DaemonMethodStorageBringBackPage = "storage.bring_back.page"
	DaemonMethodStorageBringBackAct  = "storage.bring_back.act"
	DaemonMethodStorageCopiesPage    = "storage.copies.page"
	DaemonMethodStorageCopiesAct     = "storage.copies.act"
	DaemonMethodStorageCopiesBegin   = "storage.copies.begin"
	DaemonMethodStorageCopiesFinish  = "storage.copies.finish"
)

// A page method's params.
type DaemonStoragePageParams struct {
	Network string `json:"network,omitempty"`
}

// A step on the page that brings files into the storage, and the network it is for.
type DaemonStorageJoinActParams struct {
	Network string `json:"network,omitempty"`
	StorageJoinAct
}

// A step on the page that brings files back, and the network it is for.
type DaemonStorageBringBackActParams struct {
	Network string `json:"network,omitempty"`
	StorageBringBackAct
}

// A step on the page of the storage's full copies, and the network it is for.
type DaemonStorageCopiesActParams struct {
	Network string `json:"network,omitempty"`
	StorageCopiesAct
}

// An act's reply.
type DaemonStoragePageReply struct {
	Refusal *DaemonStorageRefusal `json:"refusal,omitempty"`
}

// The refusal as an error, nil for none.
func (self *DaemonStoragePageReply) Err() error {
	if self.Refusal == nil {
		return nil
	}
	return &StorageRefusalError{Code: self.Refusal.Code, Message: self.Refusal.Message}
}
