//go:build !js && !ios && !android && !sdk_mobile_bind

// Watchers use the daemon's session lifetime. No RPC argument can resume
// a wait from another socket, a reused terminal or a different relay.
package mcp

import "github.com/urnetwork/sidecar"

// A request is outstanding until the bounded poll returns and the hook
// path has been restored. An uncertain call cannot be repeated.
type attachedWatchConnection struct {
	relay   *sidecar.AttachedHarnessRelay
	version uint32
	session string
	watch   *sidecar.AttachedHarnessWatch
	busy    bool
	closed  bool
}

// Bind the App without accepting a conversation from the command line.
// Renewals on either protocol repeat the exact session learned on that
// connection. An ordinary monitor may narrow its first lookup by session.
func (self *mcpAttachedBindings) claimWatch(done <-chan struct{}, relay *sidecar.AttachedHarnessRelay, request *HookTaskRequest) (*attachedWatchConnection, error) {
	if done == nil || relay == nil || request == nil || request.Sidecar && (relay.Binary != "agy" || self.appOwner == nil) {
		return nil, errHookTaskUnavailable
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	select {
	case <-done:
		return nil, errHookTaskUnavailable
	default:
	}
	if current := self.watchers[done]; current != nil {
		if current.closed || current.busy || current.relay != relay || current.version != request.Version || current.session != request.Session {
			return nil, errHookTaskUnavailable
		}
		current.busy = true
		return current, nil
	}
	if request.Sidecar && request.Session != "" {
		return nil, errHookTaskUnavailable
	}
	if self.watchers == nil {
		self.watchers = map[<-chan struct{}]*attachedWatchConnection{}
	}
	connection := &attachedWatchConnection{relay: relay, version: request.Version, busy: true}
	self.watchers[done] = connection
	go func() {
		<-done
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		delete(self.watchers, done)
	}()
	return connection, nil
}

// A failed watch leaves no usable cursor. Success may continue on this
// same bounded connection, with a matching registration and no active wait.
func (self *mcpAttachedBindings) finishWatch(connection *attachedWatchConnection, watch *sidecar.AttachedHarnessWatch, reply *HookTaskReply) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	connection.busy = false
	if reply == nil || watch == nil || reply.Version != connection.version || reply.Session == "" {
		connection.closed = true
		return
	}
	connection.session = reply.Session
	connection.watch = watch
}
