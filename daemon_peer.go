//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// Who holds the other end of a session (§5.8, §16.7). The system names the process that connected by its pid alone, and
// a pid is handed on once its process has ended. A program can connect, start a second program that keeps the
// connection, and end: the pid then names nobody or, later, a stranger whose ancestry says nothing of the caller. So the
// daemon reads the process's start time with its pid when it takes the connection, before it waits for anything the
// caller sends, and the hello keeps both. Every rule that reads the caller's ancestry for a call holds what it reads to
// that identity: a pid that names another process counts as one that has ended, and a caller that has ended counts as an
// agent and is given nothing that had to taint its runs first.
//
// What is left is the moment between the connection and its being taken, in which a pid would have to be handed out
// again. The programs that do not read the hello find the identity in the call's context.

package sidecar

import (
	"context"
	"net"
	"sync/atomic"
)

// The start time of a caller whose process had ended before the daemon took its connection: no process has it.
const daemonPeerEnded = int64(-1)

// The process at conn's other end, read now: pid 0 where the system names none.
func daemonPeerProcess(conn net.Conn) ProcessIdentity {
	return daemonPeerProcessOn(SystemProcessTable(), daemonPeerPid(conn))
}

// daemonPeerProcess of the pid the system names, on a process table.
func daemonPeerProcessOn(table ProcessTable, pid int) ProcessIdentity {
	if pid <= 0 {
		return ProcessIdentity{}
	}
	process, err := table.Process(pid)
	if err != nil {
		return ProcessIdentity{Pid: pid, StartMillis: daemonPeerEnded}
	}
	return process.Identity
}

// Names the process at the session's other end. Nothing else sets PeerPid.
func (self *DaemonHello) setPeer(process ProcessIdentity) {
	self.PeerPid, self.PeerStartMillis = int64(process.Pid), process.StartMillis
}

// Whether process, as it reads now, is the one that connected.
func (self *DaemonHello) PeerIs(process ProcessIdentity) bool {
	return process.Known() && int64(process.Pid) == self.PeerPid && (self.PeerStartMillis == 0 || process.StartMillis == self.PeerStartMillis)
}

// The context key of a call's peer.
type daemonPeerKey struct{}

// What a call's context carries of its caller.
type daemonPeer struct {
	hello *DaemonHello
	// By what a rule took the caller for an agent while it judged the call.
	sign atomic.Pointer[agentSign]
}

// By what a caller was taken for an agent (agent_mark.go): a variable in its environment or its leaders', a harness's
// program above it, or both.
type agentSign struct {
	mark    string
	program string
}

// ctx, carrying hello as its call's.
func withDaemonPeer(ctx context.Context, hello *DaemonHello) context.Context {
	return context.WithValue(ctx, daemonPeerKey{}, &daemonPeer{hello: hello})
}

// The peer of the call ctx carries; nil outside a call.
func daemonPeerOf(ctx context.Context) *daemonPeer {
	peer, _ := ctx.Value(daemonPeerKey{}).(*daemonPeer)
	return peer
}

// Notes by what a rule took the caller of ctx's call for an agent, for the refusal to say so.
func noteAgentSign(ctx context.Context, sign *agentSign) {
	if peer := daemonPeerOf(ctx); peer != nil {
		peer.sign.Store(sign)
	}
}

// What noteAgentSign noted in ctx's call; nil for nothing.
func notedAgentSign(ctx context.Context) *agentSign {
	if peer := daemonPeerOf(ctx); peer != nil {
		return peer.sign.Load()
	}
	return nil
}

// Whether process, as it reads now, may stand for its pid in the call ctx carries: false only where the pid is the
// caller's and the process is another one.
func DaemonPeerStands(ctx context.Context, process ProcessIdentity) bool {
	peer := daemonPeerOf(ctx)
	return peer == nil || peer.hello == nil || int64(process.Pid) != peer.hello.PeerPid || peer.hello.PeerIs(process)
}
