//go:build !sidecar_http && !ios_extension

// The seam through which a host hands the storage service its engines (§5.4's SidecarConnectSettings.StorageEngines,
// D-CORE-21, D-REPO-10). The root never imports an engine (§4.4), so the host builds evs and gkm over the ServiceHost
// the service filled for one store: every host takes storageengines.New, which calls evsservice.NewLocalEvs and
// gkmservice.NewLocalGkm.

package sidecar

// Builds a held store's evs and gkm over host, which the storage service filled from its backend, memory, tasks,
// quota, hints, gates, clock check and authenticator. It may set host.Budget, the local write order, before building
// either engine; the service reads it back. Either engine may also offer GateCache() *AclGateCache, the store's
// verified gate cache, which the service then classifies its peers by. An error leaves the store unopened.
type SidecarStorageEngines func(host *ServiceHost) (evs HttpEngine, gkm HttpEngine, err error)

// The network of the store whose service filled host, which an engine for one network (gkm's NewLocalGkm) is built
// for; false for a host no storage service filled.
func StorageHostNetworkId(host *ServiceHost) (Id, bool) {
	if host == nil {
		return Id{}, false
	}
	gates, ok := host.Gates.(*StorageGates)
	if !ok || gates == nil {
		return Id{}, false
	}
	return gates.networkId, true
}

// What a held store's engines say in its device's own log: a failed job and an alarm, which nothing else shows the person
// who holds the store, and not a line for each request, as a hosted service's log has.
type storageEngineLogger struct {
	Logger
}

// log for a held store's engines.
func newStorageEngineLogger(log Logger) Logger {
	return storageEngineLogger{Logger: log}
}

// Drops args.
func (self storageEngineLogger) Info(args ...any) {
}

// Drops the line.
func (self storageEngineLogger) Infof(format string, args ...any) {
}

// Every level is off.
func (self storageEngineLogger) V(level int32) Verbose {
	return noopVerbose{}
}
