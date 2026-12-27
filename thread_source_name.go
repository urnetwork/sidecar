//go:build !ios_extension && !sidecar_http

// Where a review's row came from, with the device named (DESIGN-UI T35's source): "Claude Code on dana-laptop", and
// for an enclave's agent the enclave, "in the enclave build1", so its question names it (§36.12, T32). The names are
// the config's own and the roster's, read on this device; a device neither names keeps the row's source as it was.

package sidecar

import "context"

// The names a thread store has for the devices its threads came from. A store that knows none does not implement it.
type threadDeviceNames interface {
	// The network's devices by id, as the config names them.
	threadDeviceNames(ctx context.Context) (map[Id]string, error)
	// The enclave of the person's that writes as device, empty where none does.
	threadEnclaveName(ctx context.Context, device Id) string
}

// What a row says of source on the named device or in the named enclave, empty where it adds nothing.
func threadSourceText(source ThreadSource, device, enclave string) string {
	place := ""
	switch {
	case enclave != "":
		place = " in the enclave " + HarnessSanitizeLine(enclave)
	case device != "":
		place = " on " + HarnessSanitizeLine(device)
	default:
		return ""
	}
	switch source.Kind {
	case ThreadSourceRun:
		if source.RunId != nil {
			return threadReviewSource(source) + place
		}
	case ThreadSourceSession:
		if name := attachedDisplayName(source.Harness); name != "" {
			return name + place
		}
		if source.Harness != "" {
			return source.Harness + place
		}
	}
	return ""
}

// Names the device of each row that is a thread of versions.
func (self *Harness) nameThreadSources(ctx context.Context, review *ThreadReview, versions []*ThreadVersion) {
	store, ok := self.threads.store.(threadDeviceNames)
	if !ok || len(review.Groups) == 0 {
		return
	}
	devices, err := store.threadDeviceNames(ctx)
	if err != nil {
		self.log.Warningf("[harness]the review's devices have no names: %v", err)
		return
	}
	idVersions := map[string]*ThreadVersion{}
	for _, version := range versions {
		if version != nil && version.Thread != nil {
			idVersions[threadReviewId(version.Thread.Id)] = version
		}
	}
	for _, group := range review.Groups {
		for _, row := range group.Rows {
			version := idVersions[row.Id]
			if version == nil || row.Question != nil {
				continue
			}
			holder := threadHolder(version)
			device, enclave := devices[holder], ""
			if device == "" && holder != (Id{}) {
				enclave = self.threads.enclaveName(ctx, store, holder)
			}
			if text := threadSourceText(version.Thread.Source, device, enclave); text != "" {
				row.Source = text
			}
		}
	}
}

// The name of the enclave that writes as holder. An incarnation's id is its own and its enclave keeps its name, so a
// name found once is kept, and a badge read again asks for none.
func (self *harnessThreads) enclaveName(ctx context.Context, store threadDeviceNames, holder Id) string {
	name, held := func() (string, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		name, held := self.idEnclaves[holder]
		return name, held
	}()
	if held {
		return name
	}
	if name = store.threadEnclaveName(ctx, holder); name == "" {
		return ""
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.idEnclaves == nil {
		self.idEnclaves = map[Id]string{}
	}
	self.idEnclaves[holder] = name
	return name
}
