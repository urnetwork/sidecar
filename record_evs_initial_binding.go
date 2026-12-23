//go:build !ios_extension && !js && !sidecar_http

package sidecar

import "context"

// Only direct streams opt in. A wrapper may implement its own ReadStream, with different
// results or errors. Only the built-in sealed store over native OS files opts into both transcripts.
func (self *RecordEvsStreams) initialVersions(ctx context.Context, direct RecordStreams, logId Id, writer Id) (recordInitialVersions, error) {
	if direct != self {
		return nil, nil
	}
	sealed, ok := self.store.(*sealedStore)
	if !ok || sealed == nil || sealed.instance == nil {
		return nil, nil
	}
	if backend, ok := sealed.instance.backend.(*osStoreBackend); !ok || backend == nil {
		return nil, nil
	}
	return self.stageInitialVersions(ctx, logId, writer)
}

// The caller owns a successful replay. On failure the caller receives no cursor and no partial data.
func (self *RecordEvsStreams) stageInitialVersions(ctx context.Context, logId Id, writer Id) (recordInitialVersions, error) {
	stage := newRecordInitialReplay(self.store)
	_, err := self.readStreamTo(ctx, recordStreamKey{repoId: logId, writerSidecarId: writer}, 0, nil, nil, stage, nil)
	if err != nil {
		return nil, recordMergeCloseError(err, stage.close())
	}
	return stage, nil
}
