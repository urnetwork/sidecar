//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"encoding/binary"
)

// Sealed temporary rows in the same order as the old generation was scanned.
type recordPinFinding struct {
	Writer Id
	Fork   bool
}

// Sync is the only writer of the stream counters and writer chains. It
// holds the log's sync lock for this entire pass. No state lock spans I/O.
func (self *recordPinHost) stage(ctx context.Context, reader *RecordReader, log *recordReadLog) (*recordPinCandidate, *Blob, error) {
	out := NewBlobWriter(self.scratch, NewBlobBudget(0))
	defer out.Abort()
	gap := false
	forked := map[Id]bool{}
	source := func(emit mergeOrderVisit) error {
		err := log.pinIndex.walk(ctx, func(row recordPinRow, writer bool) error {
			next := mergeOrderRow{Writer: row.Id, Seq: row.Seq, Leaf: row.Leaf, Ordinal: row.Seq}
			if !writer {
				return emit(next)
			}
			chain := log.writerChains[row.Id]
			if chain == nil || chain.head < row.Seq {
				gap = true
				if err := binary.Write(out, binary.BigEndian, recordPinFinding{Writer: row.Id}); err != nil {
					return err
				}
				next.Time = recordPinWriterKind
				return emit(next)
			}
			if chain.seqLeafs[row.Seq] != row.Leaf {
				// Neither a gap nor a fork can replace the head observed before it, as in RecordReader.pin.
				forked[row.Id] = true
				if err := binary.Write(out, binary.BigEndian, recordPinFinding{Writer: row.Id, Fork: true}); err != nil {
					return err
				}
				next.Time = recordPinWriterKind
				return emit(next)
			}
			return nil
		})
		if err != nil {
			return err
		}
		for id, version := range log.streamVersions {
			if err := emit(mergeOrderRow{Writer: id, Seq: version, Ordinal: version}); err != nil {
				return err
			}
		}
		for id, chain := range log.writerChains {
			if head := chain.judgedHead(); head.Seq > 0 && !forked[id] {
				row := mergeOrderRow{Time: recordPinWriterKind, Writer: id, Seq: head.Seq, Leaf: head.Leaf, Ordinal: head.Seq}
				if err := emit(row); err != nil {
					return err
				}
			}
		}
		return nil
	}
	candidate, err := self.build(ctx, reader.sidecarId, source)
	if err != nil {
		return nil, nil, err
	}
	candidate.index.retainedGap = gap
	findings, err := out.Blob()
	if err != nil {
		return nil, nil, recordMergeCloseError(err, candidate.index.rows.Close())
	}
	self.keep(findings)
	self.keep(candidate.index.rows)
	return candidate, findings, nil
}

// A callback may request shutdown or logout. Leave no page reader or
// admission outstanding while it runs. On refused reentry both temporary
// Blobs already belong to the closing session. A later failure cannot undo
// the prefix of alarm callbacks that has run.
func (self *recordPinHost) pin(ctx context.Context, reader *RecordReader, log *recordReadLog) (err error) {
	if err := self.enter(); err != nil {
		return err
	}
	admitted := true
	var cleanup error
	defer func() {
		if admitted {
			self.leave()
		}
		if cleanup != nil {
			reader.log.Warningf("[record]obsolete pin scratch was not removed: %s", cleanup)
		}
	}()
	candidate, findings, err := self.stage(ctx, reader, log)
	if err != nil {
		return err
	}
	installed := false
	defer func() {
		// Also clean up on cancellation or a callback panic. Only a
		// retired host takes ownership of the unfinished candidate.
		if !admitted {
			if self.enter() != nil {
				return
			}
			admitted = true
		}
		if findings != nil {
			err = recordMergeCloseError(err, self.drop(findings))
		}
		if !installed {
			err = recordMergeCloseError(err, self.drop(candidate.index.rows))
		}
	}()
	width := int64(binary.Size(recordPinFinding{}))
	for offset := int64(0); offset < findings.Size(); {
		count := min(blobChunkByteCount/width, (findings.Size()-offset)/width)
		batch := make([]recordPinFinding, count)
		in := NewBlobReader(BlobSection(findings, offset, count*width))
		err := binary.Read(in, binary.BigEndian, batch)
		in.Close()
		if err != nil {
			return err
		}
		offset += count * width
		admitted = false
		self.leave()
		for _, finding := range batch {
			if err := self.check(); err != nil {
				return err
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			id := func() Id {
				reader.stateLock.Lock()
				defer reader.stateLock.Unlock()
				return log.chainWriterWithLock(finding.Writer)
			}()
			reason := SidecarRecordAlarmChainGap
			if finding.Fork {
				reason = SidecarRecordAlarmChainFork
			}
			reader.raise(reason, log.logId, &id)
		}
		if err := self.enter(); err != nil {
			return err
		}
		admitted = true
	}
	err = self.drop(findings)
	findings = nil
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if log.payloads != nil {
		// The candidate remains session-owned. Archive preparation has
		// its own local reads and can lose admission between chunks.
		admitted = false
		self.leave()
		if err := log.payloads.preparePin(); err != nil {
			return err
		}
		if err := self.enter(); err != nil {
			return err
		}
		admitted = true
	}
	if err := candidate.index.write(ctx, reader.chain.store, log.logId); err != nil {
		return err
	}
	// Even a rename followed by a failed directory sync left the old
	// logical generation installed. Only a successful Commit reaches here.
	previous := log.pinIndex
	func() {
		reader.stateLock.Lock()
		defer reader.stateLock.Unlock()
		log.pinIndex, log.pins = candidate.index, candidate.summary
	}()
	installed = true
	cleanup = self.drop(previous.rows)
	return nil
}

// Puts pins in the place of every one the log's index holds, which no raise does: how pins fall to where a signed loss
// left the log (record_reader_loss.go).
func (self *recordPinHost) replace(ctx context.Context, reader *RecordReader, log *recordReadLog, pins *recordPins) error {
	if err := self.enter(); err != nil {
		return err
	}
	defer self.leave()
	candidate, err := self.build(ctx, reader.sidecarId, recordMapPinSource(pins))
	if err != nil {
		return err
	}
	self.keep(candidate.index.rows)
	if err := candidate.index.write(ctx, reader.chain.store, log.logId); err != nil {
		return recordMergeCloseError(err, self.drop(candidate.index.rows))
	}
	previous := log.pinIndex
	func() {
		reader.stateLock.Lock()
		defer reader.stateLock.Unlock()
		log.pinIndex, log.pins = candidate.index, candidate.summary
	}()
	if err := self.drop(previous.rows); err != nil {
		reader.log.Warningf("[record]obsolete pin scratch was not removed: %s", err)
	}
	return nil
}
