//go:build !ios_extension && !sidecar_http

// The archive side of QD-2057. A projection, selection and receipt are separate. Only the
// final operation can record a disclosure, for each run actually represented in this archive.
package sidecar

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"
)

// All values re-created at release from the verified current source. The receipt closure and the
// prepared data do not outlive an operation. A review holds only their digest and display fields.
type programHistoryArchive struct {
	members  agentxPreparedMembers
	binary   []ProgramExportBinary
	counts   map[string]int
	removed  map[string]int
	ids      map[Id][]Id
	runs     []Id
	digest   [sha256.Size]byte
	disclose func(context.Context, Id, []Id) error
}

// Record the applicable reads before publishing even one byte outside staging.
func (self *programHistoryArchive) record(ctx context.Context) error {
	for _, run := range self.runs {
		if self.disclose == nil || ctx.Err() != nil {
			return errProgramExportUnavailable
		}
		if err := self.disclose(ctx, run, self.ids[run]); err != nil {
			return err
		}
	}
	return nil
}

// Choice ids require a previous review on this component for the same source, person and proposal.
// The file commitment and node id inside the MAC are never exported in an omitted entry.
func (self *ProgramExport) binaryChoice(review *programExportReview, proposal, id string) string {
	mac := hmac.New(sha256.New, self.binaryKey[:])
	mac.Write(review.scope.owner.identity.SidecarId.Bytes())
	mac.Write(review.scope.NetworkId().Bytes())
	mac.Write(review.definition.Id.Bytes())
	mac.Write(review.version.Bytes())
	mac.Write(review.scope.identityHash[:])
	fmt.Fprintf(mac, "%d:%d:", review.scope.generation.generation, review.scope.authorityEpoch)
	mac.Write([]byte(proposal))
	mac.Write([]byte(id))
	return hex.EncodeToString(mac.Sum(nil))
}

// Build one Pi v3 file per agent, retaining a parent only within the selected nodes of the same
// agent. Derived exports select a nonempty subset of the accepted proposal's cited nodes.
func (self *ProgramExport) archive(ctx context.Context, review *programExportReview, args *ProgramExportArgs, history *programHistorySet) (*programHistoryArchive, error) {
	selected := map[string]bool{}
	for _, id := range args.Citations {
		if id == "" || selected[id] {
			return nil, errProgramExportUnavailable
		}
		selected[id] = true
	}
	binary := map[string]bool{}
	for _, id := range args.Binary {
		if id == "" || binary[id] {
			return nil, errProgramExportUnavailable
		}
		binary[id] = true
	}
	out := &programHistoryArchive{counts: map[string]int{"private runs": history.private, "omitted": history.omitted, "outside mail": 0, "calendar events": 0, "connected services": 0, "fetched pages": 0, "untrusted": 0}, removed: map[string]int{}, ids: map[Id][]Id{}, disclose: history.disclose}
	files := map[[sha256.Size]byte]bool{}
	lines := map[string]*bytes.Buffer{}
	retained := map[string]string{}
	recorded := map[Id]bool{}
	digest := sha256.New()
	bytesLeft := review.settings.ExpandedMaxByteCount
	for _, node := range history.nodes {
		if ctx.Err() != nil {
			return nil, errProgramExportUnavailable
		}
		id, agent := node.word.Id, node.word.Agent
		if args.Proposal != "" && !selected[id] {
			continue
		}
		delete(selected, id)
		if retained[id] != "" || !slices.ContainsFunc(review.definition.Agents, func(a ProgramAgent) bool { return a.Spec.Name == agent }) {
			return nil, errProgramExportUnavailable
		}
		words := node.word.Text
		for _, file := range node.files {
			if file.binary != nil {
				choice := *file.binary
				choice.Id = self.binaryChoice(review, args.Proposal, choice.Id)
				choice.Included = binary[choice.Id]
				out.binary = append(out.binary, choice)
				delete(binary, choice.Id)
				if !choice.Included {
					out.counts["omitted"]++
					continue
				}
				out.counts["binary files"]++
			}
			sum := sha256.Sum256(file.data)
			if !files[sum] {
				files[sum] = true
				out.members.files = append(out.members.files, agentxPreparedFile{digest: sum, body: BlobOf(file.data)})
				bytesLeft -= int64(len(file.data))
				digest.Write(sum[:])
			}
			words += fmt.Sprintf("\nfiles/%x", sum)
		}
		if words == "" {
			continue
		}
		parent := ""
		if retained[node.parent] == agent {
			parent = node.parent
		}
		retained[id] = agent
		stamp := time.UnixMilli(node.millis)
		buffer := lines[agent]
		if buffer == nil {
			sessionDigest := sha256.Sum256([]byte(review.definition.Id.String() + "/" + agent))
			var session Id
			copy(session[:], sessionDigest[:])
			header, err := NewHarnessPiSessionHeader(session.String(), stamp, "", "").Json()
			if err != nil {
				return nil, err
			}
			buffer = &bytes.Buffer{}
			lines[agent] = buffer
			buffer.Write(header)
			buffer.WriteByte('\n')
			bytesLeft -= int64(len(header) + 1)
		}
		entry := NewHarnessPiCustomMessageEntry(id, parent, stamp, "program_history", strings.TrimPrefix(words, "\n"), true)
		data, err := SessionHarnessEntryWithTrust(entry, node.word.Untrusted, "program history").Json()
		if err != nil {
			return nil, err
		}
		bytesLeft -= int64(len(data) + 1)
		if bytesLeft < 0 {
			return nil, errProgramExportUnavailable
		}
		buffer.Write(data)
		buffer.WriteByte('\n')
		if _, ok := out.ids[node.runId]; !ok {
			out.runs = append(out.runs, node.runId)
		}
		for _, entry := range node.entryIds {
			if !recorded[entry] {
				out.ids[node.runId] = append(out.ids[node.runId], entry)
				recorded[entry] = true
			}
		}
		if node.category != "" {
			out.counts[node.category]++
		}
		if node.word.Untrusted {
			out.counts["untrusted"]++
		}
		out.counts["messages"]++
		for rule, count := range node.removed {
			out.removed[rule] += count
		}
	}
	if len(selected) != 0 || len(binary) != 0 {
		return nil, errProgramExportUnavailable
	}
	out.counts["sessions"] = len(out.runs)
	out.counts["files"] = len(files)
	for _, agent := range review.definition.Agents {
		name := agent.Spec.Name
		if buffer := lines[name]; buffer != nil {
			out.members.sessions = append(out.members.sessions, agentxPreparedSession{agent: name, body: BlobOf(buffer.Bytes())})
			encoded, err := json.Marshal([]any{name, sha256.Sum256(buffer.Bytes())})
			if err != nil {
				return nil, err
			}
			digest.Write(encoded)
		}
	}
	if len(out.members.sessions)+len(files) > review.settings.EntryMaxCount {
		return nil, errProgramExportUnavailable
	}
	for _, id := range out.runs {
		if err := json.NewEncoder(digest).Encode([]any{id, out.ids[id]}); err != nil {
			return nil, err
		}
	}
	if err := json.NewEncoder(digest).Encode([]any{out.binary, out.counts, out.removed}); err != nil {
		return nil, err
	}
	out.digest = [sha256.Size]byte(digest.Sum(nil))
	return out, nil
}
