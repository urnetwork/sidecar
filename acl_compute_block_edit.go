//go:build !ios_extension

// Editing the compute block's disclosures in place (DESIGN-COMPUTE §2.8, §16.4; CO-41; CACL-M12-03), for
// CTRUST-M12-02's network acknowledgments: SetComputeBlockDisclosure adds or replaces one entry of compute.disclosures
// and RemoveComputeBlockDisclosure takes one out, in a document's source or in a network with no document's block-alone
// record (ConfigHeadComputePath), leaving every other byte as written, comments, spacing, trailing commas and key order
// included, so an Owner's or Admin's acknowledgment changes nothing else a person wrote.
//
//	set      an entry that stands has its value's bytes replaced; one that does not is added after the object's last
//	         member, or after its opening brace where it has none; a disclosures key, or a compute key, that does not
//	         stand is added the same way, holding the one entry; an empty source becomes a block-alone record
//	remove   the entry's key and value go, with the comma that separated it from a neighbour; an entry that does not
//	         stand leaves the source as it was
//
// editDirectStopped and editSupportIndexer change direct_stopped and support.indexer the same way, one value each.
//
// Every edit is read back through ParseAclPolicy, so no edit answers a source the readers would refuse. The positions
// come from the standardized text, whose offsets are the source's, through the helpers this file shares with the tls
// block's edits (acl_hujson_edit.go).
//
// On every leg but the ios_extension legs, which edit no document. Package-level functions, safe for concurrent use; the
// caller's source is not changed.

package sidecar

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
)

// An edit whose input or whose outcome is no compute block's: a source that does not parse, a compute or disclosures
// value that is no object, an id that is no disclosure's, or a statement that is not standard base64.
var ErrAclComputeEditInvalid = errors.New("compute block edit")

// The source's top-level object, its compute member's object and that one's disclosures member's object, each nil
// where it does not stand; and the scanner. An error for a source that does not parse as HuJSON, or a compute or
// disclosures value that is no object.
func aclComputeEditLocate(source []byte) (*aclHujsonEditObject, *aclHujsonEditObject, *aclHujsonEditObject, error) {
	scanner, top, err := newAclHujsonEditScanner(source, ErrAclComputeEditInvalid)
	if err != nil {
		return nil, nil, nil, err
	}
	computeMember := top.member("compute")
	if computeMember == nil {
		return top, nil, nil, nil
	}
	compute, err := scanner.object(computeMember.valueStart)
	if err != nil {
		return nil, nil, nil, err
	}
	disclosuresMember := compute.member("disclosures")
	if disclosuresMember == nil {
		return top, compute, nil, nil
	}
	disclosures, err := scanner.object(disclosuresMember.valueStart)
	if err != nil {
		return nil, nil, nil, err
	}
	return top, compute, disclosures, nil
}

// Refuses an id that is no disclosure's and a statement that is not standard base64 within its bound, as the parse
// would.
func aclComputeEditCheck(id string, statement *string) error {
	settings := DefaultAclComputeBlockSettings()
	if !aclComputeDisclosureId(id, settings) {
		return errors.Join(ErrAclComputeEditInvalid, errors.New("not a disclosure id"))
	}
	if statement == nil {
		return nil
	}
	if *statement == "" || settings.DisclosureStatementMaxByteCount < len(*statement) {
		return errors.Join(ErrAclComputeEditInvalid, errors.New("a statement outside its bound"))
	}
	if _, err := base64.StdEncoding.Strict().DecodeString(*statement); err != nil {
		return errors.Join(ErrAclComputeEditInvalid, errors.New("a statement that is not standard base64"))
	}
	return nil
}

// Holds an edit's outcome to what every reader parses.
func aclComputeEditParsed(edited []byte) ([]byte, error) {
	if _, err := ParseAclPolicy(edited); err != nil {
		return nil, errors.Join(ErrAclComputeEditInvalid, err)
	}
	return edited, nil
}

// source, a document's or a block-alone record's, with compute.disclosures' entry id set to statement, the network's
// signed disclosure-ack in standard base64, every other byte as written; an empty source gives a block-alone record
// holding the one entry. ErrAclComputeEditInvalid for an id, a statement or a source the parse would refuse.
func SetComputeBlockDisclosure(source []byte, id string, statement string) ([]byte, error) {
	if err := aclComputeEditCheck(id, &statement); err != nil {
		return nil, err
	}
	value, _ := json.Marshal(statement)
	entry := aclHujsonEditMemberText(id, value)
	if len(bytes.TrimSpace(source)) == 0 {
		record := append([]byte(`{"compute": {"disclosures": {`), entry...)
		return aclComputeEditParsed(append(record, "}}}\n"...))
	}
	top, compute, disclosures, err := aclComputeEditLocate(source)
	if err != nil {
		return nil, err
	}
	var edited []byte
	switch {
	case compute == nil:
		block := append(append([]byte(`{"disclosures": {`), entry...), "}}"...)
		edited = aclHujsonEditAdd(source, top, aclHujsonEditMemberText("compute", block))
	case disclosures == nil:
		edited = aclHujsonEditAdd(source, compute, aclHujsonEditMemberText("disclosures", append(append([]byte("{"), entry...), '}')))
	default:
		if member := disclosures.member(id); member != nil {
			edited = slices.Concat(source[:member.valueStart], value, source[member.valueEnd:])
		} else {
			edited = aclHujsonEditAdd(source, disclosures, entry)
		}
	}
	return aclComputeEditParsed(edited)
}

// document with record's compute block carried into it, the block's text as the record holds it, comments included,
// added after the document's last top-level key: what a network that kept its block alone (ConfigHeadComputePath) saves
// as its first document, so a writer's save carries the block unchanged. ErrAclComputeEditInvalid for a record or a
// document that does not parse, and for a document that names its own compute block, which only the person reconciles.
func AclComputeCarryRecord(document []byte, record []byte) ([]byte, error) {
	if _, err := ParseAclComputeRecord(record); err != nil {
		return nil, errors.Join(ErrAclComputeEditInvalid, err)
	}
	recordTop, _, _, err := aclComputeEditLocate(record)
	if err != nil {
		return nil, err
	}
	block := recordTop.member("compute")
	documentTop, compute, _, err := aclComputeEditLocate(document)
	if err != nil {
		return nil, err
	}
	if compute != nil {
		return nil, errors.Join(ErrAclComputeEditInvalid, ErrAclComputeRecordBesideDocument)
	}
	return aclComputeEditParsed(aclHujsonEditAdd(document, documentTop, aclHujsonEditMemberText("compute", record[block.valueStart:block.valueEnd])))
}

// source with compute.disclosures' entry id taken out with the comma beside it, every other byte as written; source
// as it was where no such entry stands. ErrAclComputeEditInvalid for an id or a source the parse would refuse.
func RemoveComputeBlockDisclosure(source []byte, id string) ([]byte, error) {
	if err := aclComputeEditCheck(id, nil); err != nil {
		return nil, err
	}
	_, _, disclosures, err := aclComputeEditLocate(source)
	if err != nil {
		return nil, err
	}
	if disclosures == nil {
		return aclComputeEditParsed(slices.Clone(source))
	}
	index := slices.IndexFunc(disclosures.members, func(member aclHujsonEditMember) bool { return member.key == id })
	if index < 0 {
		return aclComputeEditParsed(slices.Clone(source))
	}
	return aclComputeEditParsed(aclHujsonEditRemoveMember(source, disclosures, index))
}

// Edit one provider without re-encoding unrelated policy or stripping comments.
// An absent block is created as a block-alone record on the first stop.
func editDirectStopped(source []byte, provider string, stopped bool) ([]byte, error) {
	if !aclComputeProviderSlug(provider) {
		return nil, ErrAclComputeEditInvalid
	}
	if len(bytes.TrimSpace(source)) == 0 {
		source = []byte("{}")
	}
	policy, err := ParseAclPolicy(source)
	if err != nil {
		return nil, err
	}
	top, compute, _, err := aclComputeEditLocate(source)
	if err != nil {
		return nil, err
	}
	providers := []string{}
	if policy.Compute != nil {
		providers = slices.Clone(policy.Compute.DirectStopped)
	}
	if slices.Contains(providers, provider) == stopped {
		return slices.Clone(source), nil
	}
	if stopped {
		providers = append(providers, provider)
	} else {
		providers = slices.DeleteFunc(providers, func(name string) bool { return name == provider })
	}
	slices.Sort(providers)
	value, err := json.Marshal(providers)
	if err != nil {
		return nil, err
	}
	entry := aclHujsonEditMemberText("direct_stopped", value)
	if compute == nil {
		block := append(append([]byte("{"), entry...), '}')
		return aclComputeEditParsed(aclHujsonEditAdd(source, top, aclHujsonEditMemberText("compute", block)))
	}
	if member := compute.member("direct_stopped"); member != nil {
		return aclComputeEditParsed(slices.Concat(source[:member.valueStart], value, source[member.valueEnd:]))
	}
	return aclComputeEditParsed(aclHujsonEditAdd(source, compute, entry))
}

// Sets support.indexer to grant, or takes it out for nil, every other byte as written, comments included: the network's
// grant of its indexer enclave's reports, which a person's other support settings stand beside. An absent block is
// created as a block-alone record; a source that holds what is asked for already comes back as it was.
func editSupportIndexer(source []byte, grant *AclComputeSupportIndexer) ([]byte, error) {
	if len(bytes.TrimSpace(source)) == 0 {
		if grant == nil {
			return slices.Clone(source), nil
		}
		source = []byte("{}")
	}
	scanner, top, err := newAclHujsonEditScanner(source, ErrAclComputeEditInvalid)
	if err != nil {
		return nil, err
	}
	var compute, support *aclHujsonEditObject
	if member := top.member("compute"); member != nil {
		if compute, err = scanner.object(member.valueStart); err != nil {
			return nil, err
		}
		if member := compute.member("support"); member != nil {
			if support, err = scanner.object(member.valueStart); err != nil {
				return nil, err
			}
		}
	}
	if grant == nil {
		if support == nil {
			return aclComputeEditParsed(slices.Clone(source))
		}
		index := slices.IndexFunc(support.members, func(member aclHujsonEditMember) bool { return member.key == "indexer" })
		if index < 0 {
			return aclComputeEditParsed(slices.Clone(source))
		}
		return aclComputeEditParsed(aclHujsonEditRemoveMember(source, support, index))
	}
	value := fmt.Appendf(nil, `{"granted": %d, "expires": %d}`, grant.GrantedSeconds, grant.ExpiresSeconds)
	entry := aclHujsonEditMemberText("indexer", value)
	wrapped := func(key string, member []byte) []byte {
		return aclHujsonEditMemberText(key, slices.Concat([]byte("{"), member, []byte("}")))
	}
	switch {
	case compute == nil:
		return aclComputeEditParsed(aclHujsonEditAdd(source, top, wrapped("compute", wrapped("support", entry))))
	case support == nil:
		return aclComputeEditParsed(aclHujsonEditAdd(source, compute, wrapped("support", entry)))
	}
	if member := support.member("indexer"); member != nil {
		return aclComputeEditParsed(slices.Concat(source[:member.valueStart], value, source[member.valueEnd:]))
	}
	return aclComputeEditParsed(aclHujsonEditAdd(source, support, entry))
}
