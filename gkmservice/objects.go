// §10.6's object families: the one place gkm builds each of its keys, in QD-442's forms, which
// testdata/gkm/wrap_paths.json pins: generations and seqs as 20 decimal digits, zero-padded, seqs from 1; group, repo,
// member and sidecar ids as 32 lowercase hex characters with no dashes (sidecar.EvsKeyId's form); c8, k8 and b8 as 16.
// Keys carry opaque ids only (I-13).
//
// The families a delivery or a generation names, gen/<g>, wrap/... and recovery/..., the root builds
// (gkm_paths.go), since the client and evs build them too; this file names them beside the rest.
//
// No key prefixes another as a path, since MinIO stores an object as a directory and lists it without descending
// (§11.3): every group id is 32 hex characters, which none of repo, rk, recovery or dkey is, and a group's closing
// marker, closed, sits beside its closings' verdicts, closing/<h>, never above them.
//
// Group objects live on the cluster place/<repo_id> names, and a sidecar's ReaderKey (rk/<sidecar_id>) on the first
// cluster, beside place/ (§10.6's placement row), as does a forwarding Delegation's reader key
// (dkey/<network_id>/<delegation_id>, QD-763), which no repo places and its network's prefix gathers.

package gkmservice

import (
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/urnetwork/sidecar"
)

// The families' prefixes.
const (
	gkmKeyPrefix              = "gkm/"
	gkmFormKeyPrefix          = "gkm/repo/"
	gkmReaderKeyKeyPrefix     = "gkm/rk/"
	gkmRecoveryKeyPrefix      = "gkm/recovery/"
	gkmDelegationKeyKeyPrefix = "gkm/dkey/"
	// evs's repo/<repo>, which gkm rereads before each write (§10.6's checks row). evsservice.RepoKey builds the same
	// key, which store_test.go pins, since this package does not link evs.
	gkmEvsRepoKeyPrefix = "repo/"
)

// A generation or seq in a key: 20 decimal digits, so keys of one family sort as numbers.
func gkmKeyNumber(number uint64) string {
	return fmt.Sprintf("%020d", number)
}

// The number a 20-digit key segment names, or false.
func parseGkmKeyNumber(segment string) (uint64, bool) {
	if len(segment) != 20 {
		return 0, false
	}
	number := uint64(0)
	for i := 0; i < len(segment); i += 1 {
		c := segment[i]
		if c < '0' || '9' < c {
			return 0, false
		}
		digit := uint64(c - '0')
		if (^uint64(0)-digit)/10 < number {
			return 0, false
		}
		number = number*10 + digit
	}
	return number, true
}

// repo/<repo_id>: evs's state of a repo, on its cluster.
func GkmEvsRepoKey(repoId sidecar.Id) string {
	return gkmEvsRepoKeyPrefix + sidecar.EvsKeyId(repoId)
}

// gkm/repo/<repo_id>/: a repo's GroupForms, by LIST.
func GkmFormPrefix(repoId sidecar.Id) string {
	return gkmFormKeyPrefix + sidecar.EvsKeyId(repoId) + "/"
}

// gkm/repo/<repo_id>/<seq>: one GroupForm, Signed, seq from 1.
func GkmFormKey(repoId sidecar.Id, seq uint64) string {
	return GkmFormPrefix(repoId) + gkmKeyNumber(seq)
}

// gkm/<group_id>/: every object of a group, by LIST.
func GkmGroupPrefix(groupId sidecar.Id) string {
	return gkmKeyPrefix + sidecar.EvsKeyId(groupId) + "/"
}

// gkm/<group_id>/gen/: a group's generations, by LIST.
func GkmGenerationPrefix(groupId sidecar.Id) string {
	return GkmGroupPrefix(groupId) + "gen/"
}

// gkm/<group_id>/gen/<g>: the Signed GenRotate, where generation g exists and nowhere else (D-KEYS-15).
func GkmGenerationKey(groupId sidecar.Id, generation uint64) string {
	return sidecar.GkmGenerationPath(groupId, generation)
}

// gkm/<group_id>/wrap/<g>/: every delivery of generation g, by LIST.
func GkmWrapGenerationPrefix(groupId sidecar.Id, generation uint64) string {
	return GkmGroupPrefix(groupId) + "wrap/" + gkmKeyNumber(generation) + "/"
}

// gkm/<group_id>/wrap/<g>/<c8>/<recipient>/: one recipient's deliveries of generation g under commitment prefix
// c8, by LIST, recipient being s:<sidecar_id> or d:<delegation_id> as the wrap path writes it.
func GkmWrapRecipientPrefix(groupId sidecar.Id, generation uint64, c8 string, recipient string) string {
	return GkmWrapGenerationPrefix(groupId, generation) + c8 + "/" + recipient + "/"
}

// gkm/recovery/<member_id>/: a member's recovery wraps, on each cluster.
func GkmRecoveryMemberPrefix(memberId sidecar.Id) string {
	return gkmRecoveryKeyPrefix + sidecar.EvsKeyId(memberId) + "/"
}

// gkm/recovery/<member_id>/<group_id>/<g>/<c8>/<b8>: one RecoveryWrap, from the hex prefixes a route names, the same
// key sidecar.GkmRecoveryWrapPath builds from the whole digests.
func GkmRecoveryWrapKey(memberId sidecar.Id, groupId sidecar.Id, generation uint64, c8 string, b8 string) string {
	return GkmRecoveryMemberPrefix(memberId) + sidecar.EvsKeyId(groupId) + "/" + gkmKeyNumber(generation) + "/" + c8 + "/" + b8
}

// A recovery wrap's key under a member's prefix, read back: its group, generation, c8 and b8, or false for a key in
// no form this family writes.
func parseGkmRecoveryWrapKey(prefix string, key string) (groupId sidecar.Id, generation uint64, c8 string, b8 string, ok bool) {
	rest, found := strings.CutPrefix(key, prefix)
	if !found {
		return sidecar.Id{}, 0, "", "", false
	}
	parts := strings.Split(rest, "/")
	if len(parts) != 4 || !gkmHexPrefixForm(parts[2]) || !gkmHexPrefixForm(parts[3]) {
		return sidecar.Id{}, 0, "", "", false
	}
	groupId, err := parseGkmHexId(parts[0])
	if err != nil {
		return sidecar.Id{}, 0, "", "", false
	}
	generation, ok = parseGkmKeyNumber(parts[1])
	if !ok {
		return sidecar.Id{}, 0, "", "", false
	}
	return groupId, generation, parts[2], parts[3], true
}

// The hex characters of a digest's first 8 bytes in a key: c8, k8 or b8 (QD-442).
const gkmHexPrefixLength = 16

// Whether text is c8's, k8's or b8's form: 16 lowercase hex characters.
func gkmHexPrefixForm(text string) bool {
	if len(text) != gkmHexPrefixLength || strings.ToLower(text) != text {
		return false
	}
	_, err := hex.DecodeString(text)
	return err == nil
}

// The hex prefix of a 32-byte digest, c8's or k8's form, or false for a digest of another size.
func gkmDigestPrefix(digest []byte) (string, bool) {
	if len(digest) != 32 {
		return "", false
	}
	return hex.EncodeToString(digest[:gkmHexPrefixLength/2]), true
}

// gkm/rk/<sidecar_id>: a sidecar's current ReaderKey, a Signed, on the first cluster.
func GkmReaderKeyKey(sidecarId sidecar.Id) string {
	return gkmReaderKeyKeyPrefix + sidecar.EvsKeyId(sidecarId)
}

// gkm/<group_id>/owner: the group's owner marker, a GkmGroupOwner, the first write of a creation or a re-form.
func GkmGroupOwnerKey(groupId sidecar.Id) string {
	return sidecar.GkmGroupOwnerPath(groupId)
}

// gkm/<group_id>/closed: the closing marker a re-form writes in the group it re-forms before its form (QD-1186), the
// Signed GroupForm of that re-form byte for byte, which names the new group and the generation its ladder carries;
// empty once a closing whose form the group had moved past has opened the group again (reform.go).
func GkmGroupClosedKey(groupId sidecar.Id) string {
	return GkmGroupPrefix(groupId) + "closed"
}

// gkm/<group_id>/closing/<h>: what one closing of the group came to, h the SHA-256 of the closing form's bytes in 64
// lowercase hex characters: those bytes once its form may be filed, nothing once it never will be (reform.go).
func GkmGroupClosingKey(groupId sidecar.Id, formSha256 []byte) string {
	return GkmGroupPrefix(groupId) + "closing/" + hex.EncodeToString(formSha256)
}

// gkm/dkey/<network_id>/: a network's forwarding Delegations' reader keys, by LIST, on the first cluster (QD-763).
func GkmDelegationKeyNetworkPrefix(networkId sidecar.Id) string {
	return sidecar.GkmDelegationKeyNetworkPrefix(networkId)
}

// gkm/dkey/<network_id>/<delegation_id>: a forwarding Delegation's reader key, its 1,216 B X-Wing public key, on the
// first cluster (DESIGN-DETAILS 4.2.2), under the network of the token that uploads or reads it (QD-763); an error
// for an id of another size than 32 bytes, or the zero network.
func GkmDelegationKeyKey(networkId sidecar.Id, delegationId []byte) (string, error) {
	return sidecar.GkmDelegationKeyPath(networkId, delegationId)
}

// The delegation_id a key under a network's dkey/ prefix names, or false for a key in no form this family writes.
func parseGkmDelegationKeyListKey(prefix string, key string) ([]byte, bool) {
	rest, found := strings.CutPrefix(key, prefix)
	if !found {
		return nil, false
	}
	delegationId, err := parseGkmDelegationId(rest)
	if err != nil {
		return nil, false
	}
	return delegationId, true
}
