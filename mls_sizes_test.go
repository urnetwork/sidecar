//go:build !sidecar_http

// §10.6's size table held to what the real subset and the real ladder produce (KEYS-M2-31; D-KEYS-10, D-KEYS-14):
// the 10-leaf column and the per-object rows, measured by sidecartest's groups harness at reduced scale, within the
// table's ranges. The 100- and 1,000-leaf columns are the harness's full run (sidecartest, -groups-bench-full).
//
// The table prices the dark MLS credential at 207 B with Ed25519 (§10.6's inputs), while QD-1733's credential carries
// the identity key whole, the double key's 1,984 bytes, and its 3,373-byte double signature (owner decision 821):
// 5,261 B more in each leaf node a row carries, which the MLS rows here add. The per-object rows the identity key
// signs, ReaderKey, ReaderWrap and GenRotate, take the table's figures under decision 821.

package sidecar_test

import (
	"crypto/ed25519"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// One row of §10.6's table as a range of bytes.
type mlsSizeRange struct {
	name  string
	count int
	low   int64
	high  int64
}

// TestMlsSizesHoldSection106sTable: the table's 10-leaf column and its per-object rows. The table's figures are
// rounded estimates from RFC 9420's structures, so each is taken within a tenth, a range at both of its ends; a
// figure the table gives as approximate, its GenRotate rows, within three tenths, since a GenRotate's size moves
// with its optional fields (a leaf_wrap, a drop key).
func TestMlsSizesHoldSection106sTable(t *testing.T) {
	report, err := sidecartest.RunGroupsBench(sidecartest.ReducedGroupsBenchSettings())
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("measured:\n%s", report.Table())
	// what each leaf node's credential carries past the table's Ed25519 credential: the rest of the double key and of
	// its double signature
	credentialGrowth := int64(bridge.SigningPublicKeySize - ed25519.PublicKeySize + bridge.SigningSignatureSize - ed25519.SignatureSize)
	// a range of the table's, credentials leaf nodes past it
	between := func(name string, count int, low int64, high int64, credentials int64) mlsSizeRange {
		return mlsSizeRange{name: name, count: count, low: low - low/10 + credentials*credentialGrowth, high: high + high/10 + credentials*credentialGrowth}
	}
	ranges := []mlsSizeRange{
		// tree 16-27 KB, parents blank to full, in a GroupInfo that adds 1.6 KB; a credential a leaf
		between(sidecartest.GroupsBenchGroupInfoBlank, 10, 16_000+1_600, 27_000+1_600, 10),
		between(sidecartest.GroupsBenchGroupInfoPaths, 10, 16_000+1_600, 27_000+1_600, 10),
		// under 50 KB at 16 leaves or fewer with the table's credentials, inside each epoch object
		{name: sidecartest.GroupsBenchSealedGroupInfo, count: 10, low: 16_000 + 10*credentialGrowth, high: 50_000 + 10*credentialGrowth},
		// a commit with a path: 11-17 KB, every parent full to blank, and the committer's new leaf node
		between(sidecartest.GroupsBenchPathCommitFull, 10, 11_000, 17_000, 1),
		between(sidecartest.GroupsBenchPathCommitBlank, 10, 11_000, 17_000, 1),
		// a resync is a commit with a path
		between(sidecartest.GroupsBenchResync, 10, 11_000, 17_000, 1),
		// GenWrap, LeafWrap and GenLink: 72 B exactly
		{name: sidecartest.GroupsBenchGenWrap, low: 72, high: 72},
	}
	within := func(name string, count int, byteCount int64, tenths int64) {
		ranges = append(ranges, mlsSizeRange{name: name, count: count, low: byteCount - byteCount*tenths/10, high: byteCount + byteCount*tenths/10})
	}
	// a KeyPackage's leaf node holds a credential, as each joiner's KeyPackage in an Add-only commit does
	within(sidecartest.GroupsBenchKeyPackage, 0, 2_850+credentialGrowth, 1)
	// 0.2 KB plus 2.85 KB a joiner, and 0.4 KB plus 1.2 KB a joiner, with 9 joiners
	within(sidecartest.GroupsBenchAddOnlyCommit, 10, 200+9*(2_850+credentialGrowth), 1)
	within(sidecartest.GroupsBenchWelcome, 10, 400+9*1_200, 1)
	// signed by the identity key's double signature
	within(sidecartest.GroupsBenchReaderKey, 0, 4_700, 1)
	within(sidecartest.GroupsBenchReaderWrap, 0, 4_700, 1)
	within(sidecartest.GroupsBenchReaderWrapLate, 0, 4_700, 1)
	within(sidecartest.GroupsBenchRecoveryWrap, 0, 1_170, 1)
	within(sidecartest.GroupsBenchGenRotate, 0, 3_800, 3)
	within(sidecartest.GroupsBenchGenRotateDropKey, 0, 5_000, 3)
	for _, sizeRange := range ranges {
		row := report.Row(sizeRange.name, sizeRange.count)
		if row == nil {
			t.Errorf("%s: not measured", sizeRange.name)
			continue
		}
		if row.ByteCount < sizeRange.low || sizeRange.high < row.ByteCount {
			t.Errorf("%s at %d leaves: %d B, outside §10.6's %d to %d", sizeRange.name, sizeRange.count, row.ByteCount, sizeRange.low, sizeRange.high)
		}
	}
	// a path over a full copath is the low end and one over blank parents the high end
	if full, blank := report.Row(sidecartest.GroupsBenchPathCommitFull, 10), report.Row(sidecartest.GroupsBenchPathCommitBlank, 10); full != nil && blank != nil && blank.ByteCount <= full.ByteCount {
		t.Errorf("a path over blank parents of %d B, over a full copath %d B", blank.ByteCount, full.ByteCount)
	}
	// DESIGN-DETAILS 6.2.2's two objects: small, and the same whatever the group
	for _, name := range []string{sidecartest.GroupsBenchGroupOwner, sidecartest.GroupsBenchWelcomePointer} {
		if row := report.Row(name, 0); row == nil || row.ByteCount <= 0 || 96 < row.ByteCount {
			t.Errorf("%s: %+v", name, row)
		}
	}
}
