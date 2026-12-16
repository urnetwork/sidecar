# Google Cloud adapter: what the tests stand on

The cloud wizard's Google Cloud adapter (STORAGE-814 T66; DESIGN-COMPUTE.md §11.3, §11.7, D-ENC-20 to D-ENC-22) calls
Google's REST APIs over std net/http (`cloud_gcp*.go`). Its tests run against `sidecartest.FakeGcp`
(`sidecartest/cloud_fake_gcp.go`, `cloud_fake_gcp_iam.go`), which this directory explains. There are no recorded
fixtures here.

## Not a recording

D-TEST-21's recordings of a cloud's answers need a test account, which no agent holds. The fake answers in the shapes
Google documents for the calls the adapter makes, enough of each for the adapter, and refuses what the adapter's checks
depend on: a permission the token's principal does not hold, a stale policy etag, a metadata fingerprint that is not the
one read, a machine type changed on a running VM, a disk made smaller, an STS exchange with no client certificate or with
a chain the provider's trust store does not verify. Everything it holds is synthetic: the project `ur-test-project`,
number `123456789012`, hosts under `.gcp.example`, and tokens it mints itself.

## What is checked against Google at M8's entry

These are settings or the adapter's readings of Google's documentation. Each needs one run against a real project with a
test account before the wizard offers Google Cloud, and each answer changes a default, not code:

- Vendor detail 4: whether IAM takes a condition on a binding of the providers' permissions, and on which form of the
  provider's resource name (`CloudGcpSettings.ProviderRoleConditioned`; the condition is
  `resource.name.startsWith("projects/<number>/locations/global/workloadIdentityPools/<pool>/")`).
- Vendor detail 5: which disk types c4 TDX VMs take (`CloudGcpSettings.DataDiskTypes`, `BootDiskTypes`).
- The zones of each region where both confidential families run (`CloudGcpSettings.RegionZones`).
- The STS exchange's form for X.509 federation: the subject token as a JSON list of the chain's DER in base64, leaf
  first, its type `urn:ietf:params:oauth:token-type:mtls`, sent as a form to `/v1/token` on the mTLS endpoint.
- The serial port's `start` and `next` as byte offsets, and that a read past what the port dropped starts at the oldest
  byte kept.
- Whether a custom role may hold both instance and disk permissions when bound on each resource, and whether deleting a
  VM whose data disk has `autoDelete` off needs a permission beyond `compute.instances.delete`.
- How soon a new service account can be named in a policy: IAM is eventually consistent, so the first bindings may be
  refused for a few seconds; the engine's step retries cover it.
- Labels on service accounts and pools (the plan's "also to check"): the adapter labels only the VM and its disk.
- The kept credential's leaf: a client certificate of 24 hours (`CloudGcpSettings.LeafLifetime`), backdated 5 minutes
  and never before its CA's start, whose common name is the device's sidecar id in hex. Whether the STS takes a leaf
  that short, and a CA whose subject is only its OU, is unchecked.
- An enclave's B and nonce in the VM's metadata as `ur-bootstrap` and `ur-nonce`, each unpadded base64url (QD-1840),
  beside `ur-invite`: whether metadata values of B's size are taken as they are.
- What Google answers the kept credential for a VM it deleted: its role is bound on the VM, and the binding goes with
  it, so the fake answers 403, and the adapter takes a refused VM whose data disk still reads as gone.
- A re-sign-in that adds back a provider Google soft-deleted (30 days) answers 409, which the adapter takes as made; the
  provider is then not usable until it is undeleted, which the adapter does not do.

## The first path

`TestCloudGcpDaemonCreateToAdmission` (`cloud_gcp_first_path_test.go`) runs the wizard's control methods on a real
Sidecar hosted by a daemon: `cloud.sign_in_begin`, the fake's consent standing for the person's, `cloud.projects`,
`cloud.sign_in_end` with the project picked (QD-1857), `cloud.create` up to the admission card and the designation, and
the kept credential's acts. The fake VM writes its boot line as it boots (`FakeGcp.SetBootSerial`), as the release's
image does once it reads its invite.

## Live prices

The Billing Catalog decoder (`cloud_gcp_price.go`) reads pages as a stream. Its refusals of unknown Money fields and its
strict ordering were never checked against Google's own answers; they stay until a recorded page shows otherwise.
