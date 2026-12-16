# AWS adapter test data (T67)

The AWS adapter's tests (`cloud_aws_*_test.go`) keep their fixtures inline; this directory records where each came
from.

- **Signature Version 4 vectors** (`TestCloudAwsSigV4Vectors`, `TestCloudAwsSigV4SigningKeyVectors`): from AWS's
  published Signature Version 4 test suite (`get-vanilla`, `get-vanilla-query-order-key-case`,
  `get-vanilla-empty-query-key`, `post-vanilla`, `post-x-www-form-urlencoded`) and the IAM user guide's worked example
  and key derivation (`reference_sigv-create-signed-request.html`), under AWS's documented example credentials
  `AKIDEXAMPLE`. The brief allows no download but Go modules, so the values were transcribed, and each was recomputed
  independently with Python's standard `hashlib` and `hmac` before it went in; the published canonical request
  hashes of `get-vanilla` and the IAM example matched as well. A mismatch with the published suite is a test bug to
  fix against those files.
- **The Roles Anywhere signature** (`TestCloudAwsX509SignRoundTrip`): AWS publishes no vector for
  `AWS4-X509-ECDSA-SHA256`. The test verifies the signature as a server would, from what arrives (the certificate in
  `X-Amz-X509`, the serial number credential, the headers `SignedHeaders` names), and checks that changing any signed
  part fails. A comparison against AWS's `rolesanywhere-credential-helper` or a live CreateSession is M8's entry check.
- **Accounts, ARNs and ids** are synthetic: `123456789012` is AWS's documentation account, every UUID is made up,
  hosts are `.example`, and certificates are generated per run.
- **The template** is `../../../cloud_aws_stack.json` itself, embedded (`cloud_aws_template.go`). Its source names no
  image: the release pipeline (cloud-images, T72) fills the `Images` mapping per region, and that copy is the one
  `CloudAwsSettings.TemplateUrl` names.
- **The fake** (`sidecartest/cloud_fake_aws.go`, `cloud_fake_aws_iam.go`) stands for the console and the three APIs
  in the adapter's and the first path's tests (`cloud_aws_first_path_test.go`). Its answers follow AWS's documented
  shapes (EC2's and CloudFormation's Query XML, Roles Anywhere's JSON, 201 for CreateSession and CreateTrustAnchor),
  written from the API references rather than recorded (D-TEST-21's recordings need a test account), and its own
  Signature Version 4 is written apart from the adapter's. Its console checks a quick-create link's parameters against
  the embedded template's constraints and makes the stack at once; it does not render the console or wait out a
  stack's creation.
