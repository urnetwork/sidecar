# The release's copy of the compute policy

Each `ur` release carries the compute policy current at its build (DESIGN-COMPUTE §5.4). `sidecarctl compute
policy publish` writes a document and its detached signature here before a release, beside the serving tree's copy.
The build tag selects which pair is embedded.

- `compute-policy.json` and `compute-policy.json.sig` in a production build.
- `compute-policy-staging.json` and `compute-policy-staging.json.sig` in a staging or CI build
  (`sidecar_compute_staging`).

The empty `_json` and `_json.sig` files supply a match for each embed pattern before publish. The policy reader
looks up the `.json` and `.json.sig` names. A source build without those files starts without a policy. A release
uses its embedded policy as the minimum version a device will accept.
