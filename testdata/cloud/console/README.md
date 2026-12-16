# Cloud serial console lines

The cloud wizard reads a VM's first boot from its serial console (D-CORE-26, DESIGN-COMPUTE.md §11.3, STORAGE-814
T65). `cloud_console.go` parses it and `cloud_wizard.go` acts on it. The console is the cloud's: anyone who can run
code on the VM can write to it, so nothing read here is trusted until it is checked against the network.

## The boot line

```
ur-cloud-v1 boot sidecar_id=<32 lowercase hex> safety=<60 digits>
```

- Exactly one boot line per console. Two different boot lines are refused (`CLOUD_CONSOLE`), and the VM is not
  admitted.
- The wizard fetches `GET /sidecar/identity/<sidecar_id>` and verifies the binding. It then checks that the binding is
  a first generation in this device's network, and that `SafetyNumber(genesis, IdentityKeySha256)` equals the line's
  digits. Only after that does it open the person's admission card (`OpenCloudIndexerAdmission`).
- The console is read up to `CloudSettings.ConsoleReadMaxByteCount`. A line longer than the parser's bound, or a
  console past it, is refused.

## The evidence lines

```
ur-cloud-v1 evidence <i>/<n> <base64url>
```

These lines are for the enclave kinds (question storage-plan-cloud-evidence-channel, QD-1537). This build does not
verify them yet: cloud-attest (T70) does. Until then, an enclave kind stops at the evidence step with `CLOUD_EVIDENCE`,
and nothing admits it.

## Fixtures

The tests build their consoles in code (`cloud_console_test.go`, `cloud_wizard_test.go`). Those consoles hold synthetic
sidecar ids and safety numbers, never a real VM's output.
