# ur-enclave image

The measured guest and its container filesystem use Debian 13 on x86-64. Both use the same signed Debian snapshot and build epoch. The container filesystem is packaged under `/usr/lib/ur/container/rootfs`. The daemon uses it to build the agents' overlay and the image carries the edit definition for a later release.

`build.sh <input> <output> <version>` takes its inputs from one directory, on a Linux builder with mkosi 25.3, Python 3.9 or later, `sfdisk`, `mcopy` and `lsinitrd`. The build repository's `enclave/inputs.sh` makes that directory (ENC-M14-17) and its `enclave/builder` is such a builder. The directory contains:

- `ur`, built with the tag `ur_enclave` (`make -C cli enclave`). Without the tag it enrolls and then ends as failed.
- `rust-toolchain.tar`, the container's Rust for Linux x86-64 at the version in `rust-toolchain.toml`, from the archives that `rust-toolchain.lock` pins.
- `jj.tar.gz`, jj's release archive that `jj.lock` pins by address and SHA-256. The agents' container has jj beside Debian's git, at `/usr/local/bin/jj`. At each jj release `jj.lock` moves with `sidecartest/jj_matrix.go`'s row and with `docker/ur/Dockerfile`.
- `template-tools.tar`, the check tools of program templates (below).
- `linux-image-ur-enclave.deb`, a Debian kernel package built against `kernel.config`. A current upstream kernel security fix requires a new input, image version and measurement profile.

The image carries no harness but the `ur` Harness in that binary: attach reaches it alone, and the agents' container runs only the programs a person starts there (DESIGN-SECOND-PASS.md entry 22, CO-117, D-HIMP-20).

The input directory also contains `guest.packages.lock` and `container.packages.lock`. Each is the complete, sorted `dpkg-query -W` list of `binary-package=version` entries for its profile and includes the selected distribution packages and their dependencies. `artifacts.sha256` pins those locks and all five artifacts, and the build holds jj's archive to `jj.lock` and the check tools to `template-tools/tools.sha256` as well. Every package comes from the snapshot alone: mkosi would add the live updates and security archives, which the recipe turns off. The build verifies private copies of all inputs, uses those copies throughout assembly, and checks the installed package closure against each lock. The release pipeline resolves the locks from the pinned snapshot and signs and measures the resulting images.

The build returns `ur-enclave.raw` and `ur-enclave.roothash` after the embedded kernel, initramfs and command line pass verification. The latter contains the dm-verity root from the boot command line in lowercase hex. Its two halves must match the root and verity partition identifiers. The enclosing double build compares both images and both roots.

The default broker guest boots with a unified kernel image and a verified, read-only root. The image mounts a launch volume labeled `ur-launch` read-only at `/run/ur-enclave/launch`. Measured boot reads the two files `bootstrap` and `vm_token` there and applies its firewall before it dials. The provider supplies a scratch device labeled `ur-scratch`. The kernel leaves IP autoconfiguration disabled. The initramfs installs a default-drop firewall before configuring the uplink with DHCPv4. The enclave boot unit requires that firewall to be active. The daemon replaces it atomically with its own verified firewall. The guest starts with its default launch, evidence and scratch sources.

`guest/packages` and `container/packages` hold for both distributions, and `packages.debian` beside one adds what only Debian has in a package of its own: `systemd-cryptsetup`, without which the guest can't open its verity root.

A preset turns off every unit that a package enables at its installation, and `mkosi.finalize` masks the vendor's own that the guest and the container don't need. In the guest it then makes the initramfs by dracut and leaves it to mkosi, whose own initrd would lack the early firewall. A new snapshot can bring a unit that is in neither list: the staged image check then names it and the build stops.

The staged image check follows unit activation links, dependencies and alias drop-ins from the multi-user boot target. It checks the local-only socket policy and the measured boot service. Guest finalization records the locked package identities of the kernel, EFI stub, systemd, Dracut dispatcher and nft. The builder extracts the x86-64 fallback UKI from the raw image and checks its stub, kernel and verity root mapping. It requires a single gzip-compressed CPIO initramfs and checks the effective Dracut startup units, the locked dispatcher and nft binary, and the first Dracut command-line hook and firewall rules. It then renames the verified file to `ur-enclave.raw`. Release qualification exercises boot, firewall ordering and measurements on the Linux guest.

## Run the agents' container on the built image

`room-test.sh IMAGE KERNEL_PACKAGE TEST_PROGRAM` boots the image's kernel and root in a local VM with the core's own test
program, and passes only where the container starts there with its firewall, overlay, scope, veth and filter, and holds
what they promise. Run it for each new kernel package, systemd or nftables: no other check starts the container on them.
The program is `CGO_ENABLED=0 go test -c -tags ur_enclave .` of the image's own commit. The same command in `cli/` makes
the program for a second run, with `ROOM_TESTS='TestUrEnclaveEgressInTheRoom TestUrGatewayLookupsWhileTheFirstThreadIsApart'`
in the environment: there the daemon's tun, firewall and routes go through every egress mode, and what a container and the
host reach is asked in each. The gateway then names its caller while a thread of the program is in another network.

## The check tools of program templates

A template's checks run in the agents' container with tools that the release pins (DESIGN-COMPUTE.md 41.8). The guest has each as one tar in `/usr/lib/ur/template-tools`, outside the container. The daemon compares its bytes with `programtemplates/tools.json`, which this commit's `ur` and apps carry, and unpacks it for one check alone. Only the broker's guests have them, since templates run nowhere else.

`template-tools/template_tools.py` holds the list of tools. `tools.lock` names every file of theirs, each package that a tool needs among them, by its publisher's address and SHA-256. `pack` makes the same tars from those files on any machine. Its `tools.json` and `tools.sha256` go to `programtemplates/` and to this folder in the same commit. `adapt.py` turns the answers of ten tools into the form that `program_template_read.go` reads. To move a version, change it in the list and in its template, then run `lock`, `fetch` and `pack`.

A template names go fix, go mod tidy and go fuzz as tools of their own. Each is a command of the pinned Go, whose row in the list gives it these names, and has its pin.

A tool that isn't pinned can't be installed, so a template says which pins are missing in a repository that needs one of these:

| Not in the image | Why |
|---|---|
| golangci-lint, with nolintlint, depguard and unparam: Guardrails and dead code for Go | GPL-3.0, which the apps' licence policy (`sdk/licenses`) doesn't let us ship |
| pytest and Hypothesis: the CI gate, the eval suite and the property tests for Python | they run by `uv run --locked`, which has to fetch the repository's own packages, and a check has no network |
| rapid, proptest, PropertyBased, Kotest: the property tests for Go, Rust, Swift and Kotlin | libraries that the repository itself has to bring |
| Gremlins, Cosmic Ray, cargo-mutants, StrykerJS: mutation testing | the first three commands lack an argument that their tool requires, and Stryker needs the repository's own test runner |
| Atheris, Jazzer.js, cargo-fuzz: the fuzz targets of Python, TypeScript and Rust | they start the repository's own targets, with the repository's own packages |
| Gradle, PIT, ktfmt, detekt: Kotlin | the image has no Java, and `./gradlew` fetches the repository's own packages |
| Swift, SwiftFormat, SwiftLint: Swift | the image has no Swift toolchain |
| deptry, cargo-semver-checks: dead code for Python and Rust | not pinned yet |

A check sees the repository and its own tool, no network and no packages of the repository's. What a repository doesn't hold itself, such as `node_modules`, a missing vendor folder or crates, is missing for the check as well.

`TestEnclaveImageTemplateTools` holds the files to each other. `TestEnclaveImageRunsTemplateChecks` runs every pinned check in the image's container, on a repository in order and on a faulty one. It needs the container's file system from a build as a docker image, started without network:

```sh
docker import container.tar ur-enclave-container:local
docker run --detach --name ur-enclave-container --network none --cap-add SYS_ADMIN --security-opt seccomp=unconfined --security-opt apparmor=unconfined ur-enclave-container:local sleep infinity
SIDECAR_ENCLAVE_CONTAINER=ur-enclave-container SIDECAR_ENCLAVE_TEMPLATE_TOOLS=<folder of the tars> go test -run '^TestEnclaveImageRunsTemplateChecks$' .
```

## Measured own-cloud guests

The final two recipe arguments are `debian cloud:gcp` or `ubuntu cloud:aws`. Omitting the cloud argument retains the broker service. Each explicit variant verifies the early firewall before reading its own metadata and leaves the broker launch volume unused. It writes the framed evidence and first enrollment only on the fixed serial terminal. The admission, maker and role are checked before the settings take effect. An indexer needs the verified data volume and a separate Community network designation to serve the store.

The scratch disk is a third disk of 32 GiB that the cloud makes and deletes with the machine. The guest finds it and the data disk by the names that the cloud attached them by, which it asks each NVMe disk for (`enclave_cloud_disk_names.go`): `ur-scratch` and `ur-data` at Google, `/dev/sdg` and `/dev/sdf` at AWS. The image needs none of the clouds' udev rules. Scratch is formatted only on a disk that is empty or was scratch before.

The build repository's `cloud/record-boot.zsh` starts the exact image with these three disks before it is published. An image whose machine doesn't get through its boot there has no measurements and can't be released.
