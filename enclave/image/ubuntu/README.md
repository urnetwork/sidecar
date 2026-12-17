# ur-enclave on Ubuntu 24.04 LTS, AWS's enclave image

AWS lists AL2023, RHEL 9.3, SLES 15 SP4 and Ubuntu 23.04 or later for SEV-SNP, and not Debian. AWS's enclave image is therefore this recipe's Ubuntu 24.04 LTS (noble) variant, built by the same recipe with the same `ur` and init (DESIGN-COMPUTE.md §11.3, §11.5 and D-ENC-22). Debian 13 replaces it on AWS only if AWS lists Debian, or if M8's spike shows Debian booting and attesting on m6a, c6a and r6a. Google Cloud's enclave image stays Debian 13.

This directory holds only what differs:

- `guest/mkosi.conf` and `container/mkosi.conf` are the Debian files with `Distribution=ubuntu`, `Release=noble` and `Repositories=main,universe`. dracut, systemd-boot's EFI stub and ukify are in universe on noble. `sidecar/enclave_image_cloud_test.go` holds every other line equal to the Debian file's.
- `snapshot.conf` pins `snapshot.ubuntu.com` at the same timestamp and build epoch as the Debian snapshot.

Everything else is the parent recipe's own: the package lists, kernel config, dracut early firewall, boot unit, repart layout, finalize step and verifiers. `../build.sh <input> <output> <version> ubuntu` selects this variant. build's `build/enclave/build.sh` passes `ubuntu` to the recipe for both of its builds and compares them byte for byte. The input directory's `guest.packages.lock` and `container.packages.lock` are resolved from this snapshot. The kernel package is the same `linux-image-ur-enclave.deb` built against `../kernel.config`.

On EC2 the SEV-SNP launch measurement covers AWS's firmware and the VM's first state alone, not this image (DESIGN-COMPUTE.md §11.3). `build/cloud/measure.zsh` reproduces it for each offered vCPU count, and the release's `ur-cloud-images.json` carries it. The image has never been built or booted: agents cannot fetch mkosi or Ubuntu snapshots (QD-025). Whether noble's archive at this snapshot holds every listed package at a version that satisfies the lock is first checked when the owner's pipeline resolves the locks.
