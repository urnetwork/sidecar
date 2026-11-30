# Running untrusted multi-tenant agent code in containers on bare-metal Docker: isolation strength and egress lockdown (as of 29 Nov 2026)

Conventions: every item carries a date. "Background" marks anything older than 2024. "Undated" means the page shows no date and was retrieved on 29 Nov 2026. "Search summary" means the fact came from a search engine's summary of the named page, not from fetching the page myself; treat these as weaker. Quotes in quotation marks are verbatim. Text marked "paraphrase" is not.

## 1. Isolation strength against a malicious tenant: hardened runc vs gVisor vs Kata vs Firecracker vs Sysbox

### Takeaway
Options that share the host kernel (hardened runc, rootless Docker, Sysbox) are still exposed to host-kernel bugs that a default container can reach. In 2026, "Copy Fail" (CVE-2026-31431) let an unprivileged default Docker container corrupt the host's shared page cache. The fix needed Docker Engine 29.4.3 or a patched kernel. runc itself had escape-class CVEs in Jan 2024, Nov 2025 and Nov 2026.

gVisor (a drop-in `--runtime=runsc`) and VM runtimes (Kata via `--runtime io.containerd.kata.v2`; Firecracker only through Kata or a custom orchestrator) remove most of the host-kernel attack surface. But 2026 also brought VM-boundary bugs: the KVM "Januscape" escape, Kata runtime-rs and Dragonball escapes, and Firecracker memory and virtio advisories. So the runtime choice has to be paired with patch discipline and controls on the host side.

### Cited Findings

#### Hardened runc (vanilla Docker) defaults
- Docker grants 14 capabilities by default. The docs table lists NET_RAW, NET_BIND_SERVICE, SETUID, SETGID, CHOWN, DAC_OVERRIDE, FOWNER, FSETID, KILL, SETPCAP, SETFCAP, MKNOD, AUDIT_WRITE and SYS_CHROOT. NET_RAW is described as "Use RAW and PACKET sockets." NET_ADMIN ("Perform various network-related operations") is not granted by default; users "should use `--cap-add=NET_ADMIN` to modify the network interfaces." — [Docker docs, Running containers (undated)](https://docs.docker.com/engine/containers/run/)
- "The `--privileged` flag gives all capabilities to the container." With it, "Docker enables access to all devices on the host." — [Docker docs, Running containers (undated)](https://docs.docker.com/engine/containers/run/)
- Default seccomp profile: "In effect, the profile is an allowlist that denies access to system calls by default and then allows specific system calls." It "disables around 44 system calls out of 300+." Examples:
  - io_uring: "Blocked due to security vulnerabilities that can be exploited to break out of containers."
  - keyctl: "Prevent containers from using the kernel keyring, which is not namespaced."
  - perf_event_open: "could leak a lot of information on the host."
  - clone/unshare: "Deny cloning new namespaces."
  - The page also says: "It is not recommended to change the default `seccomp` profile."
  - [Docker docs, Seccomp security profiles (undated; it cites CVE-2026-31431, so it was revised after Apr 2026)](https://docs.docker.com/engine/security/seccomp/)
- Rootless mode exists "to mitigate potential vulnerabilities in the daemon and the container runtime." Unlike userns-remap, "in rootless mode, both the daemon and the container are running without root privileges." — [Docker docs, Rootless mode (undated; sample output shows Engine 28.3.3)](https://docs.docker.com/engine/security/rootless/)
- Other hardening flags:
  - `--read-only` "mounts the container's root filesystem as read only," "prohibiting writes to locations other than the specified volumes for the container."
  - `--security-opt="no-new-privileges=true"`: "Disable container processes from gaining new privileges."
  - By default "Docker drops most potentially dangerous kernel capabilities, including `CAP_SYS_ADMIN`."
  - [Docker CLI reference, docker container run (undated)](https://docs.docker.com/reference/cli/docker/container/run/)
- Fly.io's view (background): "Systems security people spent almost a decade dunking on Docker." Also: "You are probably strictly better off with gVisor than you are with a tuned Docker configuration." And: "The big downside is performance." — [Fly.io blog, Sandboxing and Workload Isolation (undated page; background)](https://fly.io/blog/sandboxing-and-workload-isolation/)

#### runc and BuildKit escape CVEs, 2024–2026 (primary advisories)
- The runc advisory list shows these High-severity breakouts:
  - GHSA-xr7r-f8xq-vfvv, 31 Jan 2024
  - GHSA-9493-h29p-rfm2, 5 Nov 2025
  - GHSA-cgrx-mc8f-2prm, 5 Nov 2025
  - GHSA-qw9x-cqr3-wc7r, 5 Nov 2025
  - GHSA-g2c3-j8g3-7gpw, 12 Nov 2026

  It also lists two Low advisories: GHSA-jfvp-7x6p-h2pv, "runc can be tricked into creating empty files/directories on the host" (3 Sep 2024), and GHSA-xjvp-4fhw-gc47 (13 Jun 2026). — [runc security advisories (retrieved 29 Nov 2026)](https://github.com/opencontainers/runc/security/advisories)
- **CVE-2024-21626 "Leaky Vessels"** (31 Jan 2024): "several container breakouts due to internally leaked fds." Affects runc >=1.0.0-rc93, <=1.1.11; fixed in 1.1.12; CVSS 8.6.
  - Attack 1 sets `process.cwd` to `/proc/self/fd/7/` through a malicious image, and can be exploited from Dockerfiles using `ONBUILD`.
  - Attack 2: during `runc exec` a container process can "open `/proc/$exec_pid/cwd` to get access to the host filesystem."
  - For attack 3b there is "no practical workaround" other than never using `runc exec`.
  - [runc advisory GHSA-xr7r-f8xq-vfvv (31 Jan 2024)](https://github.com/opencontainers/runc/security/advisories/GHSA-xr7r-f8xq-vfvv)
- **BuildKit "Leaky Vessels"** (Jan 2024, Snyk). This matters if tenants can submit Dockerfiles to a shared builder. Search summary of Snyk's posts; fixed versions are given as BuildKit 0.12.5, and sources disagree slightly:
  - CVE-2024-23651: cache-mount TOCTOU race triggered by a malicious Dockerfile.
  - CVE-2024-23652: a build-time teardown can delete host files.
  - CVE-2024-23653: missing gRPC SecurityMode privilege check, leading to escape.
  - [Snyk, CVE-2024-23653 (Jan 2024)](https://snyk.io/blog/cve-2024-23653-buildkit-grpc-securitymode-privilege-check); [Snyk, CVE-2024-23651 (Jan 2024)](https://snyk.io/blog/cve-2024-23651-docker-buildkit-mount-cache-race)
- **Nov 2025 trio**, fixed in runc 1.2.8, 1.3.3 and 1.4.0-rc.3:
  - CVE-2025-31133: "container escape via "masked path" abuse due to mount race conditions"
  - CVE-2025-52565: "container escape with malicious config due to /dev/console mount and related races"
  - CVE-2025-52881: "container escape and denial of service due to arbitrary write gadgets and procfs write redirects"
  - [runc advisories (5 Nov 2025)](https://github.com/opencontainers/runc/security/advisories)

  CNCF's write-up adds detail:
  - The bugs are exploited by "starting containers with custom mount configurations, including those defined in Dockerfiles."
  - "An attacker can replace /dev/null with a symlink to a procfs file. Runc will then bind-mount the symlink target read-write, leading to a container breakout or a host crash."
  - CVE-2025-52881 "bypasses LSM (Linux Security Modules) checks" and can "redirect writes to malicious targets like /proc/sysrq-trigger (host crash)".
  - Listed mitigations are user namespaces, a non-root user, and AppArmor/SELinux, which it calls "not a complete solution".
  - [CNCF blog, Matteo Bisi (28 Nov 2025)](https://www.cncf.io/blog/2025/11/28/runc-container-breakout-vulnerabilities-a-technical-overview/)
- **CVE-2026-41579** (13 Jun 2026; Low; CVSS 3.3). A malicious image with a `/dev` symlink can "trick runc into deleting files called `ptmx` on the host" and create "a hardcoded set of symlinks with specific names and targets in an arbitrary pre-existing host directory."
  - Docker masks the path, so it is not affected (paraphrase). "Podman and containerd† do not do this," so "users using those higher-level runtimes with runc can be exploited via a malicious image."
  - "Using user namespaces restricts this attack fairly significantly."
  - Fixed in 1.3.6, 1.4.3 and 1.5.0-rc.3.
  - [runc advisory GHSA-xjvp-4fhw-gc47 (13 Jun 2026)](https://github.com/opencontainers/runc/security/advisories/GHSA-xjvp-4fhw-gc47)
- **CVE-2026-119101** (12 Nov 2026; High; CVSS 7.9). "A malicious image can therefore place `]:` in a symlink target in its rootfs." That lets `runc restore` bind-mount an unnamed host path read-write (paraphrase).
  - It only triggers when the operator checkpoints and then restores the container through CRIU.
  - Impact "may lead to disclosure or modification of host files, and potentially to a full host compromise."
  - Fixed in 1.3.7, 1.4.4, 1.5.3 and 1.6.0-rc.2. CRIU 4.3.1 fixes the root cause (CVE-2026-119614).
  - Advice (paraphrase): do not restore checkpoints of containers that run untrusted images.
  - [runc advisory GHSA-g2c3-j8g3-7gpw (12 Nov 2026)](https://github.com/opencontainers/runc/security/advisories/GHSA-g2c3-j8g3-7gpw)

#### Host-kernel bugs reachable from containers (2026)
- **Copy Fail, CVE-2026-31431.** Docker's blog states:
  - "On April 29, researchers disclosed CVE-2026-31431, dubbed "Copy Fail," a privilege escalation vulnerability in the Linux kernel's AF_ALG crypto subsystem."
  - "Docker Engine's default profiles prior to v29.4.3 allowed containers to create AF_ALG sockets, which is the syscall surface the exploit uses."
  - "The attack does not require any special capabilities or privileges beyond what a default container provides."
  - "the page cache is shared across the host, so the impact is not confined to the attacker's container. Modified pages are visible to the host and to every other container that maps the same file, including shared image layers."
  - The v29.4.3 fix "Added `deny network alg,` to the default AppArmor profile," added a SELinux CIL module, and kept a seccomp `socket(AF_ALG)` filter. Docker still says: "Patch your kernel. This is the real fix."
  - [Docker blog, Paweł Gronowski (27 May 2026)](https://www.docker.com/blog/mitigating-cve-2026-31431-copy-fail-in-docker-engine)
- Secondary sources report more on Copy Fail (search summary; not checked against CISA):
  - CVSS 7.8, with a public exploit.
  - Added to CISA's Known Exploited Vulnerabilities catalog on 1 May 2026.
  - A Kubernetes pod-to-host escape was demonstrated on managed clusters.
  - [copy.fail (Apr 2026)](https://copy.fail/); [Xint, Copy Fail pod to host (2026)](https://xint.io/blog/copy-fail-pod-to-host)
- **Daytona, a Sysbox container sandbox provider, on Copy Fail:** "the Sysbox runtime isolation boundary was not breached." It acknowledged "a theoretical path for one sandbox to corrupt cached file content," and applied a fix on 29–30 Apr 2026. — [Daytona Trust Center (retrieved 29 Nov 2026)](https://trust.daytona.io/)
- **CVE-2026-53359 "Januscape"**, a KVM guest-to-host escape (search summary of news reports, July 2026):
  - Use-after-free in KVM x86 shadow MMU code.
  - Called by its finder "the first KVM guest-to-host escape vulnerability that works on both Intel and AMD CPUs."
  - Patched in mainline on 19 June 2026 (commit 81ccda30b4e8).
  - Suggested interim mitigation: disable nested virtualization (`kvm_intel.nested=0` / `kvm_amd.nested=0`).
  - Only a host-panic proof of concept is public.
  - [The Hacker News (Jul 2026)](https://thehackernews.com/2026/07/16-year-old-linux-kvm-flaw-lets-guest.html); [BleepingComputer (2026)](https://bleepingcomputer.com/news/linux/new-januscape-linux-kernel-flaw-allows-vm-escape-on-intel-amd-devices)

#### gVisor (runsc)
- Security model:
  - "gVisor was created in order to provide additional defense against the exploitation of kernel bugs by untrusted userspace code."
  - "No system call is passed through directly to the host."
  - "A sandbox is not a substitute for a secure architecture."
  - "In general, gVisor does not provide protection against hardware side channels."
  - [gVisor docs, Security model (undated)](https://gvisor.dev/docs/architecture_guide/security/)
- Use under Docker:
  - "The easiest way to this is via the `runsc install` command." Then "You must restart the Docker daemon after installing the runtime," and run `docker run --runtime=runsc --rm hello-world`.
  - It requires Docker 17.09.0 or later.
  - It warns not to rely on `dmesg` to verify gVisor, because "this is easily replicated by an attacker."
  - [gVisor docs, Docker quick start (undated)](https://gvisor.dev/docs/user_guide/quick_start/docker/)
  - Docker's own docs show registering it with `"runtimeType": "io.containerd.runsc.v1"`. — [Docker docs, Alternative container runtimes (undated)](https://docs.docker.com/engine/daemon/alternative-runtimes/)
- Performance (the benchmarks were run on Debian 9 with kernel 4.19, so the numbers are background):
  - "users should use Systrap for best performance in most cases."
  - The KVM platform "runs poorly with nested virtualization."
  - "gVisor imposes runtime costs over native containers."
  - For CPU, "`runsc` does not impose a performance penalty, as the code is executing natively in both cases."
  - "In terms of raw disk I/O, gVisor does not introduce significant fundamental overhead."
  - "Networking is mostly bound by implementation costs."
  - Slower (paraphrase): syscall-heavy, network-heavy and VFS-heavy work, for example small Redis operations and Apache static files.
  - [gVisor docs, Performance guide (undated)](https://gvisor.dev/docs/architecture_guide/performance/)
- gVisor's self-reported security record:
  - The tracked set "focuses on high-impact CVEs relevant to production Kubernetes environments" and "is not a comprehensive list of all vulnerabilities."
  - Headline: "Defended (96%), Patched (4%), Mitigatable (1%), Vulnerable (0%)". These sum to 101%, and a search summary of the same page said 96/3/1.
  - Listed as Defended: CVE-2024-21626 (runc), CVE-2026-31431 (Copy Fail, "Chained attack in AF_ALG + splice syscall"), and CVE-2026-53359 (KVM guest-to-host escape).
  - Listed as Patched rather than Defended: CVE-2024-0132 (NVIDIA Container Toolkit), with "Mitigation Gap: The flaw occurs outside of the container sandbox."
  - Also Patched: CVE-2026-95702, a use-after-free in gVisor's own VFS layer, fixed in release 20260831.0. For it the page says "The compromised Sentry remains confined by host seccomp filters and namespaces."
  - [gVisor Security Record (covers through Q4 2026; retrieved 29 Nov 2026)](https://gvisor.dev/security-track-record)
- gVisor's GitHub advisory page says "There aren't any published security advisories." So gVisor bugs, such as CVE-2026-95702 above, do not appear there. — [google/gvisor security advisories (retrieved 29 Nov 2026)](https://github.com/google/gvisor/security/advisories)
- Modal on gVisor:
  - "Multi-tenancy needs a real boundary."
  - "A shared host kernel is not an acceptable boundary when the code might have been written a minute ago."
  - "Compared with plain containers (aka runc), it gives us a real security boundary between tenants."
  - "I/O performance has been a long-standing problem in gVisor."
  - "gVisor doesn't need hardware virtualization, which allows it to run on any Linux machine."
  - [Modal blog, Ayush Ranjan & Luis Capelo (11 Nov 2026)](https://modal.com/blog/modal-gvisor-maintainer)
- Google GKE Sandbox:
  - Untrusted containers "are a potential security risk to the host kernel of your nodes." gVisor is "a userspace re-implementation of the Linux kernel API that doesn't need elevated privileges."
  - "gVisor doesn't mitigate all NVIDIA driver vulnerabilities, but retains protection against Linux kernel vulnerabilities." Also: "Don't use GPU time-sharing in sandboxed Pods."
  - Cost comparison: gVisor has "Dynamic overhead with low base memory for the userspace kernel," while GKE's microVM option has a "Fixed overhead of 250 mCPU and 130 MiB of memory for each Pod."
  - [GKE docs, GKE Sandbox (undated; mentions 15 Sep 2026 GPU end of support)](https://docs.cloud.google.com/kubernetes-engine/docs/concepts/sandbox-pods)
- Cloud Run:
  - The first generation is based on gVisor, with "emulation of most, but not all operating system calls."
  - The second generation "is a microVM and provides full Linux compatibility rather than system call emulation."
  - The second generation "has longer cold start times than first generation for some services," but has "Faster network performance" and "Faster CPU performance."
  - [Cloud Run docs, Execution environments (undated)](https://docs.cloud.google.com/run/docs/about-execution-environments)

#### Kata Containers
- Docker usage: `docker run --runtime io.containerd.kata.v2 hello-world`. The shim must be on the PATH of the host running the Docker daemon. — [Docker docs, Alternative container runtimes (undated)](https://docs.docker.com/engine/daemon/alternative-runtimes/)
- 2026 Kata advisories, all from page 1 of the list:
  - "runtime-rs: Guest-root to host-root escape via virtiofs" (Critical, 21 May 2026)
  - "Dragonball: missing length validation in virtio-blk allows guest-to-host VM escape" (High, 21 Jul 2026)
  - "dragonball: guest-to-host escape through out-of-bounds memory access in several virtio drivers" (Moderate, 21 Oct 2026)
  - "Config Path Annotation Arbitrary File Loading" (Critical, 20 Jul 2026)
  - "Untrusted pod annotation bind-mounts any host path into the Kata guest, bypassing the operator allowlist" (High, 21 Jul 2026)
  - "Firecracker adapter exposes read only block volumes as writable virtual devices" (Moderate, 17 Nov 2026)
  - "dragonball: OOB write by privileged guest in virtio-pci transport" (Moderate, 17 Nov 2026)
  - [Kata security advisories (retrieved 29 Nov 2026)](https://github.com/kata-containers/kata-containers/security/advisories)
- **CVE-2026-47243** (Critical, 21 May 2026):
  - "Kata Containers runs host `virtiofsd` as root with" `--sandbox none --seccomp none`, which "lets guest root create host-root owned symlinks in sensitive host paths."
  - Precondition: "root-equivalent execution inside the Kata guest VM." Impact: "guest root can execute code as host root."
  - Verified with QEMU and Cloud Hypervisor under runtime-rs <=3.30.0; fixed in 3.31.0. The advisory does not cover the Go runtime.
  - [Kata advisory GHSA-2gv2-cffp-j227 (21 May 2026)](https://github.com/kata-containers/kata-containers/security/advisories/GHSA-2gv2-cffp-j227)

#### Firecracker
- Firecracker's design doc:
  - "all vCPU threads are considered to be running malicious code as soon as they have been started."
  - "All egress traffic from a guest is therefore considered untrusted, and should be filtered at the host-level."
  - "In production environments, Firecracker should be started only via the `jailer` binary."
  - Seccomp filters "are loaded in the Firecracker process, on a per-thread basis" before guest code runs.
  - The host is expected to apply cpuset pinning and CPU quotas. Firecracker has token-bucket rate limiters for block and network devices.
  - [Firecracker design.md (undated)](https://github.com/firecracker-microvm/firecracker/blob/main/docs/design.md)
- AWS paper (background, Feb 2020):
  - "The traditional view is that there is a choice between virtualization with strong security and high overhead" and "container technologies with weaker security and minimal overhead". The authors call this trade-off "unacceptable to public infrastructure providers."
  - "We have deployed Firecracker in two publically-available serverless compute services at AWS (Lambda and Fargate)."
  - [USENIX NSDI '20, Agache et al. (Feb 2020; background)](https://www.usenix.org/conference/nsdi20/presentation/agache)
- 2026 Firecracker advisories:
  - **CVE-2026-122192** (High, 4 Nov 2026): "An issue in Firecracker v0.23.0 through v1.16.1 can, under certain host memory conditions, let a root user in a guest read or modify memory of the Firecracker process after a failed guest memory discard."
    - It needs a snapshot restored with the File backend plus a balloon or virtio-mem device. "VMs started without a snapshot, or restored using the Uffd memory backend, are not affected."
    - Fixed in 1.16.2 and 1.17.0.
    - [GHSA-48ww-rqpp-2mgm (4 Nov 2026)](https://github.com/firecracker-microvm/firecracker/security/advisories/GHSA-48ww-rqpp-2mgm)
  - **CVE-2026-5747** (High, 7 Apr 2026): "a root-privileged guest can modify virtio queue configuration registers after device activation."
    - It only applies with the opt-in `--enable-pci` transport.
    - On a standard guest kernel, the out-of-bounds access stays within guest memory (paraphrase).
    - Fixed in 1.14.4 and 1.15.1.
    - [GHSA-776c-mpj7-jm3r (7 Apr 2026)](https://github.com/firecracker-microvm/firecracker/security/advisories/GHSA-776c-mpj7-jm3r)
  - "Arbitrary Host File Overwrite via Symlink in Firecracker Jailer" (Moderate, 23 Jan 2026). — [Firecracker security advisories (retrieved 29 Nov 2026)](https://github.com/firecracker-microvm/firecracker/security/advisories)
- Docker's alternative-runtimes page lists Wasmtime, gVisor and Kata as shim runtimes and youki as a runc replacement. Firecracker is not listed. A Kata advisory refers to Kata's "Firecracker adapter," so Firecracker can be reached under Docker through Kata. — [Docker docs (undated)](https://docs.docker.com/engine/daemon/alternative-runtimes/); [Kata advisories (2026)](https://github.com/kata-containers/kata-containers/security/advisories)

#### Sysbox
- Sysbox's security doc:
  - Sysbox-EE: "Each system container gets an exclusive range of 64K user IDs." Sysbox-CE shares one mapping, and may reuse mappings above about 4K containers (paraphrase).
  - Procfs virtualization aims to "ensure the system container processes cannot modify system-wide settings on the host via procfs."
  - "Sysbox does not yet support AppArmor profiles." It also "does not yet support running on systems with SELinux enabled," and custom Docker seccomp profiles are not supported (paraphrase).
  - Containers may lower their OOM score, which the doc calls "risky."
  - [Sysbox docs, security.md (undated; cites features up to v0.5.0)](https://github.com/nestybox/sysbox/blob/master/docs/user-guide/security.md)
- Usage is `docker run --runtime=sysbox-runc`. Docker acquired Nestybox in May 2022 (background). v0.7.0, dated 2 Jun 2026 by aggregators, ports the Nov 2025 runc CVE fixes (search summary; secondary). — [newreleases.io, sysbox v0.7.0 (2026)](https://newreleases.io/project/github/nestybox/sysbox/release/v0.7.0)

#### Independent comparative study
- "No single axis is a sufficient basis for a comparative judgement," and "the cross-axis reading is the load-bearing analysis." Findings, in paraphrase:
  - Engine classes (microVM, userspace kernel, OCI container) separate cleanly on architecture, but products within a class do not.
  - "Product pin policy" (how fast downstream products take engine patches) is the dominant variable for operators.
  - No product combines a microVM with a continuous public fuzzer.
  - The products studied are not named in the abstract.
  - [arXiv 2606.08433, Andronchik & Lokhmakov (7 Jun 2026)](https://arxiv.org/abs/2606.08433)

### Inferences
- For hostile tenants, hardened runc is not enough on its own. Two 2026 facts settle it: Copy Fail worked from a default container with no added capabilities, and the 2025 runc escapes needed only a malicious image or mount configuration. The minimum credible boundary under Docker is gVisor (`runsc`) or a Kata VM. Daytona's Copy Fail exposure under Sysbox is the cautionary case for sandboxes that share the kernel.
- gVisor vs Kata on own bare metal:
  - gVisor: no KVM needed, low base memory, and it defended the 2026 kernel bugs in its own list (Copy Fail, Januscape). Costs: incomplete syscall emulation ("most, but not all"), I/O and network overhead, and occasional gVisor-internal bugs (CVE-2026-95702).
  - Kata: full Linux compatibility, but a fixed per-VM cost (Google's microVM option: 250 mCPU / 130 MiB per pod) and its own 2026 escape advisories.
  - Many providers run both, choosing per workload.
- Kata's 2026 escapes cluster in optional parts: runtime-rs, the Dragonball VMM, the annotation features and the Firecracker adapter. A conservative Kata setup would use the Go runtime with QEMU or Cloud Hypervisor, turn off pod annotations, and keep virtiofsd sandboxed. This is my inference from the advisory titles; I have not checked each advisory's scope in full.
- Bare metal avoids nested virtualization, which removes the Januscape mitigation concern if nested KVM is also disabled for guests. Firecracker's advisories needed guest root plus non-default features (`--enable-pci`, snapshot File backend with balloon), so avoiding those features shrinks exposure.
- Operational rules implied by the CVEs:
  - Do not checkpoint/restore tenant containers unless running runc ≥1.5.3 (or 1.4.4/1.3.7) and CRIU ≥4.3.1.
  - Do not let tenants supply mount configurations or Dockerfiles to a shared BuildKit; build in disposable VMs.
  - Keep `docker exec` into tenant containers to a minimum.
  - Pin and patch runc, kernel, Docker, gVisor, Kata and Firecracker quickly. The arXiv study finds downstream patch lag is the dominant variable.
- GPUs weaken gVisor's guarantees (GKE's NVIDIA caveat; CVE-2024-0132 sat outside the sandbox). GPU tenants would need VM passthrough or dedicated hosts.

### Gaps
- I did not obtain quantified, current overhead numbers: the gVisor charts are not in the page text, there are no Kata boot-time or memory figures beyond Google's 250 mCPU / 130 MiB microVM number, and the NSDI abstract has no figures.
- These appear only in secondary blogs and were not verified, so they are excluded: "CVE-2026-80521" (AF_UNIX garbage-collector use-after-free container escape), "Kata CVE-2026-24834", "containerd CVE-2026-95839", and the "DirtyFrag/Fragnesia" Copy Fail variants. CVE-2026-80521 does not appear in gVisor's tracked list.
- Not verified: whether Kata's Go runtime shares the virtiofsd flaw (CVE-2026-47243), and the full impact text of the Dragonball advisories.
- Not verified: compatibility of gVisor, Kata and Sysbox with Docker 29's defaults (containerd image store for new installs; nftables backend).
- Not verified: Sysbox's 2026 maintenance status from a primary source (I saw only aggregator release dates).

## 2. What providers that run untrusted code at scale use, and why

### Takeaway
At-scale providers put a VM or gVisor between tenants and the host kernel:
- **Firecracker microVMs:** AWS Lambda and Fargate, Fly.io Machines and Sprites, E2B, Cloudflare Containers.
- **A Kata / Firecracker / gVisor mix:** Northflank.
- **gVisor:** Google (GKE Sandbox, Cloud Run gen 1) and Modal, which also offers KVM VMs.

Daytona's default container class uses Sysbox, which shares the kernel, and it had to remediate for Copy Fail. Every provider enforces egress outside the sandbox with CIDR and/or SNI-domain allowlists, and several openly say DNS is the weak spot. Cloudflare's 2026 incident shows that VM isolation does not cover storage remanence.

### Cited Findings
- **E2B:**
  - "One Firecracker microVM per sandbox, in its own cgroup and network namespace."
  - Each has "a per-sandbox nftables egress firewall and SNI/Host-inspecting domain allow and deny lists."
  - "Control plane and data plane never mix."
  - [E2B infra README (undated; retrieved 29 Nov 2026)](https://raw.githubusercontent.com/e2b-dev/infra/main/README.md)
  - Each network slot is "a network namespace with a veth pair and a tap device, unique host-side IP (from a /16), NAT," with a "per-slot nftables egress firewall (with SNI/Host-inspecting TCP firewall for domain allow/deny lists)."
  - vCPU threads "are held to `vcpu` CPUs by a `cpu.max` quota."
  - [E2B ARCHITECTURE.md (undated)](https://raw.githubusercontent.com/e2b-dev/infra/main/docs/ARCHITECTURE.md)
- **Fly.io:**
  - "we use Firecracker, the virtualization engine behind Amazon's Lambda and Fargate services." — [Fly.io blog (undated; background)](https://fly.io/blog/sandboxing-and-workload-isolation/)
  - Sprites, launched Jan 2026, are Firecracker VMs "designed to isolate coding agents while also providing long-running environments" (search summary). — [DevClass (13 Jan 2026)](https://www.devclass.com/ai-ml/2026/01/13/flyio-introduces-sprites-lightweight-persistent-vms-to-isolate-agentic-ai/4079557)
- **Modal:**
  - gVisor "has been the major container runtime at Modal since the beginning"; see the quotes in section 1. — [Modal blog (11 Nov 2026)](https://modal.com/blog/modal-gvisor-maintainer)
  - The docs describe two runtimes: gVisor, and VMs with "its own Linux kernel, isolated by hardware virtualization via KVM." The network controls "apply to both runtimes."
  - "By default, Sandboxes can make outbound connections to any public IP address."
  - Egress options are `block_network=True` ("Drops all outbound traffic"), `outbound_cidr_allowlist` ("Only allows traffic to the listed CIDR ranges (any protocol)"), and a beta `outbound_domain_allowlist` ("Only allows TLS traffic (port 443) to the listed domain names").
  - "Currently, DNS traffic is allowed without restriction except when all outbound traffic is blocked."
  - Encrypted Client Hello is not supported, and domain fronting can let in a domain that is not on the list (paraphrase).
  - [Modal docs, Sandbox networking and security (undated)](https://modal.com/docs/guide/sandbox-networking)
- **Daytona:**
  - Container class: "Isolated container with dedicated namespaces and enforced resource limits." VM classes: "Full virtual machine with its own kernel." GPU class: "Isolated container with exclusive GPU allocation."
  - Sandbox-to-internet access is "Open on Tier 3 and above; restricted on Tier 1 and 2."
  - Egress is set with "one of three mutually exclusive settings": block all, a CIDR allowlist, or a domain allowlist.
  - [Daytona docs, Isolation (© 2026)](https://www.daytona.io/docs/en/isolation)
  - The runtime is Sysbox: "the Sysbox runtime isolation boundary was not breached" by Copy Fail. — [Daytona Trust Center (retrieved 29 Nov 2026)](https://trust.daytona.io/)
- **Northflank:**
  - It "runs microVM-backed sandboxes using Kata Containers, Firecracker, and gVisor, with isolation applied per workload."
  - Vendor claim: it "reached 100,000 concurrent live sandboxes in 24 seconds from a cold start."
  - Other Northflank posts disagree on the default runtime: Kata with Cloud Hypervisor vs Firecracker, and microVM for CPU vs gVisor for GPU (search summary).
  - [Northflank blog, Will Stewart (10 Jul 2025; revised 2026)](https://northflank.com/blog/how-to-spin-up-a-secure-code-sandbox-and-microvm-in-seconds-with-northflank-firecracker-gvisor-kata-clh)
- **Cloudflare Containers:**
  - "Each Cloudflare container runs inside a Firecracker virtual machine with a writable root disk."
  - The disk uses device-mapper thin provisioning with 64 KiB blocks and `skip_block_zeroing`. Up to 60 KiB of a newly allocated block could hold another customer's data, and researchers recovered "complete SQLite databases from other customers" (paraphrase).
  - Reported 4 Sep 2026 through bug bounty; cleanup finished 19 Sep 2026. Cloudflare found no malicious exploitation.
  - [InfoQ, Steef-Jan Wiggers (5 Oct 2026)](https://infoq.com/news/2026/10/cloudflare-cross-tenant-exposure)
  - Cloudflare's docs say "Each Container instance runs inside its own virtual machine" (search summary). — [Cloudflare Containers architecture docs (undated)](https://developers.cloudflare.com/containers/architecture)
- **AWS Lambda and Fargate:** Firecracker, chosen because the container-vs-VM trade-off was "unacceptable to public infrastructure providers." — [NSDI '20 (Feb 2020; background)](https://www.usenix.org/conference/nsdi20/presentation/agache)
- **Google:**
  - GKE Sandbox and Cloud Run gen 1 use gVisor; Cloud Run gen 2 is a microVM. Quotes are in section 1. — [GKE docs (undated)](https://docs.cloud.google.com/kubernetes-engine/docs/concepts/sandbox-pods); [Cloud Run docs (undated)](https://docs.cloud.google.com/run/docs/about-execution-environments)
  - Google said its gVisor-based serverless products were not affected by CVE-2020-14386 because gVisor's network stack does not use the vulnerable kernel code (background, 2020; search summary). — [Google Cloud blog (2020; background)](https://cloud.google.com/blog/products/containers-kubernetes/how-gvisor-protects-google-cloud-services-from-cve-2020-14386/)
- **Vercel Sandbox firewall** (a published egress model):
  - Default `allow-all`. `deny-all` "Denies all outbound network access, including DNS."
  - User-defined policies "deny traffic by default."
  - "Code can reach any IP in an allowed range by using a literal IP address or a custom DNS resolver, and this traffic bypasses SNI filtering."
  - "`subnets.allow` leaves DNS unrestricted: a policy with allowed address ranges and no allowed domains can resolve any hostname ... and code can use those lookups to send data over DNS."
  - "a client inside the sandbox can send an allowlisted hostname as the SNI while sending a different hostname in the HTTP `Host` header, a technique known as domain fronting."
  - Credentials brokering: "The secrets never enter the sandbox."
  - [Vercel docs, Sandbox firewall (last updated 16 Sep 2026)](https://vercel.com/docs/sandbox/concepts/firewall)

### Inferences
- The market consensus by late 2026: hostile code runs behind a VM or gVisor, and plain containers are offered only with a VM upgrade path. Daytona has VM classes; Modal has VM sandboxes.
- Every provider enforces egress on the host side of the sandbox, never inside the guest. This matches Firecracker's design rule that guest egress "should be filtered at the host-level."
- Domain allowlisting by SNI, as used by E2B, Modal and Vercel, is the industry norm. Each of them documents bypass edges: DNS left open, literal IPs, domain fronting, ECH. An operator that only needs a few fixed IPs and ports can skip SNI filtering entirely and enforce at layers 3 and 4, which is simpler and harder to get around.
- Cloudflare's incident means sandbox storage (thin pools, image-snapshot caches, reused block devices) must zero or discard blocks between tenants. VM isolation does not protect against data left on disk.

### Gaps
- I did not find a 2024–2026 AWS primary post on current Lambda or Fargate isolation; only the 2020 paper.
- I did not get a first-party Cloudflare engineering post on the VM design, nor E2B's own blog reasoning for Firecracker. The `e2b.dev/blog/firecracker-vs-qemu` post was not read.
- I did not get Vercel Sandbox's isolation technology from a primary source.
- I did not open the Anthropic or OpenAI sandbox documentation.
- Northflank's production runtime mix is inconsistent across its own posts.

## 3. Egress lockdown: making a container reach only an allowlist of IPs and ports (DNS, IPv6, ICMP, local addresses, capabilities, persistence)

### Takeaway
The robust pattern has three parts:
- **Where:** enforce default-deny in a network namespace the tenant cannot touch, keyed on the sandbox's interface.
- **What:** use one `inet` table so IPv4 and IPv6 are covered together, allow only the exact destination IP:port set, and drop all DNS and ICMP except to your own resolver.
- **Alongside Docker:** Docker's rules are a moving target. `DOCKER-USER` exists only with the iptables backend. Docker 29's experimental nftables backend has no `DOCKER-USER` and is slated to become the default later. So either attach your own nftables table with a drop chain beside Docker's, or skip Docker networking (`--network none`) and plumb a veth yourself, as E2B does with a per-sandbox network namespace, veth, tap, NAT and nftables.

Docker's embedded DNS can forward queries from the host namespace, past your container rules, unless you set `--dns` explicitly.

### Cited Findings

#### Docker's iptables backend and DOCKER-USER
- DOCKER-USER is "A placeholder for user-defined rules that will be processed before rules in the `DOCKER-FORWARD` and `DOCKER` chains." By contrast, "Rules appended to the `FORWARD` chain will be processed after Docker's rules."
- To match the original destination after NAT, use conntrack (`--ctorigdst`); "Using the `conntrack` extension may result in degraded performance."
- Direct-routed packets "are dropped by a rule in the `raw` table's `PREROUTING` chain," so "they never reach the `DOCKER-USER` chain."
- Turning off rule creation with `iptables` / `ip6tables` "is not recommended for most users as it will likely break container networking."
- [Docker docs, Docker with iptables (undated)](https://docs.docker.com/engine/network/firewall-iptables/)
- UFW is bypassed: "Docker routes container traffic in the `nat` table" and "packets are diverted before it reaches the `INPUT` and `OUTPUT` chains that ufw uses." Docker creates rules only for bridge networks, and none for ipvlan, macvlan or host networking (paraphrase). Setting `"iptables": false` "is likely to break container networking for the Docker Engine." — [Docker docs, Packet filtering and firewalls (undated)](https://docs.docker.com/engine/network/packet-filtering-firewalls/)

#### Docker 29's nftables backend
- "Support for nftables introduced in Docker 29.0.0 is experimental."
- "In Docker's nftables implementation, there is no `DOCKER-USER` chain." Instead, "rules can be added in separate tables," and "base chain priority can be used to tell nftables which order to call the chains in."
- "To override Docker's `drop` rule, you must use a firewall mark" (`--bridge-accept-fwmark`).
- "With its nftables firewall backend enabled, Docker will not enable IP forwarding itself."
- "nftables cannot be enabled when the Docker daemon is running in Swarm mode."
- An iptables `FORWARD` chain with policy DROP "will drop packets that have been accepted by Docker's nftables rules."
- Switching to nftables "will delete most of Docker's iptables" rules. An existing jump to DOCKER-USER keeps working "until the jump is removed or the host is rebooted," and "When starting with nftables, the daemon will not add the jump."
- [Docker docs, Docker with nftables (undated)](https://docs.docker.com/engine/network/firewall-nftables/)
- "In this initial version, nftables support is “experimental”. Please be cautious about deploying it in a production environment." Also: "In a future release, nftables will become the default firewall backend and iptables support will be deprecated." — [Docker blog, Engine v29, Colin Hemmings (11 Nov 2025)](https://www.docker.com/blog/docker-engine-version-29/)

#### Docker network topology facts
- "containers connected to different bridge networks can only communicate with each other using published ports."
- `enable_icc` ("Enable or Disable inter-container connectivity") defaults to `true`.
- The default bridge "is considered a legacy detail of Docker and is not recommended for production use."
- `inhibit_ipv4` creates a network with no IPv4 gateway on the bridge.
- [Docker docs, Bridge network driver (undated)](https://docs.docker.com/engine/network/drivers/bridge/)
- Port publishing:
  - "the Docker daemon publishes ports to all host addresses."
  - "Publishing container ports is insecure by default."
  - "containers in other bridge networks can only access published ports via the host addresses."
  - "In releases older than 28.0.0, hosts within the same L2 segment ... can reach ports published to localhost."
  - [Docker docs, Port publishing (undated)](https://docs.docker.com/engine/network/port-publishing/)
- Docker 28.0: "we now explicitly drop unsolicited inbound traffic to each container's internal IP unless that port was explicitly published." Before that, with a permissive FORWARD chain and `ip_forward` enabled, "unpublished ports could also be remotely accessible." The opt-outs are `ip-forward-no-drop` and the `nat-unprotected` gateway mode. — [Docker blog, Tim Welsh (28 Feb 2025)](https://www.docker.com/blog/docker-engine-28-hardening-container-networking-by-default/)

#### DNS
- CVE-2024-29018: for most upstreams the embedded DNS query "is made from the container network namespace." But if the host uses a loopback resolver such as systemd-resolved, "dockerd will detect this scenario and instead forward DNS requests from the host/root network namespace," "bypassing the container network namespace's normal routing semantics entirely."
  - That let `--internal` networks leak data over DNS.
  - Fix: internal networks no longer forward DNS, in 26.0.0-rc3, 25.0.5 and 23.0.11.
  - Workaround: set `--dns`, which forces upstream queries out from the container namespace (paraphrase).
  - [Moby advisory GHSA-mq39-4gv4-mvpx (19 Mar 2024)](https://github.com/moby/moby/security/advisories/GHSA-mq39-4gv4-mvpx)
  - Severity: Red Hat 5.9, NVD 7.5 (search summary). — [NVD CVE-2024-29018](https://nvd.nist.gov/vuln/detail/CVE-2024-29018)
- Vendor statements on DNS as an exfiltration channel:
  - Vercel: "`subnets.allow` leaves DNS unrestricted ... code can use those lookups to send data over DNS." — [Vercel (16 Sep 2026)](https://vercel.com/docs/sandbox/concepts/firewall)
  - Modal: "DNS traffic is allowed without restriction except when all outbound traffic is blocked." — [Modal docs (undated)](https://modal.com/docs/guide/sandbox-networking)
  - Northflank says an agent with open DNS can resolve unapproved domains and use the lookups to move data out (search summary). — [Northflank (2026)](https://northflank.com/blog/how-to-design-networking-for-secure-ai-agent-sandboxes)
- Docker's sandbox feature uses a host-side HTTP/HTTPS filtering proxy with a deny-by-default mode (search summary). — [Docker docs, AI sandboxes network policies (undated)](https://docs.docker.com/ai/sandboxes/network-policies)

#### IPv6 and ICMP
- IPv6 is opt-in on both default and user-defined bridges. On the default bridge, "`ipv6` enables IPv6 networking on the default network." For ip6tables: "It is enabled by-default, but can be disabled." — [Docker docs, IPv6 (undated)](https://docs.docker.com/engine/daemon/ipv6/)
- On user-defined IPv6 networks with no subnet given, "a Unique Local Address (ULA) prefix will be chosen automatically." — [Docker docs, Bridge driver (undated)](https://docs.docker.com/engine/network/drivers/bridge/)
- Docker 28 "extends the same logic to IPv6" for its FORWARD DROP policy. — [Docker blog (28 Feb 2025)](https://www.docker.com/blog/docker-engine-28-hardening-container-networking-by-default/)
- ICMP: "Docker has had this feature enabled by default since 2020, so any recent version will automatically set the ping_group_range sysctl in the network namespace that's created when you start a container." So unprivileged ICMP echo works even without NET_RAW (search summary quote; article date not captured). — [Datadog Security Labs, Container security fundamentals part 3 (undated)](https://securitylabs.datadoghq.com/articles/container-security-fundamentals-part-3)

#### Capabilities, and tenants changing their own network config
- NET_RAW is on by default ("Use RAW and PACKET sockets"). NET_ADMIN is off by default. — [Docker docs (undated)](https://docs.docker.com/engine/containers/run/)
- Docker refuses sysctls that change the host: "Docker does not support changing sysctls inside of a container that also modify the host system." With `--network=host`, network sysctls "are not allowed." — [Docker CLI reference (undated)](https://docs.docker.com/reference/cli/docker/container/run/)
- Under Sysbox, a root init process gets all capabilities "only within the container's user namespace" (paraphrase); a non-root init "starts with no capabilities." — [Sysbox security.md (undated)](https://github.com/nestybox/sysbox/blob/master/docs/user-guide/security.md)

#### Runtime-specific data paths
- **gVisor:**
  - "gVisor implements its own network stack called netstack." "All aspects of the network stack are handled inside the Sentry."
  - "Data link layer packets are written directly to the virtual device inside the network namespace setup by Docker or Kubernetes." "The IP address and routes configured for the device are transferred inside the sandbox."
  - `--network=host` "decreases the isolation to the host." `--network=none` disables external networking.
  - [gVisor docs, Networking (undated)](https://gvisor.dev/docs/user_guide/networking/)
- **Kata:**
  - "Kata Containers networking transparently connects `veth` interfaces with `TAP` ones using [Traffic Control]."
  - One end of the veth sits in the container namespace, and "the other end of the `veth` pair is added to the host networking namespace."
  - [Kata docs, Networking design (undated)](https://github.com/kata-containers/kata-containers/blob/main/docs/design/architecture/networking.md)
- **Firecracker:** "All egress traffic from a guest is therefore considered untrusted, and should be filtered at the host-level." — [Firecracker design.md (undated)](https://github.com/firecracker-microvm/firecracker/blob/main/docs/design.md)
- **Rootless Docker:**
  - "vEth pairs cannot be created across UserNS boundaries without the privilege." Slirp "translates Ethernet packets to unprivileged socket system calls."
  - Docker "uses slirp4netns by default when slirp4netns is installed," then falls back to VPNKit, pasta or gvisor-tap-vsock.
  - [rootlesscontaine.rs, Outgoing connections (last updated 16 May 2026)](https://rootlesscontaine.rs/how-it-works/netns/outgoing/)
  - Moby issue #43781 reports that firewalld integration breaks rootless Docker, because the bridge lives in a different namespace (search summary). — [moby/moby#43781](https://github.com/moby/moby/issues/43781)

#### Proxy-based allowlisting
- Stripe's Smokescreen (search summary):
  - It denies non-global addresses by default, under a rule named "Deny: Not Global Unicast".
  - `--deny-range` and `--allow-address` add custom rules.
  - CVE-2022-29188 (background) bypassed the deny list using square brackets in plain-HTTP proxying.
  - [Fly.io docs, Smokescreen (undated)](https://fly.io/docs/app-guides/smokescreen/); [stripe/smokescreen](https://github.com/stripe/smokescreen); [GHSA-qwrf-gfpj-qvj6 (2022; background)](https://github.com/advisories/GHSA-qwrf-gfpj-qvj6)
- AWS: SNI filtering alone can be bypassed if an agent resolves a blocked name and connects by IP, so AWS pairs it with DNS firewalling (search summary paraphrase). — [AWS ML blog (undated)](https://aws.amazon.com/blogs/machine-learning/control-which-domains-your-ai-agents-can-access)

#### Persistence across restarts, reloads and upgrades
- **CVE-2025-54410:** reloading firewalld ("firewall-cmd --reload", "systemctl reload firewalld") removed Docker's iptables rules, and "the rules that isolate containers in different bridge networks are not re-created."
  - Affected releases before 28.0.0; fixed in 25.0.13.
  - "Containers that are only connected to --internal networks remain isolated."
  - Rootless mode and Docker Desktop are unaffected.
  - Workaround: restart dockerd after the reload.
  - [NVD CVE-2025-54410 (2025; search summary)](https://nvd.nist.gov/vuln/detail/CVE-2025-54410)
- **CVE-2025-54388:** a firewalld reload made ports published to localhost reachable from remote machines. Tenable records it for "Docker Engine 28.2 < 28.3.3." — [Red Hat Bugzilla 2384954 (2025)](https://bugzilla.redhat.com/show_bug.cgi?id=2384954); [Tenable plugin 243284 (2025)](https://www.tenable.com/plugins/nessus/243284)
- On Fedora/RHEL-style systems, `nftables.service` runs `flush ruleset`, so restarting it "completely flushes the nftables so docker's rules go with it." Suggested fixes: systemd `PartOf=` so Docker restarts too, or flush only your own table. — [netfilter mailing list, "nftables + docker" (date not captured)](https://lore.kernel.org/all/CAOBAZ9COSZ6WcjGoQFNWhUPZsyefd49uWrgiVkeMjnHLsr8yKA@mail.gmail.com/T/); [Arch bug 65220 (date not captured)](https://bugs.archlinux.org/task/65220)

### Inferences
- **Where to enforce.** Rules must live in a namespace the tenant cannot change: the host namespace, or a dedicated router namespace. Docker's NET_ADMIN default (off), gVisor's netstack, and Kata's host-side veth all leave the host-side interface outside tenant control. Under user namespaces (rootless, Sysbox) a tenant may hold NET_ADMIN over its own namespace, so key rules on the input interface *and* source address, and turn on reverse-path filtering, so that address changes or spoofing inside the namespace do not help.
- **nftables semantics.** In nftables an `accept` ends evaluation only within the current base chain, while `drop` is final. So your own `table inet sandbox` with a forward-hook chain that drops anything from tenant interfaces not in `{allowed_ip . port}` holds no matter what Docker's chains accept. Docker's note that overriding *its* drop needs a firewall mark fits this model. This is standard nftables behaviour, not a Docker-documented guarantee, so test it.
- **Two hooks.** Container-to-host traffic (the bridge gateway IP, host services, the host's public IP) goes through the INPUT path, not FORWARD, and `DOCKER-USER` does not see it. Drop tenant-interface traffic on the input hook as well, except for anything deliberately exposed.
- **Simplest robust design for "only these few IPs":**
  - Run tenant containers with `--network none`, so Docker creates no firewall rules for them.
  - Attach your own veth (or tap, for VMs) through an OCI hook or launcher, with a single route to a host-side gateway.
  - In the host namespace, keep one `inet` default-deny table allowing only `(src iface, dst IP, dst port)` tuples, with SNAT to a dedicated egress address.
  - Load it from your own systemd unit that never runs `flush ruleset`.
  - This is E2B's pattern, and it is unaffected by Docker's iptables-to-nftables migration or firewalld reloads.
  - Caveat for gVisor: netstack copies interface addresses and routes at sandbox start, so the plumbing must exist before the sandbox starts (a hook or network plugin). Hot-plugging after start will likely not work (inferred from the gVisor docs).
- **If staying on Docker bridge networks:**
  - Give each tenant its own bridge (or set `enable_icc=false`). Never use `--network host`, macvlan or ipvlan for tenants, since Docker creates no rules for those.
  - Publish no ports, or bind them to an internal address with explicit filtering.
  - Set `--dns` explicitly so the embedded resolver forwards from the container namespace, where your rules apply, not from the host namespace. Plan for Docker 29's nftables backend, which has no DOCKER-USER, before it becomes the default.
- **DNS:**
  - Allow UDP/TCP 53 only to your own resolver IP, and block DoT (853) and DoH, which an IP allowlist already does.
  - Your resolver must not recurse for arbitrary names. A recursive resolver would contact third-party authoritative servers from your datacenter addresses on tenants' behalf, which defeats the goal, and would carry DNS tunnels.
  - Make it authoritative or forward-only for your own service names, or skip DNS and inject `/etc/hosts` entries.
- **IPv6:** use the `inet` family so one ruleset covers both protocols. Drop all IPv6 from tenant interfaces unless needed. Also consider `--sysctl net.ipv6.conf.all.disable_ipv6=1` inside containers, as defence in depth.
- **ICMP:** Docker's `ping_group_range` setting means ICMP echo works without NET_RAW. Drop outbound ICMP except conntrack-related errors, which keep path-MTU discovery working on allowed flows.
- **Local and "metadata-style" addresses:** a pure allowlist of your public service IPs blocks these implicitly: 169.254.0.0/16, fe80::/10, RFC 1918, 100.64.0.0/10, the host's own IPs, BMC/IPMI networks. Keep explicit deny rules ahead of the allowlist anyway, as a guard against mistakes when editing the allowlist.
- **Drop NET_RAW** (`--cap-drop NET_RAW`, or `ALL`). On a shared bridge it allows crafting packets, spoofing, and ARP attacks against neighbours.
- **Rootless Docker** moves container traffic into a userspace helper (slirp4netns or pasta) that makes ordinary sockets in the host namespace. Host FORWARD rules would then not see it, and filtering would have to match the helper's UID or cgroup on OUTPUT. This is unverified and would need testing.
- **Proxy alternative:** an `--internal` network plus a dual-homed egress proxy (Smokescreen, Envoy, Squid) works for HTTP(S) and gives domain-level control. For a fixed IP:port allowlist, layer-3/4 nftables is simpler and covers non-HTTP protocols. Keep both if domain-level control is also wanted.

### Gaps
- Docker's docs do not say whether containers on IPv4-only networks have IPv6 disabled on their interfaces.
- No source confirms whether, after the CVE-2024-29018 fix, non-internal user-defined networks still forward DNS from the host namespace when the host resolver is on loopback. The advisory says only internal networks changed. Treat it as yes, and set `--dns`.
- I found no Docker documentation on INPUT-chain filtering of traffic from containers to the host.
- I did not find whether DOCKER-USER rules survive Docker upgrades and restarts untouched in the iptables backend. The nftables page covers only the jump behaviour.
- No primary source covers egress filtering for rootless (slirp4netns or pasta) traffic.
- I did not verify a Docker 29 nftables-mode example of a user drop chain.
- No official nftables wiki pages were fetched.

## 4. Common failure modes and how operators test and monitor egress enforcement

### Takeaway
The documented bypasses fall into six groups:
- **DNS:** embedded-DNS forwarding from the host namespace (CVE-2024-29018), and DNS left open by CIDR-only policies at Vercel and Modal.
- **Hostname tricks:** domain fronting, ECH, connecting to literal IPs.
- **Firewall state loss:** firewalld or nftables reloads wiping Docker's rules (CVE-2025-54410, CVE-2025-54388).
- **Exposure through published or localhost ports:** direct routing on the same L2 segment before Docker 28.0.
- **Networking modes where Docker writes no rules at all:** host, macvlan, ipvlan.
- **Shared-kernel side doors:** for example, Copy Fail's page cache is shared across tenants' image layers.

Operators test by running a matrix of allowed and denied probes from the sandbox's own identity, checking results against drop logs, testing DNS separately, and re-running after every daemon or firewall change.

### Cited Findings
- **DNS bypass:** dockerd forwards DNS "from the host/root network namespace," which is "bypassing the container network namespace's normal routing semantics entirely." — [GHSA-mq39-4gv4-mvpx (19 Mar 2024)](https://github.com/moby/moby/security/advisories/GHSA-mq39-4gv4-mvpx)
- **Literal IPs and custom resolvers get around SNI rules:** "Code can reach any IP in an allowed range by using a literal IP address or a custom DNS resolver, and this traffic bypasses SNI filtering." Domain fronting: "a client inside the sandbox can send an allowlisted hostname as the SNI while sending a different hostname in the HTTP `Host` header." — [Vercel (16 Sep 2026)](https://vercel.com/docs/sandbox/concepts/firewall)
- **ECH and fronting:** Modal does not support ECH, so ECH connections are matched against the outer public name. Domain fronting can admit domains that are not on the list (paraphrase). — [Modal docs (undated)](https://modal.com/docs/guide/sandbox-networking)
- **Rules lost on reload:** firewalld reloads removed bridge-isolation rules (CVE-2025-54410), and made localhost-published ports reachable remotely (CVE-2025-54388; Docker 28.2 to before 28.3.3). — [NVD (2025)](https://nvd.nist.gov/vuln/detail/CVE-2025-54410); [Tenable (2025)](https://www.tenable.com/plugins/nessus/243284)
  - `nftables.service`'s `flush ruleset` wipes Docker's nftables rules. — [netfilter list](https://lore.kernel.org/all/CAOBAZ9COSZ6WcjGoQFNWhUPZsyefd49uWrgiVkeMjnHLsr8yKA@mail.gmail.com/T/)
- **Published ports:** "Publishing container ports is insecure by default." Before 28.0.0, hosts on the same L2 segment could reach localhost-published ports. — [Docker docs, Port publishing (undated)](https://docs.docker.com/engine/network/port-publishing/)
  - Before 28.0, unpublished container ports were reachable from the LAN when FORWARD was permissive. — [Docker blog (28 Feb 2025)](https://www.docker.com/blog/docker-engine-28-hardening-container-networking-by-default/)
- **UFW and modes with no rules:** Docker bypasses UFW, and creates no rules for host, macvlan or ipvlan networks (paraphrase). — [Docker docs, Packet filtering (undated)](https://docs.docker.com/engine/network/packet-filtering-firewalls/)
  - gVisor's `--network=host` "decreases the isolation to the host." — [gVisor docs (undated)](https://gvisor.dev/docs/user_guide/networking/)
- **Tenant-to-tenant:** within one network, ICC defaults to on (`enable_icc` default `true`). Across networks, containers can reach "published ports via the host addresses." — [Docker bridge docs (undated)](https://docs.docker.com/engine/network/drivers/bridge/); [Docker port publishing docs (undated)](https://docs.docker.com/engine/network/port-publishing/)
- **Shared-kernel side door:** Copy Fail's modified pages "are visible to the host and to every other container that maps the same file, including shared image layers." — [Docker blog (27 May 2026)](https://www.docker.com/blog/mitigating-cve-2026-31431-copy-fail-in-docker-engine)
- **Storage side door:** leftover blocks on dm-thin disks leaked data between tenants on Cloudflare Containers. — [InfoQ (5 Oct 2026)](https://infoq.com/news/2026/10/cloudflare-cross-tenant-exposure)
- **Testing practice** (community and vendor tutorials; no canonical standard found):
  - Keep "an approved egress test matrix," run tests from the actual source identity, and use documentation-only IP ranges and local listeners rather than probing unrelated public systems (paraphrase). — [simplified.guide, firewall egress test (undated)](https://www.simplified.guide/network-security/firewall-egress-test)
  - A CI fixture asserts that "the agent's execution environment may only reach an explicit allowlist of destinations, and nothing else." It logs dropped egress and alerts on drops to destinations outside the allowlist. — [DEV Community, auditing an AI coding agent's egress (2026)](https://dev.to/jaryn_123/audit-an-ai-coding-agents-network-egress-before-it-gets-a-shell-4k69)
  - Cilium and Calico guides probe both an allowed and a denied DNS lookup and confirm the drop in flow logs. They also warn that a full conntrack table can look like a policy failure (Kubernetes context; paraphrase). — [OneUptime, validating egress in Cilium (Mar 2026)](https://oneuptime.com/blog/post/2026-03-14-validate-egress-in-cilium-networking/view)
- **Monitoring:**
  - Modal logs blocked TLS connections to the sandbox's system output (paraphrase). — [Modal docs (undated)](https://modal.com/docs/guide/sandbox-networking)
  - Falco works at the syscall level. Its rule "Detect outbound connections to common miner pool ports" exists, but one Sysdig post says it does not work through a proxy (search summary). — [Falco default rules (undated)](https://falco.org/docs/reference/rules/default-rules/)

### Inferences
- A per-host canary sandbox, using the same runtime and network path as tenants, should attempt each of the following on a schedule and after every Docker, firewalld, nftables, kernel or package change. Any success should page someone.
  - TCP and UDP to public IPv4 and IPv6 addresses outside the allowlist (using IPs you own or documentation ranges).
  - DNS to public resolvers on 53, 853 and 443.
  - ICMP echo.
  - 169.254.0.0/16, RFC 1918 ranges, the bridge gateway and the host's public IP.
  - Other tenants' container IPs and published ports.
  - A raw-socket send.
  - Resolving an outside name through the provided resolver.
- Pair the probes with nftables counters or `log group` on every drop rule, and conntrack flow export. Alert on any accepted flow whose destination is not in the allowlist set: a positive check, not just counting drops.
- Check rule integrity directly: hash `nft list table inet sandbox` and compare it with the expected version after boot and after every restart. Make docker.service depend on the firewall unit, and fail closed if the table is missing, for example by refusing to start tenant containers.
- Allowed endpoints are themselves an exfiltration path, for example an API that fetches URLs for tenants. Network rules cannot stop that; the endpoint itself needs controls at the application layer.

### Gaps
- I found no authoritative, Kubernetes-free egress-verification guide from a major operator. The testing sources are community or vendor tutorials, mostly about Kubernetes.
- I found no published statistics on how often these bypasses occur in practice.

## 5. Resource and abuse controls in Docker (CPU, memory, disk, fork bombs, mining, noisy neighbours)

### Takeaway
Docker containers have no limits by default. The per-container flags map onto cgroup v2 controllers:
- Memory: `memory.max` OOM-kills inside the cgroup.
- CPU: CFS quota and cpuset pinning.
- PIDs: `pids.max` makes fork/clone fail with EAGAIN, which stops fork bombs.
- Disk size: `--storage-opt size`, only on overlay2 over XFS with `pquota`, btrfs, or zfs.
- Block IO: `io.max` delays IO over the limit.

Buffered writeback attribution, network bandwidth and conntrack usage are not covered by these flags. VM runtimes add their own token-bucket rate limiters. Crypto-mining detection usually relies on Falco rules for miner pool ports and stratum URIs. An egress allowlist limited to the operator's own endpoints already blocks mining pools, but CPU-abuse detection is still worth having.

### Cited Findings
- "By default, a container has no resource constraints." — [Docker docs, Resource constraints (undated)](https://docs.docker.com/engine/containers/resource_constraints/)
- OOM behaviour: "The OOM priority on containers isn't adjusted," and "Only disable the OOM killer on containers where you have also set the `-m/--memory` option." — same page.
- CPU:
  - `--cpus` is equivalent to setting `--cpu-period` and `--cpu-quota` (paraphrase). The CFS period "Defaults to 100000 microseconds (100 milliseconds)."
  - `--cpu-shares` "doesn't guarantee or reserve any specific CPU access."
  - `--cpuset-cpus`: "Limit the specific CPUs or cores a container can use."
  - [Docker docs (undated)](https://docs.docker.com/engine/containers/resource_constraints/)
- `--pids-limit`: "Tune container pids limit (set -1 for unlimited)." — [Docker CLI reference (undated)](https://docs.docker.com/reference/cli/docker/container/run/)
- Disk and IO flags:
  - `--storage-opt size`: "This option is only available for the `btrfs`, `overlay2`, `windowsfilter`, and `zfs` storage drivers." "For the `overlay2` storage driver, the size option is only available if the backing filesystem is `xfs`," "mounted with the `pquota` mount option."
  - `--device-read-bps` / `--device-write-bps`: "Limit read rate (bytes per second) from a device," and the matching write limit.
  - `--blkio-weight`: "Block IO (relative weight), between 10 and 1000."
  - Setting ulimits "requires extra privileges not available in the default container."
  - [Docker CLI reference (undated)](https://docs.docker.com/reference/cli/docker/container/run/)
- Kernel cgroup v2 controllers:
  - The PIDs controller exists to "stop any new tasks from being fork()'d or clone()'d after a specified limit is reached." New processes "return -EAGAIN if the creation of a new process would cause a cgroup policy to be violated."
  - `memory.max`: "If a cgroup's memory usage reaches this limit and can't be reduced, the OOM killer is invoked in the cgroup."
  - `memory.high`: "Going over the high limit never invokes the OOM killer and under extreme conditions the limit may be breached."
  - `io.max`: "IOs are delayed if limit is reached. Temporary bursts are allowed."
  - Writeback attribution: "On other filesystems, all writeback IOs are attributed to the root cgroup." When several cgroups write one inode, "a significant portion of IOs are likely to be attributed incorrectly."
  - [Linux kernel docs, Control Group v2 (living document; retrieved 29 Nov 2026)](https://docs.kernel.org/admin-guide/cgroup-v2.html)
- Firecracker: the host should pin each microVM with cpuset and give it "its own dedicated quota of the CPU time via the cpu subsystem." Firecracker applies token-bucket limiters to block and network devices. — [Firecracker design.md (undated)](https://github.com/firecracker-microvm/firecracker/blob/main/docs/design.md)
- E2B holds vCPU threads to their allocation "by a `cpu.max` quota in a threaded `vcpu` child of the sandbox cgroup." — [E2B ARCHITECTURE.md (undated)](https://raw.githubusercontent.com/e2b-dev/infra/main/docs/ARCHITECTURE.md)
- Daytona: "Each sandbox reserves its own vCPU, memory, and disk, enforced as hard limits." Tools like `nproc` and `free` inside the sandbox show host values (paraphrase). — [Daytona docs (© 2026)](https://www.daytona.io/docs/en/isolation)
- Under Sysbox, containers may lower their OOM score. The doc calls this "risky" and says a memory limit reduces the risk (paraphrase). — [Sysbox security.md (undated)](https://github.com/nestybox/sysbox/blob/master/docs/user-guide/security.md)
- Crypto-mining detection (search summary; versions and defaults vary):
  - Falco's built-in rule "Detect outbound connections to common miner pool ports" covers ports such as 3333 and 4444 and known pool domains.
  - Sysdig proposes a rule matching `stratum+tcp` in process command lines.
  - Sysdig warns the port rule fails through a proxy. Default enablement varies by Falco version.
  - [Falco blog, Cryptomining detection (undated)](https://falco.org/blog/falco-detect-cryptomining); [Sysdig, Detecting cryptojacking with Falco (undated)](https://www.sysdig.com/blog/detecting-cryptojacking-with-sysdigs-falco); [Falco default rules (undated)](https://falco.org/docs/reference/rules/default-rules/)
- Firecracker guests have fully separate kernels, and gVisor "does not introduce any additional costs with respect to raw memory accesses," adding "a small, mostly fixed amount of memory overhead." — [gVisor performance guide (undated; background benchmarks)](https://gvisor.dev/docs/architecture_guide/performance/)

### Inferences
- **Baseline per tenant container:**
  - `--memory=X --memory-swap=X` (no swap), `--cpus` (plus `--cpuset-cpus` for paid tiers), `--pids-limit` of a few hundred to a few thousand.
  - `--storage-opt size=` on XFS with `pquota` (or per-tenant XFS project quotas on volumes), `--device-write-bps` / `--device-write-iops`, and `--ulimit nofile`.
  - `--read-only` with a size-limited tmpfs.
  - On the host: net bandwidth shaping (tc on the host-side veth) and per-container conntrack caps (nftables `ct count`), because conntrack-table exhaustion is a noisy-neighbour and DoS vector that Docker flags do not cover.
- **Buffered writes:** `io.max` attribution is unreliable for buffered writes on some filesystems and for shared inodes. Disk-heavy tenants are better kept on separate block devices or volumes, or behind a VM runtime's own block rate limiter (Firecracker).
- **Mining:** an egress allowlist of the operator's own IPs makes stratum pools unreachable, so mining becomes pure CPU burn. Detect it by sustained cgroup CPU saturation (`cpu.stat` throttling counters), known miner binaries and hashes, and Falco syscall rules. Enforce with CPU quotas and per-tenant budgets.
- **Docker 29 and disk quotas:** with Docker 29 the containerd image store is the default for new installs, and `--storage-opt size` is documented for graph drivers. Check that disk quotas still work under the snapshotter you deploy (see Gaps).

### Gaps
- Not verified: whether `--storage-opt size` works with Docker 29's containerd image store (default for new installs).
- I did not research controls for cache, memory-bandwidth or LLC contention (Intel RDT / `resctrl`).
- I found no primary 2024–2026 engineering post from a sandbox provider on detecting crypto-mining abuse; the Falco and Sysdig material is undated.
- Not researched: per-runtime resource accounting under gVisor (Sentry memory charged to the container cgroup) and under Kata (guest memory vs container limits).
- Sites skipped: none was blocked by a login or anti-bot wall. Medium "member-only" posts that appeared in results were not opened, and no mirrors or caches were used.
