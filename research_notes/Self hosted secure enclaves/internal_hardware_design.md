> Public IP addresses quoted from the private xops repository are redacted (2026-11-29) so these notes can sit in the public repository.

# Self-hosted secure enclaves: what URnetwork's own repositories say about its hardware, network, enclave requirements and owner rules

Scope: local files only (xops, server, warp, sidecar, mmm), read 2026-11-29. Paths are absolute; "L" means line number in that file. Vault files were not read: DESIGN.md says vault edits are "a step the owner runs, since no agent reads vault" ([DESIGN.md L21147](/Users/brien/urnetwork/sidecar/DESIGN.md)). Facts about vault come only from what other files quote from it.

## 1. Hardware: which servers URnetwork runs, their CPUs, sites and roles, and whether any can host SEV-SNP or TDX guests

### Takeaway
URnetwork runs one site in Fremont: Skylake-SP Xeon edges (Xeon Gold 6154 and Platinum 8168), two older AMD EPYC hosts (EPYC 7601 and 7352), two Intel Core Ultra 9 285HX proxy hosts, and "snow", a GPU host whose CPU model is never stated, plus off-site hosts whose CPUs are also unrecorded. None of the stated CPUs is in the families the design's own SEV-SNP verifier accepts (EPYC 7003 "Milan", 8004/9004 "Genoa", 8005/9005 "Turin"), and none is a 4th-generation or later Xeon that TDX needs. So on today's hardware a self-hosted enclave would have no hardware TEE at all. The only SEV-SNP machine URnetwork can use today is Cathedral's dedicated EPYC Turin host, which Cathedral runs. The design already plans one SEV-SNP host that URnetwork runs itself, but only for development, CI and staging.

### Cited Findings
**The site and the host classes**
- v0 runs at one site: "v0 runs at one site: RPO 5 min for metadata and 1 h for segments, RTO 4 h, for drive and host failures only" (owner decision 89), and "v0 has one site, one metadata and one storage cluster ... and no off-site copy" (owner decision 94). — [DESIGN.md L219, L224](/Users/brien/urnetwork/sidecar/DESIGN.md)
- That site is Fremont: the hosts are named `by-us-fmt-5-*`. The inventory calls the VPN server "outside the Fremont LAN" and names a "Fremont public endpoint". — [inventory.yml L2-33, L386-389, L685-692](/Users/brien/urnetwork/xops/main/ansible/inventory.yml)
- **Services edges (lb, connect, api and the other service blocks): edge-0, -1, -3, -4 and -7.** The inventory calls them "Skylake-SP hosts whose kernels have CONFIG_CALL_DEPTH_TRACKING=y". — [inventory.yml L5-13](/Users/brien/urnetwork/xops/main/ansible/inventory.yml); also [test_kernel_cmdline.py L14-17](/Users/brien/urnetwork/xops/main/ansible/tests/test_kernel_cmdline.py)
  - edge-0: "96 (2× Xeon Platinum 8168, HT)" logical CPUs, 649/1082 GB RAM free/total. — [CPUOPT2.md L131](/Users/brien/urnetwork/server/CPUOPT2.md)
  - edge-1: "72 (HT)" logical CPUs, 421/812 GB; the CPU model isn't named. — [CPUOPT2.md L132](/Users/brien/urnetwork/server/CPUOPT2.md)
  - edge-3: "72 (2× Xeon Gold 6154, HT)", 708/1082 GB. — [CPUOPT2.md L133](/Users/brien/urnetwork/server/CPUOPT2.md)
  - edge-4: "72 (HT)", 644/1014 GB. — [CPUOPT2.md L134](/Users/brien/urnetwork/server/CPUOPT2.md)
  - edge-7: "A PowerEdge R640 with Xeon Gold 6154 (Skylake-SP), as edge-3 and edge-4", approved by the owner on 2026-11-23. — [inventory.yml L27-33](/Users/brien/urnetwork/xops/main/ansible/inventory.yml); [test_kernel_cmdline.py L94-96](/Users/brien/urnetwork/xops/main/ansible/tests/test_kernel_cmdline.py)
  - "the services-edge 'cores' are hyperthreads, so 72 is 36 physical cores". — [CPUOPT2.md L140-141](/Users/brien/urnetwork/server/CPUOPT2.md)
- **PostgreSQL primary: edge-2.** "a Skylake-SP host (Xeon Platinum 8168)". — [inventory.yml L84-119](/Users/brien/urnetwork/xops/main/ansible/inventory.yml); [test_kernel_cmdline.py L19-21](/Users/brien/urnetwork/xops/main/ansible/tests/test_kernel_cmdline.py)
- **Redis, MinIO and the database archive: edge-5 and edge-6.** "edge-6 (AMD EPYC 7601) and edge-5 (AMD EPYC 7352)". — [inventory.yml L327-332](/Users/brien/urnetwork/xops/main/ansible/inventory.yml)
  - edge-5: "96 (2× EPYC 7352)", 79/270 GB; it runs MinIO and Redis. — [CPUOPT2.md L135](/Users/brien/urnetwork/server/CPUOPT2.md)
  - edge-5 has 251.7 GiB of RAM, 192 GiB of it committed to Redis, and eight 3.5 TB Samsung 883 drives. — [inventory.yml L426-428, L544-545](/Users/brien/urnetwork/xops/main/ansible/inventory.yml)
  - edge-6: "128 (2× EPYC 7601)", 366/507 GB. — [CPUOPT2.md L136](/Users/brien/urnetwork/server/CPUOPT2.md)
  - edge-6 has 8 NUMA nodes and edge-5 has 2; edge-5's cores run at 2.3 GHz. — [test_redis_host_cpu.py L4-9](/Users/brien/urnetwork/xops/main/ansible/tests/test_redis_host_cpu.py)
  - edge-6 holds the ZFS database archive, "two mirrors of 16 TB drives (29 TiB)". — [inventory.yml L188-191](/Users/brien/urnetwork/xops/main/ansible/inventory.yml)
- **Proxy hosts: crisp and fireside.** Each has "24 (Core Ultra 9 285HX)" CPUs and they run the proxy, plus alt until it was removed. — [CPUOPT2.md L137-138](/Users/brien/urnetwork/server/CPUOPT2.md)
  - "24 (8P + 16E, no SMT)": crisp has 125 GiB of RAM and fireside 94 GiB. — [CPUOPT3.md L2838-2839](/Users/brien/urnetwork/server/CPUOPT3.md)
  - "Intel Core Ultra 9 285HX, 24 cores without SMT". — [CPUOPT6.md L1390, L1726](/Users/brien/urnetwork/server/CPUOPT6.md)
  - The inventory calls fireside "the 96 GB host". — [inventory.yml L35-36](/Users/brien/urnetwork/xops/main/ansible/inventory.yml)
- xops holds a three-step setup note for an "MS02 Ultra": disable secure boot, install the r8127 driver, use Ubuntu 24.04. It doesn't say which hosts are MS02 Ultras. — [ms02ultra/README.md L1-5](/Users/brien/urnetwork/xops/ms02ultra/README.md)
- **snow: subtensor nodes, the SN25 validator, the commitment oracle, Monero and Zcash nodes, and vLLM.** — [inventory.yml L569-658](/Users/brien/urnetwork/xops/main/ansible/inventory.yml)
  - "snow: 4TB SSD, 96 GiB ECC RAM, RTX 4000 Pro ..., fast CPU". No CPU model is given. — [host_files/snow/subtensor/vars.yml L2-3](/Users/brien/urnetwork/xops/main/ansible/host_files/snow/subtensor/vars.yml)
  - The GPU is an "RTX PRO 4000 Blackwell (24GB)". — [inventory.yml L610-612](/Users/brien/urnetwork/xops/main/ansible/inventory.yml)
- **Off-site hosts.**
  - planetoid is the "Offsite backup archive ... Ubuntu 26.04". It also runs the settlement watcher and the proxy test runner. — [inventory.yml L660-662, L714-732](/Users/brien/urnetwork/xops/main/ansible/inventory.yml)
  - planetoid has "14 GB RAM, 2.5 TB on USB, remote over VPN". — [CPUOPT3.md L1520](/Users/brien/urnetwork/server/CPUOPT3.md)
  - by-us-west-1-vpn-0 is "The offsite management-VPN server", outside the Fremont LAN. — [inventory.yml L386-393](/Users/brien/urnetwork/xops/main/ansible/inventory.yml)
  - A host named "sille" appears only under host_files, running a competition-metrics publisher, and isn't in the inventory. — /Users/brien/urnetwork/xops/main/ansible/host_files/sille/ (directory listing)
- **Planned storage hosts.** The design adds "4 new hosts at one site (2 PM9A3 1.92 TB NVMe and 16 × 16 TB HDD each)". — [DESIGN.md L2707](/Users/brien/urnetwork/sidecar/DESIGN.md)
  - Their drives are "8 × Samsung PM9A3 1.92 TB M.2 22110 ... 2 per host" (owner decision 138). — [DESIGN.md L268](/Users/brien/urnetwork/sidecar/DESIGN.md)
  - The only host requirements stated are drive slots, "2 x 25 GbE" and "RAM enough that the HDD sets' xl.meta working set stays in the page cache". — [DESIGN.md L21305-21307](/Users/brien/urnetwork/sidecar/DESIGN.md)

**What the design's TEE code accepts**
- The SEV-SNP verifier pins only AMD's Milan, Genoa and Turin roots: "roots: Intel's SGX root, AMD's ARKs (Milan, Genoa, Turin)". — [DESIGN-COMPUTE.md L1008](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- Its firmware floors per family are "0x1F (EPYC 7003), 0x1E (8004/9004), 0x08 (8005/9005)". — [DESIGN-COMPUTE.md L974-975](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- The code matches: "AMD's ARK families (§5.4's Milan, Genoa, Turin): EPYC 7003; 8004 and 9004; 8005 and 9005". — [attest_policy.go L74-77](/Users/brien/urnetwork/sidecar/attest_policy.go); test policy roots in [testdata/attest/policy/policy.json L7-9](/Users/brien/urnetwork/sidecar/testdata/attest/policy/policy.json)
- The design's TDX attack row speaks of "4th-generation Xeon and later". — [DESIGN-COMPUTE.md L368](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- GPU enclaves in the design need NVIDIA confidential computing on H200, B200 or B300 whole machines. The RTX PRO 4000 isn't listed. — [DESIGN-COMPUTE.md L770, L2946](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- The planned self-hosted host: the reference provider includes "an AMD SEV-SNP host URnetwork runs itself, with its own firmware and KVM", for development, CI and staging only. — [DESIGN-COMPUTE.md L2914](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md); glossary [L8364](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- Cathedral's dedicated host, for comparison: "one reserved AMD SEV-SNP machine assigned to URnetwork"; "AMD EPYC Turin, DDR5, debug off". — [Cathedral enclave integration.md L26](</Users/brien/urnetwork/sidecar/design/reports/Cathedral enclave integration.md>)

### Inferences
- **No current URnetwork host can run SEV-SNP guests that the design would verify.** By AMD's model numbering (general knowledge, the same rule the brief used), EPYC 7601 is first-generation "Naples" (7001 series) and EPYC 7352 is second-generation "Rome" (7002 series). Both fall outside the Milan, Genoa and Turin families that the verifier's roots and firmware floors allow (DESIGN-COMPUTE L974-975, L1008; attest_policy.go L74-77).
- **No current host supports TDX.** The Xeon Gold 6154 and Platinum 8168 are Skylake-SP, which the inventory itself says, and that predates the "4th-generation Xeon and later" the design names. The Core Ultra 9 285HX is a client part, and TDX is a Xeon feature (general knowledge).
- **A self-hosted enclave service needs new servers:** at least one EPYC 7003-or-later host, or a 4th-generation-or-later Xeon with TDX enabled. The design's reference-host plan (DESIGN-COMPUTE L2914, L4312) already assumes one such SEV-SNP host. Its generation is never specified, but the verifier forces Milan or later.
- **Every generation the verifier accepts already has a published physical attack in the design's own table.** "TEE.fail ... steals keys from SEV-SNP VMs on Zen 4 and 5", and "Battering RAM (2025), DDR4 ... replays SEV-SNP launch measurements" (DESIGN-COMPUTE L368-370). Milan uses DDR4 (general knowledge). Whoever holds the machine can mount these attacks. If URnetwork self-hosts, that holder is URnetwork.
- The edges have 0.8-1.1 TB of RAM each and plenty of cores, but that doesn't matter without CPU TEE support. They are also URnetwork's busiest hosts: 72-85% busy in October 2026 (CPUOPT2 L131-134).
- snow already runs Docker GPU workloads, which shows URnetwork can operate them. But nothing records whether its CPU or GPU can run confidential VMs (see Gaps).

### Gaps
- CPU models are not recorded for edge-1 (only "Skylake-SP" and "72 (HT)"), snow ("fast CPU"), planetoid, vpn-0, sille, or the four planned storage hosts. edge-4's model is implied only by the inventory's wording "as edge-3 and edge-4".
- Nothing records firmware or BIOS settings (SME or SEV enablement) for any host, or the RAM of edge-2 and edge-7.
- Nothing local says whether the RTX PRO 4000 Blackwell supports NVIDIA confidential computing.
- No hardware purchase notes for a SEV-SNP or TDX host were found in xops, and xops has no SEV-SNP, TDX or SGX mentions at all.
- xops/router-config holds configs named by-se-sth-6-2, by-us-fmt-6-2 and by-us-fmt-7-2. Whether they are live sites wasn't established.
- Where snow sits isn't stated beyond "a shared management network reachable from every host" ([inventory.yml L597-601](/Users/brien/urnetwork/xops/main/ansible/inventory.yml)).

## 2. Network: the public addresses and endpoints clients connect to, and how URnetwork's own traffic reaches the internet

### Takeaway
Clients reach URnetwork through the services edges' public lb interfaces at Fremont, all on Hurricane Electric (HE) address blocks. Since 2026-11-20, connect fronts those interfaces itself (`lb_alt`): it owns TCP 80 and 443, UDP 443 and 4053, and UDP 53. WhoDis and, under owner decision 808, the new `dnsedge` answer on UDP 53 and 4053 and TCP 53. Other names (api, evs, gkm, sockets, dns, compute) are TLS-terminated by connect and forwarded to their blocks. URnetwork's own outbound traffic leaves each host from its own public address through the HE gateway's default route, and edge routers only proxy-ARP and route. The "exit network" (`auto` egress) is something else: URnetwork's provider network, which carries a sidecar's internet traffic out through providers.

### Cited Findings
- "lb: 4 hosts, 10 interfaces, plus transparent ones on fireside and crisp". — [DESIGN.md L21119](/Users/brien/urnetwork/sidecar/DESIGN.md)
- "There are 10 lb interfaces on the four services hosts: edge-0 ×3, edge-1 ×3, edge-3 ×2, edge-4 ×2". "The ten interfaces have ten public IPv4 addresses and eight public IPv6 addresses." — [LBALT.md L61, L64](/Users/brien/urnetwork/server/LBALT.md)
- `lb_alt` has been in production since 2026-11-20: first a canary on edge-1's `eno3`, then every other non-transparent lb interface. The `alt.*` names moved to the edges, and alt was removed. — [LBALT.md L3](/Users/brien/urnetwork/server/LBALT.md)
- What connect owns with `lb_alt`: "Connect blocks own the public ports. These are TCP 80 and 443, UDP 443 and 4053, and UDP 53 (aliased to 4053)". "Connect serves H1 websocket on TCP 443, h3 on UDP 443, and whodis on UDP 4053 and 53 itself." "Every other fronted name is forwarded. Connect terminates TLS ... then forwards plaintext HTTP/1.1 over TCP to that service's blocks". — [LBALT.md L35-37](/Users/brien/urnetwork/server/LBALT.md)
- How clients dial: a client "presents the connect or api SNI, never an alt name, and dials UDP 443 for h3, then UDP 53 and 4053 for whodis". — [LBALT.md L166](/Users/brien/urnetwork/server/LBALT.md)
- The `alt.*` names now resolve to the edge interfaces. — [LBALT.md L40](/Users/brien/urnetwork/server/LBALT.md)
- **dns on the edges (W9 and the dns edges).** "TCP 53 joins `LbAltPublicPortTable` ... UDP 53 and 4053 stay the whodis socket's ..., whose decoder hands `dnsedge` the zone's queries" (owner decision 808). — [DESIGN.md L21189](/Users/brien/urnetwork/sidecar/DESIGN.md)
  - `dnsedge` runs "in connect-alt, connect's lb_alt front, which owns the public ports of every non-transparent lb interface ... on edge-0, 1, 3 and 4 since 2026-11-20". — [DESIGN.md L21194](/Users/brien/urnetwork/sidecar/DESIGN.md)
  - "ns1, the primary, and ns2, the secondary, are two of those interfaces' addresses, on different hosts and on different gateways' Hurricane Electric (HE) blocks"; each host runs its own signer. — [DESIGN.md L21194](/Users/brien/urnetwork/sidecar/DESIGN.md)
- **Service names behind the lb:** `api.bringyour.com`, `evs.bringyour.com`, `gkm.bringyour.com`, `sockets.bringyour.com`, `dns.bringyour.com`; and "`compute.bringyour.com` routes to the `compute` block". — [DESIGN.md L21131-21135, L21196](/Users/brien/urnetwork/sidecar/DESIGN.md)
- **edge-7's public side:** its lb interfaces "sit behind by-us-fmt-5-a, gateway-3's gateway edge router". — [inventory.yml L28-31](/Users/brien/urnetwork/xops/main/ansible/inventory.yml)
- **Public addresses in the hosts' netplan.** These are public addresses, quoted here from the private xops repo.
  - edge-3: [IPv4 redacted] and .85/27, default route via [IPv4 redacted]. — [edge-3 netplan L11-14, L25-28](/Users/brien/urnetwork/xops/main/ansible/host_files/by-us-fmt-5-edge-3/netplan/0-by.yaml)
  - edge-4: [IPv4 redacted] and .83/27, via [IPv4 redacted]. — [edge-4 netplan L25-28, L39-42](/Users/brien/urnetwork/xops/main/ansible/host_files/by-us-fmt-5-edge-4/netplan/0-by.yaml)
  - edge-7: [IPv4 redacted] and .196/27, via [IPv4 redacted]. — [edge-7 netplan L20-23, L35-38](/Users/brien/urnetwork/xops/main/ansible/host_files/by-us-fmt-5-edge-7/netplan/0-by.yaml)
  - fireside: [IPv4 redacted], via [IPv4 redacted]. — [fireside netplan L27-30](/Users/brien/urnetwork/xops/main/ansible/host_files/fireside/netplan/0-by.yaml)
  - crisp: [IPv4 redacted], via [IPv4 redacted]. — [crisp netplan L26-29](/Users/brien/urnetwork/xops/main/ansible/host_files/crisp/netplan/0-by.yaml)
  - edge-5's former public lb interface, [IPv4 redacted], is retired. — [edge-5 netplan L12-19](/Users/brien/urnetwork/xops/main/ansible/host_files/by-us-fmt-5-edge-5/netplan/0-by.yaml); [inventory.yml L528-534](/Users/brien/urnetwork/xops/main/ansible/inventory.yml)
  - Each proxy host held "31.2-31.6k connections to edge-0's [IPv4 redacted]:443". — [inventory.yml L42-44](/Users/brien/urnetwork/xops/main/ansible/inventory.yml)
  - [IPv4 redacted] is "the Fremont public endpoint", with SSH forwards on ports 8022 and 8023 for bulk backups. — [inventory.yml L685-692](/Users/brien/urnetwork/xops/main/ansible/inventory.yml)
- **Routing.** "The edge hosts hold their public addresses themselves (netplan under main/ansible/host_files), so an edge router only proxy-arps and routes them". The routers (edge routers by-us-fmt-5-2 to 5-9, LAN router 5-1) are generated from vault's services.yml, and public DNS comes from `warpctl dns sync main`. — [router-setup.md L1-12](/Users/brien/urnetwork/xops/router-setup.md)
  - Older hand-setup scan notes, "kept for reference", list the public blocks [IPv4 redacted] and [IPv4 redacted] and the IPv6 blocks [IPv6 redacted] and [IPv6 redacted]. — [router-setup.md L11-12, L88-106](/Users/brien/urnetwork/xops/router-setup.md)
- **How the lb's own replies leave:** "Each lb binds its interface docker network's bridge address, and the public address is DNATed to it. Replies leave through the interface's route table, picked by `ip rule from <interface docker subnet>`". — [LBALT.md L62](/Users/brien/urnetwork/server/LBALT.md)
- **Outbound mail:** smtpedge sends "outbound 25 from its hosts' shared lb addresses by fwmark". — [DESIGN.md L21139](/Users/brien/urnetwork/sidecar/DESIGN.md)
- **No dedicated addresses for Team:** "URnetwork's own infrastructure for Team is one site in v0, with no off-site copy and no dedicated addresses (owner decisions 89 and 94)". — [mmm/outbound/PLAN.md L525](/Users/brien/urnetwork/mmm/outbound/PLAN.md)
- **The exit network as enclaves see it:** under `auto`, an enclave's default egress goes to "URnetwork's network, the connect client's destination". — [DESIGN-COMPUTE.md L3032](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
  - "URnetwork's providers carry a non-network source's traffic only to ports from 1024 up, less a few abused ones such as BitTorrent's, and below 1024 only to 80, 443, 853, the secure mail ports (465, 587 under STARTTLS, 993, 995), DNS over UDP and 123, 500 and 4500 (connect/ip_security_cfaa.go)". — [DESIGN-COMPUTE.md L3037](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)

### Inferences
- "URnetwork's public IPs for the client connections" means the edges' lb interface addresses: 10 IPv4 and 8 IPv6 on edge-0, 1, 3 and 4 (LBALT L61, L64), plus edge-7's (inventory L28-31, netplan) if it now carries lb interfaces. Every endpoint an enclave's sidecar needs (connect, api, evs, gkm, sockets, dns, compute) is served from those addresses, by connect directly or by connect forwarding.
- A URnetwork-hosted enclave rack at Fremont would sit on the same site and HE blocks as these endpoints. Its connections to them could stay on the LAN, so outer packets reaching "our public IPs" need not cross the internet at all.
- The servers' own outbound traffic exits from their HE public addresses. Under `direct` egress, a self-hosted enclave's traffic would therefore come from URnetwork's own server addresses.

### Gaps
- vault/main/services.yml was not read, so the exact interface-to-address mapping, ns1 and ns2's addresses, edge-7's lb interfaces, and the gateways' HE blocks (services.yml:82-104, cited at DESIGN.md L21194) are unverified.
- The edge-0, edge-1 and edge-2 netplan files hold no inline public addresses.
- No file read describes NAT, an egress proxy, or traffic shaping for the servers' own outbound traffic beyond default routes and smtpedge's fwmark.
- connect/ip_security_cfaa.go was not read; its port policy is taken from DESIGN-COMPUTE L3037.
- This notes file sits inside the public sidecar repo and quotes public IP addresses from the private xops repo. Review before committing.

## 3. The design's requirements for an "encrypted enclave", and how a URnetwork-hosted, Docker-based enclave service would fit or conflict

### Takeaway
DESIGN-COMPUTE §11 defines an enclave as one single-tenant TEE VM per incarnation (SEV-SNP or TDX), booting URnetwork's measured `ur-enclave` image or an equivalent binding. Its keys are made inside the VM and released only after a device of the person's network verifies attestation (IC-3), and "no key, console, command or agent channel the provider offers its customer, the broker included, reaches into a running guest" (EPC-1). Inside the VM, agents run in a systemd-nspawn container, not Docker. A Docker service on URnetwork's current hardware would meet almost none of this. Even on new SEV-SNP hardware, a container-per-enclave layout is the alternative §11.14 rejects, and `docker exec` is the command channel EPC-1 forbids. The one shape the design accepts is a KVM host running one SEV-SNP VM per enclave. The design already plans that host, the reference provider's "SEV-SNP host URnetwork runs itself", and judges that it "meets EPC-1 to EPC-6 but not EPC-7". The owner, though, restricts users to Bittensor providers.

### Cited Findings
**What an enclave is**
- "An enclave is a TEE Debian VM with full tools, booting a bootstrapped `ur`" (R-ENC-2). Its routes and default egress are "set by `ur`, never the provider's network" (R-ENC-4). — [DESIGN-COMPUTE.md L2877, L2879](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- R-ENC-6: "No key or credential reaches it before a verifying device of its network ... has verified its TEE and that it booted URnetwork's bootstrap untouched". — [DESIGN-COMPUTE.md L2881](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- R-ENC-10: "Enclaves run only on the Bittensor providers CO-28 chose, each after its gate; the reference provider serves development, CI and staging, never a user". — [DESIGN-COMPUTE.md L2885](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)

**The platform contract, EPC-1 to EPC-9** — [DESIGN-COMPUTE.md L2894-2902](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- **EPC-1, measured payload.** There are four forms: URnetwork's image measured at launch; the provider's image checking URnetwork's bootstrap against SEV-SNP `HOST_DATA` or TDX `MRCONFIGID`; a runtime register (TDX `RTMR3` or an SVSM vTPM PCR); or setup over SSH. In every form, "no key, console, command or agent channel the provider offers its customer, the broker included, reaches into a running guest: the provider offers none, or the image starts nothing that answers one, no login on any console (serial, virtual or vsock) among them". (L2894)
- **EPC-2, guest attestation.** "the guest asks for its own quote or report, with 64 bytes of report data it chooses, at any time (Linux `configfs-tsm`, `/dev/tdx_guest` or `/dev/sev-guest`)". (L2895)
- **EPC-3, root.** Root, or `CAP_NET_ADMIN` with `/dev/net/tun`. (L2896)
- **EPC-4, outbound.** "outbound TCP and UDP to the internet; inbound not needed". (L2897)
- **EPC-5, lifecycle.** An API to create, read status and delete, billed per second or per minute. (L2898)
- **EPC-6, single tenant.** "no other customer's workload in the VM". (L2899)
- **EPC-7, gamma** (as E5), and **EPC-8, terms** (as E6). (L2900-2901)
- **EPC-9, kernel.** Upstream kernel security fixes within 14 days, so "no incarnation outlives a known kernel hole by more than about six weeks". (L2902)

**Provider status and the reference provider**
- No provider meets the contract today. Hippius is closest. — [DESIGN-COMPUTE.md L2906-2914](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- Until one passes, the stack is built and tested against a two-part reference provider: Google Cloud's TDX Confidential VMs (C3), and "an AMD SEV-SNP host URnetwork runs itself, with its own firmware and KVM, since Google's SEV-SNP VMs (N2D) measure only Google's firmware at launch". — [DESIGN-COMPUTE.md L2914](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- "The reference provider meets EPC-1 to EPC-6 but not EPC-7, so it serves development, CI and staging only, never a user (CO-21)". — [DESIGN-COMPUTE.md L2914](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- D-ENC-2: "the reference provider serves development, CI and staging only, the production policy and catalog listing none of its profiles or shapes". — [DESIGN-COMPUTE.md L3124](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)

**Keys, provisioning and the broker**
- An incarnation's identity key, ClientKey, X-Wing ReaderKey and SSH host key are "generated inside the VM at boot and bound in its evidence ...; they never leave it". — [DESIGN-COMPUTE.md L2924](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- **Provisioning steps 1-9:** the device builds bundle B, the broker creates the VM, the device sends a nonce and verifies the quote against the policy, then seals the auth key to the VM's one-use provisioning key P. — [DESIGN-COMPUTE.md L2972-3011](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- **Setup over SSH (EPC-1's fourth form):** the provider's image "takes nothing from the host"; its attested channel installs the device's one-use SSH key and the enclave id once; and "its SSH server binds into a report ... the keys installed, the enclave id and its own session's exchange hash". The payload then "stops the provider's SSH server and every provider agent that takes commands (a firewall does not reach a vsock or serial channel)". — [DESIGN-COMPUTE.md L3018](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- "The broker carries B's hash, the nonce, the evidence and the sealed bundle, and learns nothing it could use ... What remains is §2.6's physical attack on the machine: an incarnation is as safe as its machine." — [DESIGN-COMPUTE.md L3020](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- IC-3: "An enclave gets keys and credentials only sealed to a key bound in evidence a device of its network verified, the bootstrap's binding included (EPC-1)". — [DESIGN-COMPUTE.md L316](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- IC-8: "An enclave's default egress is set by `ur` and enforced inside the enclave, failing closed; leaving through the provider's network takes an outward action." — [DESIGN-COMPUTE.md L321](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- IC-13: "The broker logs no request body, envelope byte or SSH byte". — [DESIGN-COMPUTE.md L326](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- IC-14 confines the SSH server to the overlay. — [DESIGN-COMPUTE.md L327](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- **Key custody:** an incarnation's keys can be misused by "the VM's software; its machine's holder by a physical attack (2.6)". — [DESIGN-COMPUTE.md L343-345](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)

**What runs inside**
- The agents' container is "a systemd-nspawn Debian with its own user namespace (its root an unprivileged uid outside), PID, mount and network namespaces, its veth routed through `ur tun`". — [DESIGN-COMPUTE.md L3055](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- "The container is the boundary"; the daemon holding the keys sits outside it. — [DESIGN-COMPUTE.md L3060](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- "One socket is mounted in, the container socket"; "Nothing in the container can mint evidence: `/dev/tdx_guest`, `/dev/sev-guest`, configfs-tsm and any vTPM are absent from it". — [DESIGN-COMPUTE.md L3062](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)

**Rejected layouts (§11.14)** — [DESIGN-COMPUTE.md L3111-3118](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- "Accept a provider's image and unmeasured start-up data": "a miner rewrites the bootstrap and reads every key delivered; the TEE then protects nothing from the party it is for". Rejected under EPC-1. (L3111)
- Keys made on the owner's device for every incarnation. Rejected. (L3112)
- "A container per enclave on a shared confidential VM | cheaper | other tenants in the VM (EPC-6) | rejected". (L3114)
- gVisor (`runsc`) for the agents' container: evaluated in M14 and adopted only if `apt`, builds and the network tools pass (D-ENC-13). (L3115)
- An agents' enclave admitted as an untagged device of its sponsor. Rejected. (L3118)

**What a TEE does not protect (§2.6)** — [DESIGN-COMPUTE.md L364-377](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- "A miner holds the machine". The attack table lists TEE.fail (under $1,000, a passive DDR5 interposer), DDRop (about $159) and Battering RAM (about $50, DDR4). None of them is "Seen by attestation".
- "Production confidential-AI systems answer with custody (Apple, Google and Meta run their own data centers ...)".
- The design's answer is labels, A2 custody, revocation, and bounding what a broken machine exposes.

**Threat rows (§2.7)**
- URnetwork's broker, breached or compelled: it may point the device "at a TEE it controls". — [DESIGN-COMPUTE.md L383](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- A miner without physical attack is stopped by "TDX or SEV-SNP; nonces; EPC-1 for enclaves". — [DESIGN-COMPUTE.md L388](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- A miner with physical attack: "forges evidence; reads memory". — [DESIGN-COMPUTE.md L389](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- A breach of an agents' enclave exposes "everything its sponsor's devices hold". — [DESIGN-COMPUTE.md L390](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- A breached broker against an enclave "aims a new incarnation ... at a machine whose holder can attack it physically". — [DESIGN-COMPUTE.md L391](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)

**Disclosures and labels**
- The disclosures add "what the TEE does not protect (2.6); what the AP label means, the provider itself trusted ... and that an enclave's `direct` egress leaves from the miner's address". URnetwork's servers "never receive prompts, outputs, tool calls, enclave files or enclave keys in plaintext". — [DESIGN-COMPUTE.md L425](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- The enclave disclosure template says: "<provider> itself: <inside> sit inside the boundary and could read all of it". — [DESIGN-COMPUTE.md L554-562](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- It also says: "The machine's holder, a miner you do not know, by a physical attack on its memory that no check detects". — [DESIGN-COMPUTE.md L563-566](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- And under Private: "URnetwork's servers never see them or its commands". — [DESIGN-COMPUTE.md L592-593](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- Labels: A1 ("the provider company is outside too"); A2 (custody registry, "physical attacks needing a data center's cooperation"); AP ("the provider company is inside, trusted as a cloud is"). "Enclaves take A1 where a provider offers it and AP otherwise." — [DESIGN-COMPUTE.md L780-782, L793](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)

**The indexer enclave and the directive's test** — [DESIGN-COMPUTE.md L3081](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- The indexer enclave "meets the directive's test, which turns on who holds the keys and the plaintext, not on whose account pays for the machine"; "nothing URnetwork runs holds a key, a login or a console into it".
- "What remains is the provider company at AP and the machine's holder by a physical attack (§2.6)".
- The indexer must run "on a machine the broker did not choose". — [DESIGN-COMPUTE.md L3078](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)

**The build estimate (§19.4) and gates**
- M14, enclaves: 18.25-25.25 engineer-months. That includes "the platform: image, measurement pipeline, orchestrator, provisioning, egress, the agents' container, scratch and charges 6-8; the CPU verifier 1-1.5; the SSH client and server 2-2.5; the enclave Harness, attach and its management mode 2.5-3"; "... the self-hosted SEV-SNP reference host and §14.10's operations 1-1.5"; and "one provider's adapter 1-1.5". — [DESIGN-COMPUTE.md L4312](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- The whole compute build is now about 84 to 115 engineer-months. — [DESIGN-COMPUTE.md L4316](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- Track E is "3 engineers, one who has shipped on TEEs". — [DESIGN-COMPUTE.md L4326](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- Enclaves reach users "about 3 to 5 months after the commitment, the platform ready by then". — [DESIGN-COMPUTE.md L4335](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- Compute operations take "about one person's full time from M12 and one and a half from M14". — [DESIGN-COMPUTE.md L3621](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- An external audit of enclave provisioning gates "any user's enclave". — [DESIGN-COMPUTE.md L4272](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- M14 builds "the enclave adapters (the reference provider's, its self-hosted SEV-SNP host included, Hippius' and Cathedral's)". — [DESIGN-COMPUTE.md L4261](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- Q-CPHASE-3: the platform is built "on hosts URnetwork controls". — [DESIGN-COMPUTE.md L4441](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- §18 tests "on the self-hosted SEV-SNP reference" that "an SSH key or other boot input the host adds [is] refused by the image's init or shown in its measurement", and that "a production device refus[es] its evidence (CO-21)". — [DESIGN-COMPUTE.md L4230](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)

**The Cathedral evaluation, a close analogue to "containers on a dedicated SEV-SNP host"** — [Cathedral enclave integration.md L10](</Users/brien/urnetwork/sidecar/design/reports/Cathedral enclave integration.md>)
- "each enclave would be a container ('room') inside the one SEV-SNP guest VM that every room on the host shares. No room can get a report of its own. And the same API that creates rooms runs commands in them".
- "That fails EPC-1 and EPC-2, which are what IC-3 rests on, and it runs into the owner directive's last line".

### Inferences
- **On today's hardware**, a Docker enclave service would have no TEE (section 1). It would amount to a URnetwork-run sandbox where host root, or `docker exec`, reads everything an agents' enclave holds, which since CO-43 is everything the sponsor's devices hold. It fails EPC-1 and EPC-2, IC-3 and the disclosure's promise that "URnetwork's servers never see them or its commands" (L592-593).
- **On new SEV-SNP or TDX hardware**, putting Docker containers directly on the host, or many containers in one confidential VM, is the layout §11.14 rejects (L3114) and EPC-6 forbids. Docker's `exec` and the host's daemon are the command channel EPC-1 forbids; Cathedral failed on exactly this (report L10, L31).
- **A compliant self-hosted shape would be the design's reference host promoted to production:** a KVM host with URnetwork's own firmware, one SEV-SNP VM per incarnation booting `ur-enclave`, measured at launch, with `HOST_DATA` bound. Docker could at most wrap the orchestrator outside the guests. Inside a guest the design uses nspawn, not Docker (section 5).
- **EPC-1 to EPC-6 aren't the obstacle; the trust model is.** The design says a URnetwork-run SEV-SNP host already meets EPC-1 to EPC-6 (L2914), and EPC-7 and EPC-8 are about Bittensor gamma and third-party terms. The obstacle is §2.6 combined with the directive: with URnetwork holding the machine, URnetwork becomes "the machine's holder" able to mount the <$1,000 attacks no attestation sees (L368-370, L343). It is also the "provider company" that the AP label puts inside the boundary (L782).
- Neither A1 nor A2 would protect users from URnetwork itself. A2's custody registry defends against third parties, and the custodian would be URnetwork. The directive's test, "who holds the keys and the plaintext" (L3081), would hinge on URnetwork not attacking its own hardware: a promise, not a technical barrier.
- The disclosure template's line "<provider> itself: <inside> sit inside the boundary and could read all of it" (L562) would have to read "URnetwork", contradicting D-TRUST-4's "URnetwork's servers never receive plaintext content or keys" (section 4).
- **Effort:** the self-hosted SEV-SNP host is already counted in M14, within a 1-1.5 engineer-month line (L4312). Making it user-facing would add production operations: firmware and TCB updates, EPC-9's 14-day kernel cadence, capacity, and §14.10-style rotas. It would also need the M14 platform (6-8 engineer-months) and the external provisioning audit, all of which the plan needs anyway.

### Gaps
- No design text evaluates a URnetwork-run enclave service for users as an alternative. The closest are §4.8's declined "URnetwork's own inference on Lium confidential pods" ([DESIGN-COMPUTE.md L889](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)) and Q-PROV-1's option (c) ([L912](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)).
- Kata confidential containers appear only as a provider's stack, KubeTEE (SN90), "not chosen (CO-28)" ([DESIGN-COMPUTE.md L804](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)). No design text assesses a VM-per-container runtime as URnetwork's own.
- The hardware generation, location and network placement of the planned self-hosted SEV-SNP reference host are never specified.

## 4. The owner's rules: the directive, decisions on enclaves and operator-run TEEs, and the Cathedral exception

### Takeaway
The owner's verbatim directive does not say "even inside a TEE". The design and its reports add that reading: Appendix H says "No URnetwork-run component sees plaintext content, even in a TEE", and §21.4 says "A relay URnetwork ran inside a TEE would still be one". DESIGN.md's statements say it directly: D-TRUST-4 ("URnetwork's servers never receive plaintext content or keys, in any mode") and I-2. On enclaves, the owner ruled "we will only user bittensor providers for the enclave" (CO-21; owner decision 753) and locked in Hippius, Lium and Cathedral (CO-28). On 27 November 2026 the owner then made an explicit, disclosed exception for Cathedral: enclaves as containers in one shared SEV-SNP VM, with a command channel. The decision says outright that "no URnetwork-run component sees plaintext" "does not hold for Cathedral enclaves". So the record shows the directive can be excepted by explicit owner decision with disclosure. No decision covers URnetwork running enclaves for users on its own hardware.

### Cited Findings
**The directive, verbatim**
- "The owner's words, 2026-11-03": **"End to end encryption is a must. The storage, tls edge, mail must only see encrypted bytes and some small header values like sni and spam headers."** — [DESIGN.md L9-11](/Users/brien/urnetwork/sidecar/DESIGN.md); the same words at [CONVENTIONS.md L5-7](/Users/brien/urnetwork/sidecar/design/source/CONVENTIONS.md)
- DESIGN.md's restatement: "A server component that would see plaintext content is a design error and is never offered as an option." — [DESIGN.md L19](/Users/brien/urnetwork/sidecar/DESIGN.md)
- CONVENTIONS.md's restatement: "Any server component that would see plaintext content is a design error. Do not raise it as an option." — [CONVENTIONS.md L25](/Users/brien/urnetwork/sidecar/design/source/CONVENTIONS.md)
- D-TRUST-4: "URnetwork's servers never receive plaintext content or keys, in any mode, except `rpt.bringyour.com`'s report and role-mail listener ... and the support conversation". — [DESIGN.md L1300](/Users/brien/urnetwork/sidecar/DESIGN.md)
- I-2: "Client content and keys reach servers only as ciphertext, in every mode", with the same two exceptions. — [DESIGN.md L2462](/Users/brien/urnetwork/sidecar/DESIGN.md)
- §2.8's compute bullet: a TEE provider's software outside its TEE, "and its miner by breaking the TEE, could" read. Each enclave "carries a disclosure of what is private and what could be exposed". — [DESIGN.md L1330](/Users/brien/urnetwork/sidecar/DESIGN.md)

**Where "even in a TEE" appears: in the design's text, not the owner's words**
- "No URnetwork-run component sees plaintext content, even in a TEE; servers see only ciphertext and small headers", sourced to "the directive; DESIGN I-2" and changed only for support (CO-46). — [DESIGN-COMPUTE.md L8669 (Appendix H)](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- "A relay URnetwork ran inside a TEE would still be one" (one = a design error), for web search. — [DESIGN-COMPUTE.md L4815](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- The Team launch report's copy guidance: "No URnetwork server ever sees your plaintext, not even inside a TEE". It calls this "Stricter than Tinfoil, NEAR AI, Privatemode and Confident Security, which all decrypt in enclaves they run", and advises "Keep 'URnetwork server,' never 'no server'". — [Team launch competitive landscape.md L51, L153](</Users/brien/urnetwork/sidecar/design/reports/Team launch competitive landscape.md>)

**Owner statements on enclaves** — [DESIGN-COMPUTE.md L35-73](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- CO-5 (L35): "compute enclaves that start with a bootstrapped version of sidecar, including an ip address ... The secure enclave will be a debian linux, with full tools".
- CO-7 (L37): "The secure enclave will have its networking fully managed by the sidecar/ur cli, including the default egress."
- CO-10 (L40): "people pay us fiat for compute balance, and we pay the providers in gamma."
- CO-21 (L51): "we will only user bittensor providers for the enclave" [sic]. It settles Q-ENC-5.
- CO-28 (L58): "I want to lock in hippius, lium, and cathedral as the enclave providers". Also at [DECISIONS.md L5050-5051](/Users/brien/urnetwork/sidecar/design/source/owner/DECISIONS.md).
- CO-32 (L62): "Any provider that does not accept gamma at launch will be dropped from launch."
- CO-33 (L63): "Each search, inference, and enclave needs to have an honest disclosure about what is private and what could be exposed."
- CO-43 (L73): "The sidecar running in the enclave should have full access like any other sidecar". Once told what that exposes: "correct this is what we want for the initial version".

**DESIGN.md owner decisions**
- 737: TEE Debian enclaves. — [DESIGN.md L867](/Users/brien/urnetwork/sidecar/DESIGN.md)
- 739: networking managed by `ur`. — [DESIGN.md L869](/Users/brien/urnetwork/sidecar/DESIGN.md)
- 753: "Enclaves use Bittensor providers only (CO-21)." — [DESIGN.md L883](/Users/brien/urnetwork/sidecar/DESIGN.md)
- 760: Hippius, Lium and Cathedral locked in. — [DESIGN.md L890](/Users/brien/urnetwork/sidecar/DESIGN.md)
- 775: "an agents' enclave is one of its sponsor's devices". — [DESIGN.md L905](/Users/brien/urnetwork/sidecar/DESIGN.md)
- 12: "no hosted or TEE receiver", amended by 752 so the network's indexer enclave may receive mail. — [DESIGN.md L142](/Users/brien/urnetwork/sidecar/DESIGN.md)
- 48: "Self-hosting comes at the later assured stage ...; no self-hosted bundle in v0" (self-hosting by customers). — [DESIGN.md L178](/Users/brien/urnetwork/sidecar/DESIGN.md)

**Related answers in DESIGN-COMPUTE.md**
- Q-ENC-5 asked whether the indexer enclave may run on a cloud's confidential VMs (the reference provider). The answer is "(a), as the owner decided (CO-21): enclaves run only on Bittensor providers". — [DESIGN-COMPUTE.md L3168](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- Non-Bittensor confidential inference (Tinfoil, Privatemode, NEAR AI, Phala) is "out of scope" because "CO-1 names Bittensor providers". — [DESIGN-COMPUTE.md L892](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- Accepted residual risks: "The provider inside the boundary, at AP" (Hippius, Lium or Cathedral), and "A physical attack on the machine | a miner, or anyone with the server in hand". — [DESIGN-COMPUTE.md L8677-8678 (Appendix I)](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)

**The Cathedral exception: "What the owner decided", 27 Nov 2026** — [Cathedral enclave integration.md L388-415](</Users/brien/urnetwork/sidecar/design/reports/Cathedral enclave integration.md>)
- Q-CATH-1: "Ship the screens, gated (Recommended)". The owner then overrode it the same day, answering Q-OB-35: "Enclaves are not gated. We have two providers at merge. Just reword to what we have." (L390, L395)
- The evaluation's own conditions were "one network per guest, attestation that each enclave requests itself, and no command channel into a running enclave". (L397)
- Q-CATH-2, "As offered today": "containers inside one shared SEV-SNP VM on URnetwork's dedicated host, with no attestation per enclave"; "The API holding URnetwork's account key, and Cathedral's broker, can run commands inside a running enclave." (L398-400)
- "The owner directive's 'no URnetwork-run component sees plaintext' therefore does not hold for Cathedral enclaves. This is the owner's exception, and every place a person chooses or uses a Cathedral enclave has to disclose it: the create sheet, the enclave's label, the Bot page, the trust page and the disclosure texts". (L401)
- Q-CATH-9, "Allow it, with the disclosure": the mail indexer may run on Cathedral, and "URnetwork's account key and Cathedral can read the mail it indexes, password-reset mail included". (L404)
- Q-CATH-5: "USD key at launch, gamma later". CO-32 gets a dated exception. (L405)
- Q-CATH-4: "Public terms for now". (L407)
- Q-CATH-3, 7, 8 and 10-13: "Accept them all (Recommended)". Q-CATH-3 is recorded as "networks share one VM, as offered". Q-CATH-8: "no TEE assurance label while commands can run inside an enclave. The badge reads 'Cathedral: URnetwork and Cathedral can run commands inside'". (L408-411)
- Q-CATH-3's recommendation had been "(a). Each agents' enclave holds its sponsor's whole vault (CO-43) ... §11.14 rejected this layout for the same reason." (L357)

**Outbound and Services decisions that restate the rule**
- Q-SVC-1: "no URnetwork-run component may see plaintext, so our people can't do the work inside a team's network". — [mmm/outbound/PLAN.md L495](/Users/brien/urnetwork/mmm/outbound/PLAN.md)
- Q-SVC-5: staff or partners inside a customer's network, "Recommended: never". — [mmm/outbound/PLAN.md L523](/Users/brien/urnetwork/mmm/outbound/PLAN.md)
- Q-SVC-7: self-hosted or air-gapped installs, "neither for now". — [mmm/outbound/PLAN.md L527](/Users/brien/urnetwork/mmm/outbound/PLAN.md)

### Inferences
- **A user-facing enclave service on URnetwork's own hardware breaks two standing owner rules:** CO-21 and owner decision 753 (Bittensor only), and CO-10 and CO-32 (providers paid in gamma). The design's own reference host is fenced to development, CI and staging by D-ENC-2 and by code (section 5). It would need a new owner decision.
- **The Cathedral record shows the path:** an explicit exception, recorded verbatim, with the change disclosed in every surface a person uses: the create sheet, label, Bot page, trust page and disclosure texts (report L401).
- **A self-hosted service would sit awkwardly with the directive's wording and with D-TRUST-4.** Even with a measured, single-tenant SEV-SNP VM per enclave and no command channel, the component would be "URnetwork-run". URnetwork would be both the provider company (AP) and the physical holder (§2.6). The trust page's claim "No URnetwork server ever sees your plaintext, not even inside a TEE" (Team report L153) would no longer hold for those enclaves.
- If the owner made such an exception, a disclosure in the spirit of Q-CATH-8 would apply, naming URnetwork as able to read by physical access and, if any exec channel existed, by command.
- **The Cathedral exception may make self-hosting look comparatively stronger.** A measured URnetwork-run VM per enclave, without Cathedral's exec channel, would meet more of EPC-1, EPC-2 and EPC-6 than Cathedral as offered. But it moves the readable party from Cathedral plus URnetwork's account key to URnetwork alone, and that is the party the directive exists to exclude. This weighing is not in any local document.

### Gaps
- No owner statement or decision addresses URnetwork operating enclaves or TEEs for users on its own hardware, or "operator-run" TEEs as such, beyond the reference provider's dev/CI/staging role (D-ENC-2, CO-21) and §2.6's note that others "run their own data centers".
- **The Cathedral record is internally inconsistent on Q-CATH-3.** Q-CATH-3's recommended answer was (a), one network per guest (report L357). The decisions log says "Accept them all (Recommended)" and then "networks share one VM, as offered" (L408-409). Owner clarification is needed.
- The "CO-50 onward" records for these decisions (report L415) have not been folded into DESIGN-COMPUTE.md, where CO-49 is the last statement (L79).

## 5. Existing pieces a self-hosted enclave service could reuse

### Takeaway
The repo already has the in-guest pieces: the agents' and edit containers (systemd-nspawn, with gVisor `runsc` only as an evaluation runtime) and their container socket. It also has the compute broker's reference-provider adapter shell, which code-refuses production, the vendored google/go-sev-guest and go-tdx-guest libraries, and the Harness code. The SEV-SNP verifier, image pipeline, provisioning, orchestrator and SSH server are not built. On the operations side, warp deploys Docker blocks with host networking, forbids Docker-socket mounts, and grants `CAP_NET_ADMIN` only to the proxy. Ansible playbooks already run Docker GPU inference (vLLM on snow), and the edges already host connect-alt, WhoDis and `dnsedge` on the client-facing addresses.

### Cited Findings
**In-guest container code**
- The agents' container header: "agents get root for everything Debian offers inside a container of their own, while the incarnation's keys, the daemon, the Harness and the enclave's routes and firewall stay in namespaces the container cannot enter". The agents' root is "an overlay on the image's read-only root"; it has its own user, PID, mount, IPC, UTS and network namespaces, "one socket bound in, the container socket", and "no TEE interface". — [enclave_container.go L1-40](/Users/brien/urnetwork/sidecar/enclave_container.go)
- Runtimes: "nspawn: the design's", and "runsc: gVisor's, over an OCI bundle ... for D-ENC-13's evaluation alone: adopted only once apt, builds and the network tools pass under it". — [enclave_container_runtime.go L3-14](/Users/brien/urnetwork/sidecar/enclave_container_runtime.go)
- Plans with GPU devices are refused under runsc ("M15's GPUs run under nspawn"). — [enclave_container_runtime.go L198](/Users/brien/urnetwork/sidecar/enclave_container_runtime.go)
- A `Runtime = "docker"` setting is one of the cases the settings test expects to be refused. — [enclave_container_test.go L196](/Users/brien/urnetwork/sidecar/enclave_container_test.go)
- The container socket: "the one socket bound into the agents' container, served by the daemon outside it". Callers are bound "by SO_PEERCRED", and "every call is a tainted run's". — [enclave_container_socket.go L3-22](/Users/brien/urnetwork/sidecar/enclave_container_socket.go)
- Enclave settings exist as a compute-leg struct. — [enclave_settings.go L1-12](/Users/brien/urnetwork/sidecar/enclave_settings.go)

**Compute broker and attestation**
- The reference provider adapter: "Google Cloud's confidential VMs with Intel TDX and an AMD SEV-SNP host URnetwork runs, for development, CI and staging alone ... an engine whose settings would enable it in production refuses to start". Its VM side (CreateVm, VmEvidence, VmStatus, DeleteVm) is registered from ENC's own file, and it refuses construction outside development, CI and staging. — [computeservice/reference_provider.go L1-11, L26-33, L63-67](/Users/brien/urnetwork/sidecar/computeservice/reference_provider.go)
- The verifier is to be "`attest_*.go` in the sidecar root ... built on google/go-tdx-guest and google/go-sev-guest (Apache-2.0, vendored and pinned)". — [DESIGN-COMPUTE.md L959](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- Vendored copies exist under /Users/brien/urnetwork/sidecar/third_party/ (go-sev-guest, go-tdx-guest, pig). The `attest_*` files present cover policy, tickets, release and gate, not quote verification (directory listing).
- What is built: "M14's platform isn't built (the repo has the agents' and edit containers and their socket; no SEV-SNP verifier, image pipeline, provisioning, orchestrator or SSH server yet)". — [Cathedral enclave integration.md L16](</Users/brien/urnetwork/sidecar/design/reports/Cathedral enclave integration.md>)

**Harness**
- harness_*.go files exist in the sidecar root (directory listing). In an enclave, the Harness runs "outside the agents' container, in the daemon's namespaces". — [DESIGN-COMPUTE.md L3054, L3062](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- Own devices answer attach as remote harnesses (CO-48). — [DESIGN-COMPUTE.md L78](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)

**Edges: dns and WhoDis**
- `dnsedge` runs in connect-alt on every edge, with WhoDis keeping UDP 53 and 4053. — [DESIGN.md L21189, L21194](/Users/brien/urnetwork/sidecar/DESIGN.md)
- The proxy hosts' reserved-port list still describes "4053 alt's whodis, which DNAT forwards from public UDP 4053 and 53". Alt was removed on 2026-11-20 (LBALT L3), so that comment is stale. — [inventory.yml L51](/Users/brien/urnetwork/xops/main/ansible/inventory.yml)

**warp and xops**
- A service is "`server/cli/<svc>` plus a block in `vault/<env>/services.yml`'s top `versions[]`". — [DESIGN.md L21118](/Users/brien/urnetwork/sidecar/DESIGN.md)
- New blocks run as user 65532 with mounted `secret_files`. — [DESIGN.md L21144](/Users/brien/urnetwork/sidecar/DESIGN.md)
- Fragments are applied by `warpctl services apply-fragment`, "a step the owner runs". — [DESIGN.md L21147](/Users/brien/urnetwork/sidecar/DESIGN.md)
- warp's container isolation: "Docker API socket mounts are forbidden", and a service other than "proxy" "cannot request CAP_NET_ADMIN". — [warp/warpctl/run.go L172-190](/Users/brien/urnetwork/warp/warpctl/run.go)
- The loader enforces "only proxy may request it". — [warp/services/load.go L179](/Users/brien/urnetwork/warp/services/load.go)
- smtpedge's `cap_net_admin` was planned as a widening of those allowlists. — [DESIGN.md L21148](/Users/brien/urnetwork/sidecar/DESIGN.md)
- Containers use host networking with per-interface DNAT. — [LBALT.md L62](/Users/brien/urnetwork/server/LBALT.md)
- **Docker GPU precedent:** "GPU inference for the coding agents. vLLM serves a pinned Qwen3.8-27B NVFP4 checkpoint on snow's RTX PRO 4000 Blackwell (24GB) ... behind the shared nginx gateway on the management tunnel and LAN addresses". — [inventory.yml L610-616](/Users/brien/urnetwork/xops/main/ansible/inventory.yml)
  - Each project "runs the digest-pinned `vllm/vllm-openai:v0.30.0` image"; the playbook "registers the `nvidia` runtime with docker". — [host_files/snow/vllm/README.md L3-12, L43-48](/Users/brien/urnetwork/xops/main/ansible/host_files/snow/vllm/README.md); [playbook-vllm.yml L1-12](/Users/brien/urnetwork/xops/main/ansible/playbook-vllm.yml)
- A local gVisor fork exists at /Users/brien/urnetwork/gvisor (origin github.com/urnetwork/gvisor; README: a Go-sources-only "synthetic branch"; it contains `runsc`). Its use isn't documented in the files read.

### Inferences
- **Reusable as is for a self-hosted VM-per-enclave service:** the in-guest pieces (nspawn containers, the container socket, the Harness, the `ur tun` and firewall design), the reference-provider adapter interface (CreateVm, VmEvidence, VmStatus, DeleteVm), and the planned verifier on go-sev-guest. A self-hosted production provider would be a new adapter, or the reference side unfenced, behind the same interface.
- **warp's model, Docker blocks with no device passthrough or privileged mode found and CAP_NET_ADMIN only for the proxy, doesn't fit a KVM or SEV-SNP hypervisor role** (/dev/kvm, /dev/sev). Enclave hosts would more likely be Ansible-managed hosts, like snow's vLLM, than warp blocks. Only the orchestrator (`computeservice`) is a warp block in the design (DESIGN.md L21175).
- The design picked nspawn over Docker for the agents' container, and the settings test refuses "docker". A Docker-based enclave service therefore departs from the code's chosen runtime, not only from the VM-per-enclave rule.

### Gaps
- No file says whether warp can pass through devices such as /dev/kvm or /dev/sev, or run privileged containers. Only `--cap-add=CAP_NET_ADMIN` handling was found.
- The ENC side of the reference provider, `computeservice/provider_enclave_reference.go` (ENC-M14-20 for TDX, ENC-M14-21 for SEV-SNP), doesn't exist yet.
- The purpose of the local gvisor fork wasn't established.

## 6. The egress question: "only our public IPs for the client connections", the egress modes, and Team's separation from the exit network

### Takeaway
The design already implements "the enclave may only egress to our public IPs" at the VM's host interface, in every mode except `direct`: "outbound only the daemon's own marked transport (connect, api, evs, the broker)". So the requirement isn't a new mode; it's the fail-closed rule IC-8 enforces. What decides an enclave's internet traffic is the inner mode carried over connect:
- `auto` (the default): out through URnetwork's provider network, where sites see an exit's address and the provider port policy applies;
- `exits`: out through the network's own exit;
- `none`: no internet.

"Allowlist" is Cathedral's provider-side mode (1 to 32 IPv4 hosts), not one of the design's. For Team, the default `auto` would send enclave agents' traffic through the member exit network that the Team campaign must keep "visibly separate". A Team-safe self-hosted enclave would need its network's policy to set `exits` or `none` for `tag:enclave`.

### Cited Findings
**The design's egress modes** — [DESIGN-COMPUTE.md L3032-3040](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- "Default egress | on, to the egress destination of the enclave's mode: `auto` (URnetwork's network, the connect client's destination), `exits` (an exit of the network, a tag's or a named one) or `none` (no internet)". The mode is set by `ur enclave egress`, an `egress_change` action. (L3032)
- "Default at create | the network's mode for `tag:enclave` if a policy sets one; else `auto`". (L3033)
- "Off (`direct`) | default egress off sends traffic out the provider's own network, from the miner's address, its connection metadata visible to the miner: allowed only by `enclave_egress_direct` (§16.3), an outward action each time, recorded". (L3034)
- "The host's interface | the enclave's init installs nftables rules: no inbound on the host interface but replies; outbound only the daemon's own marked transport (connect, api, evs, the broker) and, under `direct` alone, everything else; so a process cannot route around the tun". (L3035)
- "SMTP | outbound TCP 25 refused in every mode". (L3036)
- Under `auto`, agents "cannot reach SSH's port 22 or another low port outward". (L3037)
- Inbound "only over the overlay, by policy". (L3038)
- Traffic through URnetwork counts toward the transfer balance, and `direct` traffic is billed as `enclave_host_egress`. (L3040)
- D-ENC-3: "Default egress on, mode `auto` unless the network's policy for `tag:enclave` says otherwise; `direct` only by an outward action. Why: CO-7; the miner sees `direct` traffic." — [DESIGN-COMPUTE.md L3126](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- Q-ENC-2: `auto` "keeps destinations from the miner and attributes traffic to URnetwork's network; a network that writes a policy sets `exits` or `none` for `tag:enclave`". — [DESIGN-COMPUTE.md L3162](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- DESIGN.md: enclaves default to "`auto`, `exits` or `none`", with `direct` off by default. — [DESIGN.md L19507](/Users/brien/urnetwork/sidecar/DESIGN.md)
- The CLI form is `ur bridge egress auto|<exit>|tag:<t>|none`. — [DESIGN.md L19545](/Users/brien/urnetwork/sidecar/DESIGN.md)
- "A subject's default route goes to an approved exit, or nowhere". — [DESIGN.md L19369](/Users/brien/urnetwork/sidecar/DESIGN.md)

**What the disclosure tells people**
- "Agents you run in it act as root on the internet through its egress: the sites they reach see what they send, and the exit that carries it sees where it goes and anything not encrypted". — [DESIGN-COMPUTE.md L569-570](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- "By default its traffic leaves through URnetwork's network, so sites see an exit's address, not the machine's". — [DESIGN-COMPUTE.md L599-600](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)
- "under direct egress ... where it goes and anything not encrypted" is visible to the machine's holder. — [DESIGN-COMPUTE.md L586-587](/Users/brien/urnetwork/sidecar/DESIGN-COMPUTE.md)

**Cathedral's provider-side modes**
- "the other modes are `deny_all` (default) and `allowlist` (1 to 32 IPv4 hosts)", beside `internet`, which has "UDP open; IPv6 is not available". — [Cathedral enclave integration.md L36](</Users/brien/urnetwork/sidecar/design/reports/Cathedral enclave integration.md>)
- The report's proposal uses `network: internet` with `ur tun` owning routes and §11.8's fail-closed rules in the room's namespace: "The default stays `auto`, through URnetwork. `direct` leaves from the host's single address, which every enclave on it shares". — [Cathedral enclave integration.md L185](</Users/brien/urnetwork/sidecar/design/reports/Cathedral enclave integration.md>)
- Cathedral's attestation "says nothing about the egress policy". — [Cathedral enclave integration.md L33](</Users/brien/urnetwork/sidecar/design/reports/Cathedral enclave integration.md>)

**Team's separation from the exit network** — [mmm/outbound/PLAN.md](/Users/brien/urnetwork/mmm/outbound/PLAN.md)
- The Team pitch requires "visible separation from the VPN's exit network". (L44)
- Q-OB-1, decided 2026-11-26, "Fix all, then send": "The Team campaign waits for checkable claims on the site, a plain statement in the skill and on the site of how Team relates to the exit network, and the published trust page." (L289-290)
- Q-OB-24, decided 2026-11-27, "No: the trust page carries it": "Team stays URnetwork on ur.io whatever wave 1 shows. If the signal fires, the trust page's statement of what's kept apart from the exit network is rewritten and tested again in wave 2." (L357-358)
- "The exit network breaks trust. More than 1 in 4 distrust the claim because of it." (L76)
- Q-SVC-6: "The member exit network spans many countries but must stay visibly separate from Team (Q-OB-1). The design lets a team's traffic leave only through exits it runs." Decided: "'Global' means the team's own machines and servers, wherever they are, with exits from servers the team runs ... and the exit network stays out of Team's offer." (L525-526)

**The client endpoints an enclave's daemon would dial**
- Connect owns TCP 80 and 443, UDP 443 and 4053, and UDP 53 on each lb interface. — [LBALT.md L35](/Users/brien/urnetwork/server/LBALT.md)
- There are 10 IPv4 and 8 IPv6 public addresses. — [LBALT.md L64](/Users/brien/urnetwork/server/LBALT.md)
- api, evs, gkm, sockets, dns and compute are served behind the same lb. — [DESIGN.md L21131-21135, L21196](/Users/brien/urnetwork/sidecar/DESIGN.md)

### Inferences
- **Mapping the requirement.** "The enclave may only egress to our public IPs for the client connections" is the design's host-interface rule in `auto`, `exits` and `none` (L3035): outer packets go only to connect, api, evs and the broker, all on the lb interfaces. In Cathedral's terms it would be `allowlist` with about 10-12 IPv4 hosts. That fits under its 32-host cap, but it is IPv4-only and Cathedral's attestation doesn't cover it.
- `direct` is the only mode that breaks the requirement, and it already needs an outward action each time.
- **What the enclave's internet traffic would look like:**
  - On the wire from the enclave host: only connect sessions (H1 websocket on TCP 443, or QUIC on UDP 443), plus API and EVS HTTPS to URnetwork's addresses. For a Fremont-hosted enclave these could stay inside the site.
  - Under `auto`: agents' web traffic exits from community provider devices. Sites see an exit's address, not URnetwork's or the machine's (L599-600). Low ports, SSH's 22 included, are blocked by the providers' port policy (L3037). Outbound 25 is always refused (L3036).
  - Under `exits`: it exits from a machine the network runs, such as a Team's own server.
  - Under `none`: no internet. `apt`, `git` remotes and package fetches would fail unless reached over the overlay.
- **Team conflict.** Because the default is `auto` (L3033, D-ENC-3), a Team member's enclave would, unless the Team's policy sets `exits` or `none` for `tag:enclave`, send its agents' traffic through the member exit network. That conflicts with "visibly separate" (Q-OB-1, Q-SVC-6) and with the trust page's statement of what's kept apart from the exit network (Q-OB-24).
  - A self-hosted Team offer would likely need `exits` (the team's own servers) or `none` as the Team default for `tag:enclave`, and a statement that URnetwork-hosted enclaves never use the exit network.
  - No local document sets that default.
- **`direct` on a self-hosted machine would leave from URnetwork's own HE server addresses** (section 2). Agents' root traffic would then share reputation with smtpedge and the edges, and §11.17's risk "Agents in enclaves misused for abuse | provider complaints, URnetwork's network reputation" (DESIGN-COMPUTE L3199) would land on URnetwork's own blocks.
- The "machine's holder" who sees `direct` metadata (L586-587) would be URnetwork itself, which conflicts with "private from us".

### Gaps
- No DESIGN.md or DESIGN-COMPUTE.md rule found sets a Team network's default egress, or its `tag:enclave` mode, to `exits`. Q-SVC-6's "The design lets a team's traffic leave only through exits it runs" isn't traced to a specific design line here.
- Whether sidecar-to-platform P2P (connect-2, "same-network P2P, off by default", [DESIGN.md L1436](/Users/brien/urnetwork/sidecar/DESIGN.md)) or exits' traffic ever needs destinations outside URnetwork's lb addresses wasn't checked. If so, a pure "our public IPs only" allowlist could break those paths.
- No local document quantifies the bandwidth or exit capacity that enclave `auto` traffic would add to the provider network.
