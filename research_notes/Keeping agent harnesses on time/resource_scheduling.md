# Resource-aware scheduling across a person's hosts (builds, tests, sub-agents, local inference)

Research notes for the sidecar harness design, gathered 2026-12-06. In each "Cited Findings" section, findings are split into **measured figures**, **documented mechanisms and defaults**, and **advice from the sources**. Inferences are mine. "PDF p." means the page of the linked PDF file. Docs with no date on the page are marked "fetched 2026-12-06". Some findings came only from a search-result summary because the page refused automated fetches (Phoronix, OpenBenchmarking, econstor). Those are flagged.

## 1. Build systems and CI: how do they admit and place work by resources, and what utilization and speedups do they report?

### Takeaway
Build tools admit work against a per-action resource request and a host budget. Bazel sets a CPU and MB request per action and per test size, Pants sizes its pools by per-child memory, Ninja uses pools and make uses jobserver tokens. The newest designs pack work by CPU and memory profiles *measured* in earlier runs and start the critical path first: Nx Cloud's dynamic task packing, and Bazel's experimental CPU- and memory-load scheduling. Most reported speedups come from vendors or the tools' own authors: Buck2 2× faster than Buck1, Bazel persistent workers 2–4× for Java, OpenHands 32× parallel evaluation, and an Nx example that cuts machine-minutes from 31 to 18. I found no independent measurements of build utilization.

### Cited Findings

#### Measured figures (author or vendor measurements)
- **Bazel persistent workers.** "For Java, builds can be 2–4 times faster, sometimes more for incremental compilation. Compiling Bazel is about 2.5 times as fast with workers."
  - On "a 6-core hyper-threaded Intel Xeon 3.5 GHz Linux workstation with 64 GB of RAM", two workers gave the fastest clean build, "though at only 14% improvement compared to one worker."
  - Incremental Java recompiles were 3× faster (average of 20 builds), and "a factor 6" faster when a commonly used constant changed.
  - The measurements are undated.
  - [Bazel docs, Persistent Workers (fetched 2026-12-06)](https://bazel.build/remote/persistent)
- **Bazel dynamic execution** (races a local and a remote run of the same action). "When only Javac is run with dynamic execution, only about half of the started workers end up losing the race after starting their work." In a profile with 8 Javac workers, many workers were delayed by "a non-worker mnemonic taking enough resources to delay the workers" — [Bazel docs, Dynamic Execution](https://bazel.build/remote/dynamic)
- **Buck2.** "In our internal tests at Meta, we observed that Buck2 completed builds 2x as fast as Buck1." Meta runs "millions of builds per day" on it — [Meta Engineering blog, 2023-04-06](https://engineering.fb.com/2023/04/06/open-source/buck2-open-source-large-scale-build-system/)
- **Gradle reference project.** The parallel build took 7 s. Running two slow tasks earlier and in parallel cut it "from 8 seconds to 5 seconds" — [Gradle User Manual, Improve the Performance of Gradle Builds (Gradle 9.x docs, fetched 2026-12-06)](https://docs.gradle.org/current/userguide/performance.html)
- **Nx Cloud, illustrative vendor example** (from figure captions; not an independent measurement):
  - Fixed CI jobs (one unit-test VM, three e2e shards, one build VM) ran "21 tasks in 10 minutes and 31 machine-minutes. One shard runs two long e2e tests back to back while the other VMs finish early."
  - Dynamic task packing ran the same 21 tasks on three workers, "finishing in 6 minutes on 18 machine-minutes."
  - "With packing, tasks fit by their recorded CPU use, and the same tasks need 3 workers instead of 4."
  - Claimed: "about 50% fewer machine-minutes than remote caching alone" in most workspaces.
  - [Nx docs, Distribute task execution (workers), 2026](https://nx.dev/docs/features/ci-features/distribute-task-execution.md)
- **OpenHands evaluation.**
  - "Fixing a single example from SWE-bench Lite can take 10 minutes", so 300 instances "can take two full days".
  - Running "in 32x parallel" in a cloud runtime cut a Lite evaluation "from several days to several hours".
  - [OpenHands blog, 2024-10-04](https://openhands.dev/blog/evaluation-of-llms-as-coding-agents-on-swe-bench-at-30x-speed)

#### Documented mechanisms and defaults

**Bazel** (current docs at bazel.build, fetched 2026-12-06)
- **`--local_resources`** sets "the number of resources available to Bazel" — for example, "memory=HOST_RAM*.5 to use half the available RAM". "Bazel will limit concurrently running actions based on the available resources and the resources required. Tests can declare the amount of resources they need by using a tag of the resources:<resource name>:<amount> format" — [Bazel command-line reference](https://bazel.build/reference/command-line-reference)
- **`--jobs`** defaults to "auto", which "calculates a reasonable default based on host resources". Values run 1–5000, and "Values above 2500 may cause memory issues." `--local_test_jobs` also defaults to auto; 0 means local resources limit tests instead — same page.
- **Per-action requests.** `ctx.actions.run(resource_set=...)` takes a dict, or a callback given the OS name and the number of inputs. Defaults: "cpu" 1, "memory" 250 MB, "local_test" 1 — [Bazel actions API](https://bazel.build/rules/lib/builtins/actions)
- **Test size sets the assumed peak resources:**

  | Size | RAM | CPU | Default timeout |
  |---|---|---|---|
  | small | 20 MB | 1 | 1 min |
  | medium (default) | 100 MB | 1 | 5 min |
  | large | 300 MB | 1 | 15 min |
  | enormous | 800 MB | 1 | 60 min |

  When run locally, "Bazel tries to respect --local_{ram,cpu}_resources and not overwhelm the local machine by running lots of heavy tests at the same time" — [Bazel common definitions](https://bazel.build/reference/be/common-definitions)
- **Test CPU reservations.** Tests get at least one core. The tag `cpu:n` reserves n cores, and "each individual shard will reserve the number of CPU cores specified" — [Bazel test encyclopedia](https://bazel.build/reference/test-encyclopedia). `--default_test_resources` overrides the defaults per size, for example `memory=HOST_RAM*.1,...` — command-line reference.
- **Scheduling by measured load (experimental).**
  - `--experimental_cpu_load_scheduling` (default false): "Enables the experimental local execution scheduling based on CPU load, not estimation of actions one by one. Experimental scheduling have showed the large benefit on a large local builds on a powerful machines with the large number of cores. Recommended to use with --local_resources=cpu=HOST_CPUS."
  - `--experimental_memory_load_scheduling` does the same for memory load.
  - No numbers are published — command-line reference.
- **Memory enforcement.**
  - `--experimental_sandbox_memory_limit_mb` and `--experimental_sandbox_limits` cap each Linux sandbox through cgroups v1 or v2.
  - `--experimental_sandbox_enforce_resources_regexp` turns declared requests into limits: "a test that declares cpu:3 and resources:memory:10, will run with at most 3 cpus and 10 megabytes of memory."
  - Workers: `--experimental_worker_memory_limit_mb` kills a worker over its limit. `--experimental_total_worker_memory_limit_mb` kills idle workers when the total is over. `--experimental_shrink_worker_pool` shrinks the pool "if worker memory pressure is high."
  - Command-line reference.
- **Profiling.** `--experimental_collect_pressure_stall_indicators` makes the profiler collect Linux PSI. `--experimental_collect_resource_estimation` collects "CPU and memory usage estimation for local actions" — command-line reference.
- **Dynamic execution controls.**
  - "each locally executed action locks some amount of CPU and memory resources."
  - `--experimental_dynamic_local_load_factor` (0–1) schedules fewer local actions when many are waiting, because "with a good remote system, local execution does not help much when many actions are being run, and the local CPU is better spent managing remote actions."
  - `--dynamic_local_execution_delay` delays the local branch once the build has had remote cache hits.
  - [Bazel Dynamic Execution](https://bazel.build/remote/dynamic)
- **Worker instances.** The default is 4 persistent worker instances per mnemonic (`--worker_max_instances`) — [Persistent Workers](https://bazel.build/remote/persistent)

**Buck2**
- "Buck2 is remote execution first - local execution is considered a special case of remote execution" — [Buck2 docs, Why Buck2 (fetched 2026-12-06)](https://buck2.build/docs/about/why/)
- "Hybrid execution allows Buck2 to race local and remote execution" — Buck2 architecture docs, seen only in a search summary; the page returned 404 when fetched.

**Pants** ([Global options, stable docs, fetched 2026-12-06](https://www.pantsbuild.org/stable/reference/global-options))
- `process_execution_local_parallelism` defaults to the number of cores; `process_execution_remote_parallelism` defaults to 128.
- `process_total_child_memory_usage` (default None) "participates in precomputing the pool size of child processes" (JVM pools). If unset, Pants spawns "2 * --process-execution-local-parallelism pooled processes".
- `process_per_child_memory_usage` defaults to 512 MiB.
- The docs warn: "A high value would result in a high number of child processes spawned, potentially overconsuming your resources and triggering the OS' OOM killer."
- `Process.concurrency_available` lets a process declare how many cores it could use; the engine passes the granted count in as `{pants_concurrency}`. This comes from community sources only, not official docs: [Pants Slack thread](https://chat.pantsbuild.org/t/13264412/regarding-pants-concurrent-what-does-the-following-from-the-) and [a PR mirror](https://github-users.yhajoa.workers.dev/pantsbuild/pants/pull/21960/files).

**Gradle**
- `org.gradle.workers.max` defaults to "the number of CPU processors". `org.gradle.parallel` defaults to false.
- `org.gradle.priority=(low,normal)` "Specifies the scheduling priority for the Gradle daemon and all processes launched by it"; the default is normal.
- [Gradle Build Environment docs](https://docs.gradle.org/current/userguide/build_environment.html)
- For tests, `maxParallelForks` defaults to 1 and `forkEvery` to 0 — [Gradle, Testing in Java & JVM projects](https://docs.gradle.org/current/userguide/java_testing.html)

**Nx Cloud dynamic task packing** ([Nx docs](https://nx.dev/docs/features/ci-features/distribute-task-execution.md))
- "Task order and the critical path come from the task graph, so long chains start first."
- "Each task's duration and its CPU and memory profile come from previous runs."
- "Each worker gets new work whenever it has room for it, instead of a batch fixed at the start of the run."
- "a task that fits on CPU but not in memory waits"; "There's no `--parallel` value to tune."
- Other CI providers "schedule jobs rather than tasks ... can't see the task graph or how much CPU and memory each task uses."
- The Atomizer splits an e2e target into one task per test file — [Nx docs, Split e2e tasks](https://nx.dev/docs/features/ci-features/split-e2e-tasks) (from a search summary).

**CI test splitting**
- **CircleCI.** The `parallelism` key starts N identical executors. `circleci tests run ... --split-by=timings` places split points "based on historic timing data"; tests can also be split by name or size — [CircleCI docs, Test splitting and parallelism (updated about Nov 2026)](https://circleci.com/docs/guides/optimize/parallelism-faster-jobs/)
- **Playwright.** `--shard=x/y` splits the suite. With `fullyParallel: true`, shards are balanced by individual test; otherwise by file — [Playwright docs, Sharding](https://playwright.dev/docs/test-sharding)
- **pytest-xdist.**
  - `-n auto` uses "as many processes as your computer has physical CPU cores"; `-n logical` uses logical cores.
  - `--dist load` "Sends pending tests to any worker that is available"; `loadscope` and `loadfile` keep groups of tests together.
  - [pytest-xdist docs](https://pytest-xdist.readthedocs.io/en/stable/distribution.html)

**Low-level concurrency caps**
- **GNU make.**
  - `-l 2.5` "will not let make start more than one job if the load average is above 2.5" — [GNU make manual, Parallel](https://www.gnu.org/software/make/manual/html_node/Parallel.html)
  - The jobserver caps "the total number of parallel jobs even across recursive invocations" and across cooperating tools. Its pipe or FIFO "will be pre-loaded with one single-character token for each available job", and "every command make starts has one implicit job slot reserved for it" — [Job Slots](https://www.gnu.org/software/make/manual/html_node/Job-Slots.html), [POSIX Jobserver](https://www.gnu.org/software/make/manual/html_node/POSIX-Jobserver.html)
- **Ninja** (v1.13.1, Jul 2025).
  - It runs in parallel "based by default on the number of CPUs".
  - Pools "allocate one or more rules or edges a finite number of concurrent jobs ... to restrict a particular expensive rule (like link steps for huge executables)."
  - Since 1.13, Ninja follows the GNU make jobserver client protocol (`--jobserver-auth=fifo:PATH`).
  - [Ninja manual](https://ninja-build.org/manual.html)

#### Advice from the sources
- **Gradle** says "A good default is the number of available CPU cores or slightly fewer", yet its own sample sets `maxParallelForks = availableProcessors()/2` — [Gradle performance guide](https://docs.gradle.org/current/userguide/performance.html). The text and the code disagree.
- **LLVM.** "to avoid OOMs or going into swap, permit only one link job per 15 GB of RAM available on a 32 GB machine, specify -G Ninja -DLLVM_PARALLEL_LINK_JOBS=2." Also, debug builds "can use a lot of RAM and disk space" — [LLVM, Building LLVM with CMake](https://llvm.org/docs/CMake.html)
- **Bazel.**
  - Dynamic execution: "excessive resource usage may slow down Bazel itself or the machine it runs on" — [Dynamic Execution](https://bazel.build/remote/dynamic)
  - Workers: "If you have a small number of targets to build, a single worker may give the best trade-off between compilation speed and resource usage." With the default of 4 per mnemonic, "in a mixed system you could end up using quite a lot of memory" — [Persistent Workers](https://bazel.build/remote/persistent)
- **SWE-agent.** When many Docker containers start together on a host with few CPUs, set `--random_delay_multiplier` (default 0.3). Each worker then waits a random time between 0 and the multiplier × the number of workers, in seconds, "thereby easing CPU pressure" — [SWE-agent batch mode docs](https://github.com/SWE-agent/SWE-agent/blob/main/docs/usage/batch_mode.md)

### Inferences
- **The shared pattern has four parts:**
  1. Every unit of work carries a resource request, defaulted by class (Bazel test size) and refined per action.
  2. Each host has a budget, expressed as a fraction of its CPUs and RAM.
  3. Work is admitted only if its request fits the remaining budget.
  4. Expensive classes get their own caps (Ninja link pool, LLVM link jobs).
- **Sidecar should go one step further, as Nx does:** replace declared requests with profiles measured per (tool, target) — CPU-seconds, peak RSS, disk written — and then admit work by capacity rather than by fixed counts.
- **Fixed job counts waste capacity when tasks differ.** In Nx's example, a light task holds a whole slot under fixed jobs; packing by recorded CPU and memory needs fewer machines and finishes sooner.
- **The best-value combination is critical-path-first ordering plus pull-based dispatch.** Workers pull work "whenever [they have] room", rather than taking a batch fixed at the start. This is cheap to build.
- **A jobserver-style token pool prevents oversubscription.** When the harness starts several tools that each run `-j$(nproc)` (make, cargo, ninja, xdist), N agents × nproc threads can swamp a host. Handing out the GNU make jobserver FIFO (now honored by Ninja 1.13) caps the total.
- **Racing local against remote** (Bazel dynamic execution, Buck2 hybrid) suits a laptop plus a server:
  - start the remote branch first;
  - race locally only when the laptop is idle;
  - when the queue is long, keep the laptop's CPU for coordinating, as Bazel's load-factor guidance advises.

### Gaps
- I found no independent measurement of the CPU utilization that Bazel, Buck2, Gradle or Pants reach locally. Bazel's experimental CPU- and memory-load scheduling has no published numbers.
- I could not find the docs for Buck2's resource control (cgroups, memory limits per action). The architecture page returned 404, and searches returned only kernel cgroup docs.
- The current Bazel reference does not state the default memory fraction for `--local_resources=memory`. The older `HOST_RAM*.67` default was not verified.
- The Nx, CircleCI and Playwright speed and machine-minute figures are vendor claims without methodology.
- Develocity Test Distribution and predictive test selection were not researched.

## 2. Admission control and placement: memory-aware admission from measured peaks, work-stealing, Borg/Kubernetes/Mesos ideas for a few hosts, and headroom

### Takeaway
Production schedulers admit work on its reservation, then lend the gap between reservation and measured use to lower-priority work.
- **Memory** is estimated from peaks plus a margin, with a bump after each OOM.
- **CPU** is estimated from percentiles, because CPU can be throttled but memory cannot.

The main figures:
- Borg runs about 20% of its work in reclaimed resources.
- Autopilot cut slack from 46% to 23% and cut the number of jobs badly hit by OOMs by 10×.
- VenusRL found that admitting agent sandboxes by declared memory left nearly 90% of physical memory unused.

For headroom, keep hard reserves of memory and disk (Kubernetes defaults: 100 Mi memory, 10% node disk, 15% image disk). Brake admission on live pressure signals (Linux PSI, macOS memory-pressure events, Windows low-memory notification) rather than on fixed counts.

### Cited Findings

#### Measured figures

**Borg** — [Verma et al., "Large-scale cluster management at Google with Borg", EuroSys 2015](https://research.google.com/pubs/archive/43438.pdf)
- **Reclamation (PDF p. 10).** "About 20% of the workload runs in reclaimed resources in a median cell." The reservation starts "equal to the resource request (the limit); after 300 s, to allow for startup transients, it decays slowly towards the actual usage plus a safety margin. The reservation is rapidly increased if the usage exceeds it." In a production cell, a week of more aggressive estimation "can reclaim more resources, with little effect on out-of-memory events (OOMs)" (Fig. 12).
- **Pooling (PDF p. 8).** Segregating prod and non-prod work "would need 20–30% more machines in the median cell", because prod jobs reserve for rare spikes that Borg reclaims.
- **Interference (PDF p. 8).**
  - Adding a task to a machine raises other tasks' CPI (cycles per instruction) by 0.3%.
  - Raising machine CPU use by 10% raises CPI by "less than 2%". These correlations explain only 5% of CPI variance.
  - Mean CPI was 1.58 in shared cells and 1.53 in dedicated cells.
  - The Borglet itself measured 1.43 in shared cells against 1.20 in dedicated ones, about 1.19× slower.
- **Scoring (PDF p. 5).** E-PVM spreads load, "leaving headroom for load spikes – but at the expense of increased fragmentation". The current hybrid scoring reduces stranded resources and gives "about 3–5% better packing efficiency ... than best fit".

**Borg 2019 trace** — [Tirmazi et al., "Borg: the Next Generation", EuroSys 2020](https://www.cs.cmu.edu/~harchol/Papers/EuroSys20.pdf)
- Best-effort batch "now accounts for ∼20% of the cell's capacity for both CPU and memory" (PDF p. 3).
- "the top 1% of jobs ('resource hogs') consume over 99% of all resources"; "care is needed to insulate the bottom 99% of jobs (the 'mice') from the hogs to keep queueing times under control" (PDF pp. 1–2).
- In 2011, CPU was over-committed more than memory, "because the penalty for short-term CPU over-allocation is throttling, while insufficient RAM on a machine will cause an out of memory (OOM) eviction" (PDF p. 6).

**Autopilot** — [Rzadca et al., "Autopilot: workload autoscaling at Google", EuroSys 2020](https://homepages.dcc.ufmg.br/~cunha/teaching/20221/cloudcomp/readings/10-readings/rzadca20autopilot.pdf)
- **Results (PDF p. 1).** "Autopiloted jobs have a slack of just 23%, compared with 46% for manually-managed jobs. Additionally, Autopilot reduces the number of jobs severely impacted by OOMs by a factor of 10." Autopiloted jobs are more than 48% of Google's fleet-wide resource usage.
- **Memory signal (PDF p. 4).** For memory, each 5-minute window records "just the task's peak".
- **Memory rule by OOM tolerance (PDF p. 5):**
  - low tolerance: the 98th-percentile estimate (S_p98);
  - minimal tolerance: the peak (S_max);
  - intermediate tolerance: the larger of the 60th percentile (S_p60) and half the peak.
- **Post-processing (PDF p. 5).** Each recommendation gets "a 10–15% safety margin (less for large limits)", then the maximum recommendation of the last hour is used (deferred downscaling).
- **History decay (PDF pp. 5, 15).** The half-life is 12 hours for CPU and 48 hours for memory.
- **Context (PDF p. 2).** A rational user "will deliberately overestimate". A cited analysis of Alibaba's YARN cluster found tasks' peak memory use never exceeding 80%.

**VenusRL**, agent sandboxes for RL — [Zhang et al., arXiv:2610.03286v1, 2026-10-02](https://arxiv.org/pdf/2610.03286)
- **Memory stranding (pp. 4, 7).** Production systems "limit concurrency by configured peak memory rather than observed usage". Admitting by declared memory "leads to severe 'memory stranding', where nearly 90% physical memory is left unused."
- **Fix (p. 8):**
  - a dynamic admission threshold from predicted near-term memory growth (offline profiling of the same template for cold starts);
  - on OOM, it pauses running sandboxes and migrates the one with the largest resident memory to another worker;
  - it then recomputes, and repeats the "incremental largest-first" step while the node is still over its safe threshold.
- **Results (pp. 1–2).** Up to 4.24× faster end-to-end training, and up to 89% lower environment cost than E2B.

#### Documented mechanisms and defaults

**Borg structure** (same paper)
- Non-overlapping priority bands, "in decreasing-priority order: monitoring, production, batch, and best effort", with preemption (PDF p. 3).
- Scheduling is "feasibility checking" then "scoring". "Available" resources include those held by lower-priority tasks that can be evicted (PDF p. 4).

**Kubernetes**
- **Hard eviction defaults:**
  - `memory.available<100Mi` on Linux, `<500Mi` on Windows;
  - `nodefs.available<10%`, `imagefs.available<15%`;
  - `nodefs.inodesFree<5%`, `imagefs.inodesFree<5%`.

  Hard thresholds kill pods "immediately without graceful termination"; soft thresholds wait out a grace period. `memory.available` excludes `inactive_file` — [Kubernetes docs, Node-pressure Eviction (v1.37-era, fetched 2026-12-06)](https://kubernetes.io/docs/concepts/scheduling-eviction/node-pressure-eviction/)
- **Eviction order.** "Kubernetes will first evict BestEffort Pods ..., followed by Burstable and finally Guaranteed Pods" — [Pod Quality of Service Classes](https://kubernetes.io/docs/concepts/workloads/pods/pod-qos/)
- **Bin packing.** The `MostAllocated` scoring strategy favors "the ones with higher allocation"; `RequestedToCapacityRatio` is the other option — [Resource Bin Packing](https://kubernetes.io/docs/concepts/scheduling-eviction/resource-bin-packing/)
- **Allocatable.** Node Allocatable is capacity minus kubeReserved, systemReserved and the eviction thresholds — [Reserve Compute Resources](https://kubernetes.io/docs/tasks/administer-cluster/reserve-compute-resources/)
- **VPA recommender defaults** ([VPA flags, kubernetes/autoscaler master, fetched 2026-12-06](https://github.com/kubernetes/autoscaler/blob/master/vertical-pod-autoscaler/docs/flags.md)):
  - `target-cpu-percentile` 0.9; `target-memory-percentile` 0.9;
  - `recommendation-margin-fraction` 0.15;
  - memory peaks taken per 24 h interval, over 8 intervals; `history-length` 8d; histogram half-life 24 h;
  - `oom-bump-up-ratio` 1.2; `oom-min-bump-up-bytes` 100 Mi;
  - minimums of 250 MB memory and 25 millicores CPU.

**Mesos and DRF**
- **Mesos.** "a distributed two-level scheduling mechanism called resource offers"; it "can achieve near-optimal data locality ..., can scale to 50,000 (emulated) nodes, and is resilient to failures" — [Hindman et al., NSDI 2011, p. 1](https://www.usenix.org/legacy/event/nsdi11/tech/full_papers/Hindman_new.pdf)
- **DRF.** Allocation follows each user's "dominant share, which is the maximum share that the user has been allocated of any resource". It satisfies "sharing incentive, strategy-proofness, Pareto efficiency, and envy-freeness" — [Ghodsi et al., Dominant Resource Fairness, NSDI 2011, pp. 1–3](https://www.usenix.org/legacy/event/nsdi11/tech/full_papers/Ghodsi.pdf)

**Work stealing**
- Expected time on P processors is "T1/P + O(T∞)", and "the space required by the execution is at most S1·P" (T1 is serial time, T∞ the critical path) — [Blumofe & Leiserson, JACM 46(5), 1999, p. 720](https://cs.utexas.edu/~venkatar/sys_perf_analysis/ws_theory.pdf)
- Apple's guidance for cores of different speeds: "If you implement parallel computations using your own thread pools, use your own work-stealing algorithm to distribute tasks dynamically. If you use a static distribution, threads running on higher efficiency cores will finish much sooner than threads running on lower efficiency cores"; "make the number of tasks greater than the number of cores" — [Apple, Tuning your code's performance for Apple silicon](https://developer.apple.com/documentation/apple-silicon/tuning-your-code-s-performance-for-apple-silicon)

**Pressure signals an admission controller can watch**
- **Linux PSI** ([Linux kernel docs, PSI (Weiner, April 2018)](https://docs.kernel.org/accounting/psi.html)):
  - Files are `/proc/pressure/{cpu,memory,io}`.
  - "some" is the share of time "at least some tasks are stalled"; "full" means "all non-idle tasks are stalled ... considered to be thrashing".
  - Averages cover 10, 60 and 300 seconds. Triggers can be polled, for example "some 150000 1000000" = 150 ms of stall in any 1 s window.
  - The stated purpose: "pausing or killing low priority or restartable batch jobs. This allows maximizing hardware utilization without sacrificing workload health or risking major disruptions such as OOM kills."
- **cgroup v2** ([Linux cgroup v2 admin guide](https://docs.kernel.org/admin-guide/cgroup-v2.html)):
  - `memory.high` is a throttle limit; "Going over the high limit never invokes the OOM killer".
  - `memory.peak` reports "The max memory usage recorded for the cgroup and its descendants".
  - `cpu.weight` defaults to 100 (range 1–10000); `cpu.idle` is "the cgroup analog of the per-task SCHED_IDLE".
- **macOS.** Dispatch memory-pressure events are normal, warning and critical — [Apple docs, DispatchSource.MemoryPressureEvent](https://developer.apple.com/documentation/dispatch/dispatchsource/memorypressureevent)
- **Windows.** `LowMemoryResourceNotification` signals "Available physical memory is running low"; there is a band in which neither the low nor the high notification is signaled — [Microsoft Learn, CreateMemoryResourceNotification](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-creatememoryresourcenotification)

#### Advice from the sources
- **Google SRE, Handling Overload** ([Google SRE book, ch. 21 (2016)](https://sre.google/sre-book/handling-overload/)):
  - "modeling capacity as 'queries per second' or using static features of the requests that are believed to be a proxy for the resources they consume ... often makes for a poor metric. A better solution is to measure capacity directly in available resources."
  - CPU is often enough as the signal because "In platforms with garbage collection, memory pressure naturally translates into increased CPU consumption."
- **Google SRE, Addressing Cascading Failures** ([Google SRE book, ch. 22](https://sre.google/sre-book/addressing-cascading-failures/)):
  - "it is usually better to have small queue lengths relative to the thread pool size (e.g., 50% or less)". With a queue of 10× the threads and 100 ms per request, a full queue means 1.1 s per request.
  - Reject early. "Simple rate-limiting implementations are also likely to leave capacity unused."
  - Lack of CPU leads to more in-flight requests, more memory, more GC and still less CPU.
- **Borg (PDF p. 8).** "In production, we deliberately leave significant headroom for workload growth, occasional 'black swan' events, load spikes, machine failures, hardware upgrades".

### Inferences
- **What carries over from Borg, Kubernetes and Mesos to a few hosts:**
  - requests versus measured usage, with reservations that decay toward usage plus a margin;
  - priority bands in which restartable work can be preempted;
  - host scoring: pack tightly (MostAllocated or best fit) on the person's servers and enclaves, and spread (E-PVM style) on the laptop in use;
  - DRF-style dominant shares, so one sub-agent cannot take all the memory while CPU sits idle;
  - Mesos-style offers: each host's agent reports free capacity and the planner places work.
- **A memory admission rule sidecar could use:**
  - admit a step if its predicted peak plus the predicted remaining peaks of running steps is at most the host budget minus a reserve;
  - predicted peak = the maximum of recent runs (Autopilot's S_max, or p98 for cheap restartable steps) × 1.10–1.15;
  - after an OOM, raise the estimate by 1.2× or 100 MiB, whichever is larger (VPA);
  - decay history with a half-life of about 48 hours for memory.
- **CPU can be over-committed; memory cannot.** Admit CPU on p90 use and let the OS share it by priority, because CPU only throttles while memory kills (Borg 2019).
- **Starting headroom, with the sources behind each figure:**

  | Resource | Starting reserve | Basis |
  |---|---|---|
  | Disk | at least 10–15% free | Kubernetes nodefs/imagefs defaults |
  | Memory on servers | 100 Mi absolute floor | Kubernetes default, server-only |
  | Memory on an interactive machine | several GB | the floor is far too thin here; see Q3 |
  | Per-estimate margin | 10–15% | Autopilot |
  | Queue length | 50% of slots or less | SRE |
  | Large link steps | one link job per ~15 GB | LLVM |

- **Brake on live signals, not just on estimates.**
  - Signals: PSI memory "some" triggers on Linux, the warning event on macOS, the low-memory notification on Windows.
  - Response: stop admitting, then pause or kill the youngest restartable steps — PSI's "pausing or killing low priority or restartable batch jobs", or VenusRL's largest-first migration to another host.
- **Separate small steps from large ones.** Keep tool calls and lint on a short queue apart from builds and long test suites, the "mice versus hogs" lesson of Borg 2019.
- **Use work stealing with more tasks than workers.** It absorbs wrong duration estimates, P-cores versus E-cores, and fast versus slow hosts (Blumofe & Leiserson; Apple).

### Gaps
- No source gives an empirically good headroom for a single interactive workstation. All figures above come from servers and clusters.
- Beyond Mesos's abstract, no measured placement results for small clusters were extracted.
- Borg pages are pages of the Google-hosted PDF; the proceedings' article numbering was not checked.

## 3. The person's own machine: OS priorities, Apple's QoS and battery guidance, thermal throttling and battery effects

### Takeaway
Lowering CPU priority is necessary but not enough:
- Microsoft's docs say even an idle-priority process "can easily interfere with system responsiveness when it uses the disk and memory".
- Linux `nice` only applies within an autogroup, by default the terminal session.
- On Apple Silicon, background QoS keeps a thread on E-cores even when P-cores are idle. So **utility QoS**, not background, is the right class on Macs for "use idle CPU but yield to the user".

The harness should also plan for:
- thermal states (`ProcessInfo.thermalState` on macOS);
- Low Power Mode;
- battery-driven QoS changes on Windows, including the lowered QoS of unattended foreground apps;
- sustained-power limits: Intel's PL1/PL2/Tau, and throttling in fanless laptops.

### Cited Findings

#### Documented mechanisms and defaults

**Linux**
- **nice.** "each unit of difference in the nice values of two processes results in a factor of 1.25 in the degree to which the scheduler favors the higher priority process. This causes very low nice values (+19) to truly provide little CPU to a process whenever there is any other higher priority load on the system" — [sched(7), Linux man-pages 6.19, 2026-02-08](https://man7.org/linux/man-pages/man7/sched.7.html)
- **Autogroup** (same page). "if autogrouping is enabled (which is the default in various distributions), then employing setpriority(2) or nice(1) on a process has an effect only for scheduling relative to other processes executed in the same session (typically: the same terminal window)." The workaround is `echo 10 > /proc/self/autogroup`. Threads in a CPU cgroup also form their own task group.
- **SCHED_IDLE** "is intended for running jobs at extremely low priority (lower even than a +19 nice value with the SCHED_OTHER or SCHED_BATCH policies)" — sched(7).
- **CFS notes.** SCHED_IDLE is "even weaker than nice 19, but its not a true idle timer scheduler in order to avoid to get into priority inversion problems which would deadlock the machine." SCHED_BATCH lets "tasks to run longer and make better use of caches but at the cost of interactivity" — [Linux kernel docs, CFS](https://docs.kernel.org/scheduler/sched-design-CFS.html)
- **EEVDF.** "The Linux kernel began transitioning to EEVDF in version 6.6" — [Linux kernel docs, EEVDF](https://docs.kernel.org/scheduler/sched-eevdf.html)
- **cgroup v2.** `cpu.idle`, `cpu.weight`, `memory.high` (throttle without OOM) and `io.latency` (throttles peers that miss their latency targets) — [cgroup v2](https://docs.kernel.org/admin-guide/cgroup-v2.html)
- **ionice** ([ionice(1)](https://man7.org/linux/man-pages/man1/ionice.1.html)):
  - The idle class "will only get disk time when no other program has asked for disk I/O for a defined grace period".
  - In best-effort, priority follows nice: io_priority = (cpu_nice + 20) / 5.
  - Support dates "since 2.6.13 with the CFQ I/O scheduler".

**Windows**
- **Priority classes** ([Microsoft Learn, Scheduling Priorities, 2025-07-14](https://learn.microsoft.com/en-us/windows/win32/procthread/scheduling-priorities)):
  - IDLE, BELOW_NORMAL, NORMAL (the default), ABOVE_NORMAL, HIGH and REALTIME.
  - Children of IDLE or BELOW_NORMAL processes inherit the class.
  - A higher-priority thread preempts a lower one "without allowing it to finish using its time slice".
  - "Background threads, particularly those that are processor intensive, can be set to THREAD_PRIORITY_BELOW_NORMAL or THREAD_PRIORITY_LOWEST".
- **Background mode.** `PROCESS_MODE_BACKGROUND_BEGIN` lowers "resource scheduling priorities", because "it is not sufficient to adjust the CPU scheduling priority; even an idle CPU priority process can easily interfere with system responsiveness when it uses the disk and memory." A background-mode thread "may not be scheduled promptly, but it will never be starved" — [SetPriorityClass, 2022-11-01](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-setpriorityclass)
- **QoS levels.** QoS "can influence core selection and processor power management" ([Quality of Service, 2025-12-09](https://learn.microsoft.com/en-us/windows/win32/procthread/quality-of-service)):

  | Level | Applies to | Effect |
  |---|---|---|
  | High | foreground, focused or audible windows | standard high performance |
  | Medium | visible but unfocused windows; also the foreground app after user inactivity, on battery only | between High and Low |
  | Low | windows not visible or audible | on battery, most efficient frequency and efficient cores |
  | Utility | background services (Windows 11 22H2) | on battery, most efficient frequency and efficient cores |
  | Eco | processes tagged with `SetProcessInformation` / ProcessPowerThrottling | "Always selects most efficient CPU frequency and schedules to efficient cores" |
  | Media, Deadline | threads tagged by the multimedia scheduler | batch buffering at reduced frequency; deadline audio at high performance |

  Warning from the same page: "Automated tests lacking user input may trigger this feature, lowering QoS and skewing results."

**macOS** ([Apple, Energy Efficiency Guide for Mac Apps, "Prioritize Work at the Task Level", updated 2016-09-13](https://developer.apple.com/library/archive/documentation/Performance/Conceptual/power_efficiency_guidelines_osx/PrioritizeWorkAtTheTaskLevel.html))
- **QoS classes and the work they suit:**

  | Class | Duration of work | Focus |
  |---|---|---|
  | user-interactive | instantaneous | responsiveness |
  | user-initiated | "a few seconds or less" | responsiveness |
  | utility | "a few seconds to a few minutes" | "a balance between responsiveness, performance, and energy efficiency" |
  | background | "minutes or hours" | "energy efficiency" |

- QoS adjusts "scheduling, CPU and I/O throughput, and timer latency".
- "Important: Optimally, run your app at a QoS level of utility or lower at least 90% of the time when user activity is not occurring."
- For synchronous waits, the system resolves priority inversions "by raising the QoS of the lower priority work".
- **NSBackgroundActivityScheduler** "gives the system flexibility to determine the most efficient time to execute based on energy usage, thermal conditions, and CPU use". Its default QoS is background, and its tolerance defaults to half the interval — [Schedule Background Activity, updated 2016-09-13](https://developer.apple.com/library/archive/documentation/Performance/Conceptual/power_efficiency_guidelines_osx/SchedulingBackgroundActivity.html)
- **Apple Silicon** ([Apple, Tuning your code's performance for Apple silicon](https://developer.apple.com/documentation/apple-silicon/tuning-your-code-s-performance-for-apple-silicon)):
  - "On Apple silicon, a task's QoS class influences whether the system runs that task. For example, the system is more likely to run background tasks on lower performance cores to maximize battery life."
  - Move from `pthread_setschedparam`, `setpriority` or `thread_set_policy` to the QoS APIs.
  - Avoid spin-waits, which "prevent a CPU core from doing other work".
- **Thermal states** ([Apple docs, ProcessInfo.ThermalState](https://developer.apple.com/documentation/foundation/processinfo/thermalstate-swift.enum)):

  | State | Apple's description | Apple's advice |
  |---|---|---|
  | nominal | "within normal limits" | — |
  | fair | "slightly elevated"; the system stops background services | "Reduce or defer background work" |
  | serious | "Fans are running at maximum speed" | "Reduce CPU and GPU usage by stopping or deferring work" |
  | critical | "significantly impacting the performance of the system" | reduce CPU, GPU and I/O "to the minimum level required for user interaction" |

- **Power modes.** "Low Power Mode reduces energy use to increase battery life"; on newer models it also lowers fan noise. "High Power Mode allows the fans to run at higher speeds", which "may allow the system to deliver higher performance in very intensive workloads" — [Apple Support, About Power Modes on your Mac](https://support.apple.com/en-us/101613)

#### Measured figures (third-party measurements and reports)

**Apple Silicon core allocation (Howard Oakley, Eclectic Light)**
- "If a thread is assigned a minimal QoS of Background (value 9), or less, then macOS will allocate it to be run on E cores, and it won't be run on a P core. With a higher QoS, macOS allocates it to a P core if one is available" — [Tune for Performance: Core types, 2024-12-17](https://eclecticlight.co/2024/12/17/tune-for-performance-core-types/)
- `taskpolicy -b` can demote threads to E-cores, but `taskpolicy -B` "has no effect on processes or their threads that are run at low QoS" — same article, and [How you can't promote threads on an M1, 2022-01-24](https://eclecticlight.co/2022/01/24/how-you-cant-promote-threads-on-an-m1/)
- QoS values: 9 = background, 17 = utility, 25 = userInitiated, 33 = userInteractive — [What is Quality of Service, 2025-05-09](https://eclecticlight.co/2025/05/09/what-is-quality-of-service-and-how-does-it-matter/)
- M-series chips have 2 to 8 E-cores, "each with slightly less than half the processing power of their Performance core equivalent" — [Save your M-series Mac's energy and battery, 2025-07-18](https://eclecticlight.co/2025/07/18/save-your-m-series-macs-energy-and-battery/)
- E-cores at 100% are "probably running at a frequency a quarter of those of P cores shown at the same 100%" — [Why E cores make Apple silicon fast, 2026-02-08](https://eclecticlight.co/2026/02/08/last-week-on-my-mac-why-e-cores-make-apple-silicon-fast/)
- These are observations by an independent writer, not Apple documentation.

**Intel sustained power limits** (search summary only; pages not fetched)
- For the i9-9900KS, Intel's guidance is PL2 at least 1.25 × PL1 and Tau at least 28 s — [AnandTech, i9-9900KS review (2019)](https://at-web1.www.anandtech.com/show/14979/the-intel-core-i9-9900ks-review/3)
- Comet Lake-S lists Tau at 56 s for 125 W K-series parts and 28 s for 65 W parts — [Tom's Hardware (2020)](https://www.tomshardware.com/uk/news/intel-pl1-pl2-tau-10th-gen-comet-lake-processors)
- Example: an AnandTech example system "should be able to boost up to ~119W for eight seconds, before being pulled back down to 95W" — [AnandTech, TDP and Turbo explained (2018)](https://www.anandtech.com/show/13544)

**Fanless laptop throttling** (search summary only; qualitative)
- RTINGS lists "thermal throttles under load" for the 15-inch M4 MacBook Air — [RTINGS review](https://www.rtings.com/laptop/reviews/apple/macbook-air-15-2025)
- Notebookcheck reports that the 13-inch M5 MacBook Air "levels off at around 7 W under sustained load" — [Notebookcheck](https://www.notebookcheck.net/Apple-MacBook-Air-13-M5-gasps-for-air-as-MacBook-Pro-14-M5-shows-40-higher-gaming-performance-in-Cyberpunk-2077.1264788.0.html)

#### Advice from the sources
- **Windows.** "Processes that perform background work should use the PROCESS_MODE_BACKGROUND_BEGIN and PROCESS_MODE_BACKGROUND_END values ...; processes that interact with the user should not use PROCESS_MODE_BACKGROUND_BEGIN" — [SetPriorityClass](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-setpriorityclass)
- **Windows.** Turn off the inactivity QoS feature (`DisableUserPresenceQos`) when benchmarking on battery — [Quality of Service](https://learn.microsoft.com/en-us/windows/win32/procthread/quality-of-service)
- **Apple.** Run at utility QoS or lower at least 90% of the time when the user is inactive. Use NSBackgroundActivityScheduler for deferrable work. React to each thermal state as in the table above (sources above).
- **Gradle** offers `org.gradle.priority=low` for the daemon and all its child processes — [Gradle Build Environment](https://docs.gradle.org/current/userguide/build_environment.html)

### Inferences
- **A mapping of sidecar's work classes to OS mechanisms:**

  | Work class | macOS | Windows | Linux |
  |---|---|---|---|
  | Interactive step the user is waiting on | user-initiated | normal | normal |
  | Critical first pass under a deadline | **utility** (can use idle P-cores) | BELOW_NORMAL, no EcoQoS | `nice` 5–10 inside its own cgroup with low `cpu.weight`; optionally SCHED_BATCH |
  | Speculative, prefetch or index work | background (E-cores only) | IDLE + PROCESS_MODE_BACKGROUND, or EcoQoS | SCHED_IDLE or `cpu.idle=1`, plus `ionice -c3` |

- **Do not use background QoS for the critical pass on a Mac.** It can never run on P-cores, which defeats "CPUs near 100%". Use utility and let QoS give way to the user.
- **On Linux desktops, nice the right group.** Because of autogroup, nice the whole session (`/proc/self/autogroup`) or put the harness's children in their own cgroup; a plain `nice` may not yield to the desktop session. The systemd-run specifics were not sourced.
- **Memory and disk are what make a machine feel unresponsive**, more than CPU (Microsoft's warning). So:
  - cap step memory with `memory.high` on Linux;
  - use background mode on Windows, which also lowers I/O and memory priority;
  - watch memory pressure on macOS;
  - keep a larger memory reserve on the laptop in use than on servers.
- **A battery and thermal policy:**
  1. On battery, or at thermal state "fair", move CPU-heavy work to the other hosts.
  2. At "serious", stop speculative work.
  3. At "critical", pause all local work except interactive steps.
  4. Expect Windows to lower the QoS of an unattended foreground harness on battery.
- **Plan with sustained rates, not burst rates.** Laptop throughput drops after tens of seconds to minutes (Intel Tau 28–56 s on desktop parts; fanless Macs settle at a few watts). Measure each host's sustained throughput and duration estimates over runs of several minutes.

### Gaps
- No primary measurement of interactive latency (input lag, dropped frames) under background build load with each OS's priority mechanism.
- No reliable percentage of sustained throttling for current fanless Macs; the Intel PL1/PL2/Tau values for laptops vary by OEM.
- Not verified: whether ionice has any effect under modern Linux multiqueue schedulers other than BFQ (the man page cites CFQ, which has been removed).
- Apple's Energy Efficiency Guide dates from 2016, before Apple Silicon. The current Apple-silicon tuning doc confirms the QoS-to-core link but gives no numbers.

## 4. LLM agent systems that schedule resources (AIOS, tool-call and container scheduling, SWE-agent/OpenHands sandboxes, local inference)

### Takeaway
**Agent "operating systems" and serving engines treat the LLM as the scarce resource:**
- AIOS uses FIFO or round-robin with context snapshots, and reports up to 2.1× faster execution.
- Autellix uses program-level least-attained-service and reports 4–15× the throughput of vLLM.
- Others overlap tool execution with generation: LLMCompiler (up to 3.7× lower latency) and AsyncLM (1.6–5.4× faster task completion).

**At sandbox scale, the limits are elsewhere:** CPU (about one core per SWE task), container start time, image storage, and declared-versus-actual memory.

**Published local recommendations:**
- SWE-bench: 8 cores, 16 GB and 120 GB free disk, with fewer than min(0.75 × CPUs, 24) workers.
- OpenHands: at least 4 GB RAM.

**Local LLM decode** is limited by memory bandwidth. llama.cpp defaults to physical cores and skips E-cores and SMT siblings on hybrid x86 Linux CPUs. Ollama keeps models loaded for 5 minutes by default.

### Cited Findings

#### Measured figures

**AIOS** — [Mei et al., "AIOS: LLM Agent Operating System", **arXiv:2403.16971** (v5, 2025-08-12), COLM 2025](https://arxiv.org/abs/2403.16971)
- "Experimental results demonstrate that using AIOS can achieve up to 2.1× faster execution for serving agents built by various agent frameworks" (p. 1).
- The setup is "a resource-constrained scenario in which agents run concurrently with a single LLM deployed that can process only one prompt request at a time"; "at most 250 agents can run concurrently"; RR is the default (p. 7).
- Scaling from 250 to 2000 agents kept "approximately linear relationships between both overall execution time and average agent waiting time relative to agent count" (p. 8).

**LLMCompiler** — [Kim et al., arXiv:2312.04511v3 (2024-06-05), ICML 2024](https://arxiv.org/abs/2312.04511)
- Plans function calls as a DAG and runs them in parallel: "latency speedup of up to 3.7×, cost savings of up to 6.7×" over ReAct-style sequential calling (p. 1); 1.8× on a HotpotQA example (p. 2).

**AsyncLM** — [Gim, Lee & Zhong, arXiv:2412.07017v1 (2024-12-09)](https://arxiv.org/abs/2412.07017)
- Asynchronous function calling (the LLM keeps generating while functions run, and is interrupted when they return) "can reduce end-to-end task completion latency from 1.6×-5.4× compared to synchronous function calling" on BFCL tasks (p. 1).
- The introduction also claims "a speedup of up to 2.1× over synchronous parallel function calling" (p. 2).
- In the p. 7 experiment (local RTX 4090 and cloud setups), "Async improves latency by up to 2.1× over Sync", while "Sync-Parallel is 1.3× faster than Sync for local and 1.7× faster for cloud."
- The two 2.1× statements use different baselines in the extracted text; check the paper before quoting either.

**Autellix** — [Luo et al., arXiv:2502.13965v1 (2025-02-19)](https://arxiv.org/abs/2502.13965)
- Program-level attained-service scheduling (PLAS, and ATLAS for multi-threaded programs) "improves throughput of programs by 4-15× at the same latency compared to state-of-the-art systems, such as vLLM" (p. 1).
- Up to 8× vLLM on single-threaded programs, 5× on multi-threaded LATS, 15× on mixed workloads (p. 11).

**NVIDIA NeMo Gym, SWE RL case study** — [NVIDIA NeMo Gym docs, v0.2.x (fetched 2026-12-06)](https://docs.nvidia.com/nemo/gym/0.2.0/infrastructure/engineering-notes/swe-rl-case-study.html)
- "each task instance requires around 1 CPU core".
- "16 prompts per step and 32 rollouts per prompt = 512 concurrent task instances", about 512 cores.
- "Each repo has its own container".
- SWE steps take about 20 minutes, against about 7 minutes for their other RL environments.

**Google GKE Agent Sandbox** (vendor) — [Google Cloud blog, 2026-09-29](https://cloud.google.com/blog/products/containers-kubernetes/accelerate-agentic-rl-with-gke-agent-sandbox)
- A sandbox starts "in 1–9 seconds instead of 45–85 seconds".
- Worst-case waits fell "from 7.5 minutes down to under 10 seconds".
- "3x fewer pods" through in-place recycling.
- "every single task ... often requires a completely distinct OCI container image".

**SWE-MiniSandbox** — [arXiv:2602.11210 (v1 2026-02-11)](https://arxiv.org/abs/2602.11210)
- Replaces per-task containers with isolated workspaces.
- "lowers disk usage to approximately 5% of that required by container-based pipelines and reduces environment preparation time to about 25%", with comparable evaluation results.

**From earlier sections:** VenusRL's ~90% stranded sandbox memory (Q2) and OpenHands' 32× parallel evaluation (Q1).

#### Documented mechanisms and defaults

**AIOS kernel design** (pp. 3–5)
- LLMs are encapsulated "as cores, akin to CPU cores".
- The scheduler offers FIFO and round-robin; "The RR strategy is supported by our context interrupt mechanism".
- A context manager snapshots and restores generations, text-based for closed models or logits-based, to suspend long LLM calls.
- Separate managers handle memory, storage, tools and access.
- Its stated motivation: frameworks such as AutoGen and LangChain "employ an inefficient trial-and-error approach for LLM calls" until "CUDA memory limits trigger exceptions" (p. 2).

**SWE-bench harness** — [SWE-bench README (main, fetched 2026-12-06)](https://github.com/SWE-bench/SWE-bench)
- "We recommend running on an x86_64 machine with at least 120GB of free storage, 16GB of RAM, and 8 CPU cores."
- "We recommend using fewer than min(0.75 * os.cpu_count(), 24) for --max_workers."
- With Docker Desktop, raise the virtual disk to about 120 GB free.
- On M-series Macs, images are built locally.

**SWE-agent**
- `run-batch --num_workers N`. With the Docker backend, many parallel instances on "a platform with few CPUs" can time out "because there's not enough CPUs to handle the startup of all containers in time" — [SWE-agent batch mode docs](https://github.com/SWE-agent/SWE-agent/blob/main/docs/usage/batch_mode.md)

**OpenHands**
- "A system with a modern processor and a minimum of 4GB RAM is recommended to run OpenHands"; each runtime sandbox is a Docker container — [OpenHands docs, Local setup](https://docs.openhands.dev/openhands/usage/run-openhands/local-setup)
- The benchmarks' Docker workspace is "Resource-intensive on local machine". The remote workspace is "Scalable to hundreds of parallel workers, no local resource constraints", with "each evaluation instance ... in its own isolated container ... (e.g., 32+ concurrent workers)" — [OpenHands benchmarks README](https://github.com/OpenHands/benchmarks)

**Ollama** — [Ollama FAQ (main, fetched 2026-12-06)](https://github.com/ollama/ollama/blob/main/docs/faq.mdx)
- "By default models are kept in memory for 5 minutes" (`OLLAMA_KEEP_ALIVE`).
- `OLLAMA_MAX_LOADED_MODELS` defaults to "3 * the number of GPUs or 3 for CPU inference".
- `OLLAMA_NUM_PARALLEL` defaults to 1 on most backends; "MLX on Metal chooses a conservative default based on available memory".
- Parallel requests multiply context memory: "a 2K context with 4 parallel requests will result in an 8K context".
- New models queue when memory is short. "When using GPU inference new models must be able to completely fit in VRAM to allow concurrent model loads".
- `OLLAMA_MAX_QUEUE` defaults to 512, after which requests get a 503.

**llama.cpp**
- The default thread count is `common_cpu_get_num_math()`. On x86-64 Linux with hybrid CPUs it skips E-cores ("efficiency cores harm lockstep threading") and SMT siblings ("hyperthreading isn't useful for linear algebra"); otherwise it uses the physical core count — [llama.cpp common/common.cpp (master, fetched 2026-12-06)](https://github.com/ggml-org/llama.cpp/blob/master/common/common.cpp)

**Decode is limited by memory bandwidth**
- "the speed of the entire decode process basically becomes dependent on how fast those model weights can be streamed in from GPU memory."
- Bandwidth: M4 Max 410 or 546 GB/s; M3 Ultra 819 GB/s.
- [Tom's Hardware, Mac Studio M4 Max local AI review (2026; exact date not in fetched text)](https://www.tomshardware.com/desktops/exploring-apple-silicons-local-ai-performance-with-the-mac-studio-and-m4-max-m4-max-beats-gb10-and-strix-halo-in-decode-throughput-but-memory-bandwidth-isnt-everything)

**macOS GPU memory cap** (community sources only; no Apple documentation found)
- `iogpu.wired_limit_mb` controls how much unified memory the GPU may wire; 0 means the system default.
- Reported defaults are about 66% of RAM on Macs with 32 GB or less and about 75% on larger ones — [aiposthub, 2026-12-02](https://www.aiposthub.com/mac-unified-memory-sysctl-iogpu-wired-limit-local-llm-20261202/)
- MLX's wired limit defaults to 0 — [MLX set_wired_limit docs](https://ml-explore.github.io/mlx/build/html/python/_autosummary/mlx.core.set_wired_limit.html)

#### Advice from the sources
- SWE-bench's 8 cores / 16 GB / 120 GB host and its min(0.75 × CPUs, 24) worker cap (above).
- SWE-agent: stagger container starts with `--random_delay_multiplier`.
- OpenHands: use the remote runtime for large parallel evaluations (above).

### Inferences
- **Model three kinds of resource with separate queues:**
  - the local model: weights plus KV memory, memory bandwidth, GPU;
  - cloud models: rate limits and money;
  - tool and build steps: CPU, memory and disk on a host.

  AIOS-style central scheduling helps when one local model serves many sub-agents. Autellix shows that the policy should be per program (agent), not per call, so short agent programs are not stuck behind long ones.
- **Keep the CPUs busy while the model thinks.** Plan independent tool calls as a DAG (LLMCompiler) and run them asynchronously (AsyncLM), so tests and builds run during generation.
- **Starting per-sandbox budgets:**
  - about 1 core sustained per active SWE container (NeMo);
  - about 2 GB of RAM per eval worker, derived from SWE-bench's 16 GB / 8 cores × 0.75;
  - image and dependency storage dominates disk (120 GB);
  - stagger container starts;
  - reuse warm sandboxes, or use lighter isolated workspaces where the trust model allows (GKE, MiniSandbox).
- **Count a loaded local model as reserved memory.** Ollama keeps several GB resident for 5 minutes, and macOS may wire up to about 66–75% of RAM for the GPU. Unload it, or lower keep-alive, when a build needs the memory.
- **Avoid running decode beside memory-bound steps.** On one unified-memory machine, local decode competes with linking and large test runs for memory bandwidth. When interactive latency matters, prefer GPU inference and keep CPU decode threads at the P-core count minus the cores given to builds.

### Gaps
- No measurement found of interference between local LLM decode and concurrent compile jobs on the same machine.
- The default per-sandbox CPU and memory limits of OpenHands' Docker runtime were not found in the fetched docs.
- AIOS's 2.1× is measured against naive framework concurrency on a one-request-at-a-time local LLM. It may not carry over to API-served models.
- I found no Apple documentation of the GPU wired-memory default.

## 5. Planning under limited resources: RCPSP, critical paths under resource limits, list scheduling, simple heuristics that work

### Takeaway
Exact resource-constrained project scheduling (RCPSP) is NP-hard. Practice therefore uses **list scheduling**: order the ready tasks by a critical-path priority, then start or place each one where it fits and finishes earliest (HEFT on machines of different speeds).

- **Guarantees:**
  - any list schedule is within 2 − 1/m of optimal;
  - longest-processing-time-first (LPT) is within 4/3 − 1/(3m) for independent jobs;
  - randomized work stealing runs in T1/P + O(T∞).
- **Empirical results:**
  - "highest level first" (critical path) list schedules were found near-optimal (Adam, Chandy & Dickson 1974, via secondary summaries);
  - slack and latest-finish-time rules rank among the best single-pass RCPSP rules (Kolisch).
- **A caution:** list scheduling has anomalies. Adding a machine, shortening tasks or removing dependencies can each make the schedule longer.

### Cited Findings

#### Documented theory and results
- **RCPSP is NP-hard.** "it belongs to the class of the NP-Hard problems [Blazewicz et al.83]" — [Lova, Tormos & Barber, Inteligencia Artificial 10(30):69–86, 2006, PDF p. 2](https://www.redalyc.org/pdf/925/92503006.pdf)
- **Serial versus parallel schedule generation.** In the same paper (PDF p. 6), "the serial scheme can outperform the parallel scheme in projects with certain characteristics", and multi-project studies found the parallel scheme better for mean project delay and multi-project duration.
- **Kolisch (1996), the two generation schemes.** He gives "a detailed algorithmic description and provides theoretical results on two widely known problem specific heuristics: The serial and the parallel scheduling scheme", compared "as a deterministic single-pass and a probabilistic multi-pass (sampling) method" — [Kolisch, Kiel working paper 344 (1994), published EJOR 90(2):320–333 (1996)](https://econpapers.repec.org/RePEc:zbw:cauman:344)
  - The serial scheme builds active schedules; the parallel scheme builds non-delay schedules. This comes from a search summary of the abstract; the full text is paywalled.
- **Kolisch (1996), priority rules.** He derived an improved RSM rule and "two new priority rules ... which extend the well-known precedence based minimum slack priority rule (MSLK) to a precedence and resource based slack priority rule". On two instance sets, "the new rules outperform all other priority rules which were proposed so far" — [Kolisch, Kiel WP 350 (1994), published J. Oper. Manag. 14(3):179–192 (1996)](https://econpapers.repec.org/RePEc:zbw:cauman:350)
  - A secondary source names LFT, EFT, MTS and MTSPT as the most efficient single-pass rules. This is from a search summary and was not verified.
- **Kolisch & Hartmann (2006)** survey RCPSP heuristics and test most of them under one experimental design — [EJOR 174(1):23–37](https://ideas.repec.org/a/eee/ejores/v174y2006i1p23-37.html). Only the abstract was available, with no rankings.
- **List scheduling** (Graham, 1966/1969; via [Wikipedia, List scheduling](https://en.wikipedia.org/wiki/List_scheduling)):
  - The bound: "makespan is at most 2−1/m times the optimal makespan", because "the length of the longest job and the average length of all jobs are lower bounds for the optimal makespan".
  - Anomalies, using m = 3 machines and jobs 3, 2, 2, 2, 4, 4, 4, 4, 9 with dependencies (baseline makespan 12):
    - removing the dependencies gives 16;
    - shortening every job by 1 gives 13;
    - adding a machine gives 15.
  - Graham's scanned PDFs have no text layer, so the original pages could not be quoted.
- **LPT.** Greedy longest-processing-time-first assignment is within 4/3 − 1/(3m) of optimal on identical machines — [Wikipedia, LPT scheduling](https://en.wikipedia.org/wiki/Longest-processing-time-first_scheduling) (Graham 1969, SIAM J. Appl. Math. 17(2):416–429).
- **HEFT** — [Wikipedia, HEFT](https://en.wikipedia.org/wiki/Heterogeneous_earliest_finish_time); Topcuoglu, Hariri & Wu, IEEE TPDS 13(3):260–274, March 2002:
  - Phase 1 ranks tasks by upward rank: rank_u(n_i) = w̄_i + max over successors of (c̄_ij + rank_u(n_j)), "meant to represent the expected distance of any task from the end of the computation".
  - Phase 2 takes the highest-priority ready task and schedules it "on the worker which will result in the earliest finish time".
  - It is greedy and "can easily fail to find the optimal scheduling".
- **Adam, Chandy & Dickson** (CACM 17(12):685–690, Dec 1974): compared list schedules; HLFET (highest levels first with estimated times) was near-optimal in most cases, ranked ahead of HLFNET, SCFNET, RANDOM and SCFET — [CACM](https://cacm.acm.org/research/a-comparison-of-list-schedules-for-parallel-processing-systems), [Caltech record](https://authors.library.caltech.edu/records/376rf-v3s31). Details come from search summaries; the full text is paywalled.
- **Work stealing:** T1/P + O(T∞) expected time, S1·P space — [Blumofe & Leiserson 1999, p. 720](https://cs.utexas.edu/~venkatar/sys_perf_analysis/ws_theory.pdf)

#### Practice (vendor documentation)
- Nx scores "each task ... by its own time plus the longest chain waiting behind it, so the build chain starts first and the wall clock comes down to the length of that chain". Tasks are packed by CPU and memory profiles recorded in earlier runs — [Nx docs](https://nx.dev/docs/features/ci-features/distribute-task-execution.md)

### Inferences
**A planner for sidecar's deadline-bound first pass**, built from these results:
1. Build a DAG of steps. Each step has a duration estimate per host class and a resource vector: CPU, peak memory, disk, GPU or model slot.
2. Priority = upward rank (remaining critical path) using HEFT-style averaged durations across hosts, including the cost of syncing the repo to a host. Break ties by least slack against the deadline (the LFT and slack rules).
3. At each event (step done, host freed, new measurement), start the highest-priority ready steps that fit a host's remaining budgets, on the host with the earliest estimated finish. This is the parallel generation scheme with an earliest-finish placement rule.
4. When planning time allows, try a few randomized priority orders and keep the shortest simulated schedule (Kolisch's multi-pass sampling).
5. Check the plan before committing. Because of Graham's anomalies, simulate before adding machines or parallelism; never assume more parallelism helps.
6. At run time, use work stealing (pull-based dispatch) to absorb estimation errors.

**A deadline check before planning.** A lower bound on any makespan is max(critical-path length, total work ÷ total capacity), following Graham's lower-bound argument. If the bound exceeds the deadline, the harness can say so immediately and offer to cut scope.

### Gaps
- I could not read the full texts of Kolisch (1996), Kolisch & Hartmann (2006) or Adam, Chandy & Dickson (1974), so no numeric rankings or percentage deviations are quoted. EconStor blocks automated downloads.
- I found no study of list scheduling heuristics on build or agent DAGs specifically. The evidence comes from project benchmarks (such as PSPLIB) and classic multiprocessor scheduling.

## 6. Evidence on the limits of parallelism: Amdahl, Gustafson, contention (I/O, memory bandwidth, hyperthreads)

### Takeaway
- **Amdahl.** For a fixed-size problem, speedup is capped by the serial fraction: 1/(s + p/N).
- **Gustafson.** When the problem grows with the machine, scaled speedup is N + (1 − N)s', nearly linear.
- **Agent work is both.** One critical pass is bounded by its longest chain (Amdahl). Running more variants, tests or explorations at the same time scales like Gustafson.
- **SMT adds throughput but far less than a core:**
  - Intel's original claim was up to 30% on server benchmarks, for less than 5% extra die area and power;
  - a recent Phoronix test reported a 13% geometric-mean gain on a Zen 5 EPYC (search summary);
  - kernel and LLVM builds still benefit.
- **Memory-bound work does not scale with cores.** LLM decode is limited by memory bandwidth, and large links by RAM.
- **Interference is real but modest at Borg scale:** less than 2% higher CPI per 10% more machine CPU use.

### Cited Findings

#### Measured figures
- **Gustafson.** On a 1024-processor hypercube, three Sandia applications with serial fraction s = 0.4–0.8% reached speedups of 1021, 1020 and 1016 — [Gustafson, "Reevaluating Amdahl's Law", CACM 31(5):532–533, May 1988](http://www.johngustafson.net/pubs/pub13/amdahl.htm)
- **Intel Hyper-Threading (2002 Xeon)** — [Marr et al., "Hyper-Threading Technology Architecture and Microarchitecture", Intel Technology Journal 6(1), Feb 2002, PDF pp. 4, 10–11](https://www.cl.cam.ac.uk/teaching/0607/CompArch/documents/all/beyond-risc/intel-smt.pdf)
  - It "added less than 5% to the relative chip size and maximum power requirements".
  - "Measured performance on the Intel Xeon processor MP with Hyper-Threading Technology shows performance gains of up to 30% on common server application benchmarks."
  - A server benchmark gained 21% on single- and dual-processor systems.
- **Recent SMT on/off tests** (search summaries only; Phoronix and OpenBenchmarking refused automated fetches):
  - EPYC 9575F: "having SMT enabled was a 13% improvement on a geo mean basis" — [Phoronix, 5th Gen EPYC SMT](https://www.phoronix.com/review/amd-epyc-zen5-smt/6)
  - EPYC 9755: mixed results, including "around 30% better performance with SMT on for Coremark" — [Phoronix, EPYC 9755 SMT](https://www.phoronix.com/review/amd-epyc-9755-smt)
  - Xeon 678X and Threadripper 9980X (Sept 2026): "large Linux kernel builds and LLVM compilation benefited from SMT on both processors" — [Phoronix, Granite Rapids WS vs Threadripper Zen 5 SMT](https://www.phoronix.com/review/amd-zen5-intel-gnr-ws-smt)
  - Ryzen AI 9 HX 370: average power 19.27 W with SMT off versus 19.63 W with SMT on — same summaries.
- **Bazel workers on a 6-core hyper-threaded Xeon:** two workers were only 14% faster than one (Q1) — [Bazel docs](https://bazel.build/remote/persistent)
- **Borg interference:** +0.3% CPI per added task, and less than 2% more CPI per 10% more machine CPU use; shared cells averaged CPI 1.58 against 1.53 dedicated (Q2) — [Borg, PDF p. 8](https://research.google.com/pubs/archive/43438.pdf)

#### Documented theory and mechanisms
- **Amdahl's law**, as restated by Gustafson: speedup = (s + p) / (s + p/N) = 1 / (s + p/N). This "implies that very few problems will experience even a 100-fold speedup".
- **Gustafson's alternative:** "Scaled speedup = (s' + p' x N) / (s' + p') = s' + p' x N = N + (1 - N) x s'", since "in practice, the problem size scales with the number of processors" — [Gustafson 1988](http://www.johngustafson.net/pubs/pub13/amdahl.htm)
  - Original citation: Amdahl, AFIPS SJCC 1967, vol. 30, pp. 483–485. That PDF could not be fetched.
- **Hill & Marty.** "Augmenting Amdahl's law with a corollary for multicore hardware ... Obtaining optimal multicore performance will require further research in both extracting more parallelism and making sequential cores faster." "Architects should always increase core resources when perf(r) > r because doing so speeds up both sequential and parallel execution" — [Hill & Marty, "Amdahl's Law in the Multicore Era", IEEE Computer 41(7):33–38, July 2008, pp. 33–34](https://research.cs.wisc.edu/multifacet/papers/ieeecomputer08_amdahl_multicore.pdf)
- **Memory bandwidth.** LLM decode "basically becomes dependent on how fast those model weights can be streamed in" (Q4) — [Tom's Hardware](https://www.tomshardware.com/desktops/exploring-apple-silicons-local-ai-performance-with-the-mac-studio-and-m4-max-m4-max-beats-gb10-and-strix-halo-in-decode-throughput-but-memory-bandwidth-isnt-everything)
- **SMT for inference.** llama.cpp skips SMT siblings for math threads: "hyperthreading isn't useful for linear algebra" — [llama.cpp common.cpp](https://github.com/ggml-org/llama.cpp/blob/master/common/common.cpp)
- **Cache effects under load.** "Reduced CPU caching benefits: As more CPU is used, the chance of spilling on to more cores increases, resulting in decreased usage of local caches and decreased CPU efficiency" — [Google SRE book, ch. 22](https://sre.google/sre-book/addressing-cascading-failures/)
- **Contention degrades service.** "When CPU, memory or IO devices are contended, workloads experience latency spikes, throughput losses, and run the risk of OOM kills. Without an accurate measure of such contention, users are forced to either play it safe and under-utilize their hardware resources, or roll the dice and frequently suffer the disruptions resulting from excessive overcommit" — [Linux PSI docs](https://docs.kernel.org/accounting/psi.html)
- **Disk and memory interference** from even idle-priority processes (Windows) — [SetPriorityClass](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-setpriorityclass)
- **Memory limits parallel links:** one LLVM link job per ~15 GB of RAM — [LLVM CMake docs](https://llvm.org/docs/CMake.html)
- **Container startup is CPU-bound and bursty:** SWE-agent timeouts when many containers start at once — [SWE-agent batch docs](https://github.com/SWE-agent/SWE-agent/blob/main/docs/usage/batch_mode.md)

### Inferences
- **Estimate each step's parallel fraction from history.** Test suites under xdist scale; links and single-threaded steps do not. Stop adding threads to a step once the Amdahl curve flattens, and give the spare cores to other ready steps (throughput, the Gustafson view).
- **Rough capacity weights for the planner** (to be replaced by the harness's own measurements):

  | Execution unit | Weight for CPU-bound builds and tests |
  |---|---|
  | P-core | 1.0 |
  | SMT sibling (Intel 30%, Phoronix 13% geomean) | about 0.15–0.3 core |
  | SMT sibling, for LLM math | 0 |
  | Apple E-core ("slightly less than half" a P-core, at lower frequency) | about 0.4–0.5 P-core |

- **Treat memory bandwidth and RAM as their own resources.** Do not co-schedule local CPU decode with link-heavy or large test steps on the same unified-memory host when latency matters. Cap memory-heavy step classes the way Ninja pools do.
- **Limit concurrent I/O bursts:** container starts, image pulls and dependency installs. Prefer warm, reused sandboxes.

### Gaps
- I could not retrieve the exact Phoronix SMT figures for kernel builds; the site returns 403 to automated clients.
- No sourced measurement of memory-bandwidth contention between LLM decode and compilation.
- The Universal Scalability Law (Gunther), which models contention and coherency costs, was not sourced in this pass.
- Amdahl's 1967 paper could not be fetched (connection failure). The formula is cited through Gustafson's restatement and Hill & Marty.
