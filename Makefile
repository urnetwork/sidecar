# GO may name a wrapper, as in make check GO=lowgo.

GO ?= go

# An agent that runs the tests marks the programs it starts, and ur takes what carries a mark for that agent's
# (agent_mark.go), so the tests get none of them.
unexport UR_AGENT CLAUDE_CODE_CHILD_SESSION CODEX_THREAD_ID GEMINI_CLI COPILOT_CLI OPENCODE_SESSION_ID QWEN_CODE CURSOR_AGENT

# How long one package's tests may run. go test's own 10 minutes is too little: smtpproof's circuit
# tests take minutes on an idle machine and pass that limit on a loaded one, which fails make check
# on the clock and says nothing about the code.
TEST_TIMEOUT ?= 30m

# The nested modules sit beside this file in development. A release branch moves the root module
# into v2026/ beside them and smtpproof into its own v2026/ (§4.9), and make check runs there too.
ifneq ($(wildcard cli/go.mod),)
modules := . cli smtpproof mlsinterop
else
modules := . ../cli $(patsubst %/go.mod,%,$(wildcard ../smtpproof/v*/go.mod)) ../mlsinterop
endif

.PHONY: check check-mdns leaktest enclave-files size page-leg-spike ios-extension-leg index-vectors go-apps-toolchain go-apps-test proto metadata release-audit stack-test rooms-test tagged-test tagged-linux-test

# Every module's tests, then again under sidecar_testhooks, then §4.7's rules in check/. -count=1
# throughout: go test caches on what a test opens, and not on what a go list it runs reads, so a
# cached pass would hide a new violation. Each go test runs under TEST_TIMEOUT, above. check/ runs
# from its own directory, go test's local mode, so a passing run still prints what it leaned on.
# RELEASE_BINARIES names built artifacts for the rules to read as well. This needs the module proxy
# and vuln.go.dev for govulncheck, protoc once a .proto exists, node, which the sidecar_http leg's
# tests run in, and on a darwin host Xcode, which the ios legs compile with, and fails without them:
# a rule that did not run has not passed. Every leg compiles; a cgo leg whose C toolchain this host
# lacks compiles with cgo off, and the run's last lines name each one.
check: check-mdns
	@set -e; for module in $(modules); do \
		echo "go test in $$module"; \
		(cd $$module && $(GO) test -count=1 -timeout $(TEST_TIMEOUT) ./...); \
		echo "go test -tags sidecar_testhooks in $$module"; \
		(cd $$module && $(GO) test -count=1 -timeout $(TEST_TIMEOUT) -tags sidecar_testhooks ./...); \
	done
	$(MAKE) leaktest GO="$(GO)"
	$(MAKE) enclave-files GO="$(GO)"
	cd check && $(GO) test -count=1 -timeout $(TEST_TIMEOUT) -tags sidecar_check

# Both native fixture manifests and their packages, without a network namespace.
check-mdns:
	@if [ "$$(uname -s)" = Linux ]; then \
		sidecartest/mdns/run.sh --check-inputs && \
		sidecartest/mdns/run.sh --check-inputs --watch-lifecycle; \
	fi

# §22.7's self-test, the leak leg: a sidecar_leaktest build leaks a canary into each capture class,
# which must catch it (sidecartest/leak_enabled.go), and the untagged legs above only skip it. Only
# sidecartest links leaks, and check/ fails a release leg built with the tag.
leaktest:
	$(GO) test -count=1 -timeout $(TEST_TIMEOUT) -tags sidecar_leaktest ./sidecartest/...

# The release enclave's own file tools, which only a Linux host runs: the two legs above build the root without
# ur_enclave, or with the hooks that let a test's container do without the measured role.
enclave-files:
ifeq ($(shell $(GO) env GOOS),linux)
	$(GO) test -count=1 -timeout $(TEST_TIMEOUT) -tags ur_enclave -run '^TestHarnessEnclave(FileTools|Workspace)' .
else
	@echo "enclave-files: skipped, the release enclave's file tools run only on Linux"
endif

# §4.9's size gates, which build and link, so they are not part of make check. check/size_test.go
# says what is measured: the ios_extension leg stripped, as sdk ships it, and the sidecar_http leg
# stripped and packed; check/size_page_test.go the sidecar_page leg, ur.io's page Worker's main from the sibling
# sdk, stripped and packed, and the program that runs in its place, against the owner's limit (§18.10), and the
# programs that ur.io loads beside it, each against its own. The ios_extension leg needs Xcode.
size:
	$(GO) test -count=1 -v -timeout $(TEST_TIMEOUT) -tags sidecar_check,sidecar_size -run '^(TestSizeGate|TestPageLegSizeGate|TestPageProgramSizeGate)' ./check

# §18.10's size spike for the sidecar_page leg (check/page_leg_spike_test.go): ur.io's page Worker's main
# with the full connect client and with a C17-shaped one, unstripped and stripped, each started in Node,
# and a tool-using turn's linear memory. It needs node and the sibling sdk and connect. With
# SIDECAR_REGENERATE_PAGE_LEG_SPIKE=1 in the environment, and the reason for a new baseline in
# SIDECAR_PAGE_LEG_SPIKE_REASON, it rewrites check/testdata/page_leg_spike.json,
# whose figure sets the gate check's settings hold; without it, it measures and logs the drift.
page-leg-spike:
	$(GO) test -count=1 -v -timeout $(TEST_TIMEOUT) -tags sidecar_check,sidecar_size -run '^TestPageLegSpike$$' ./check

# The ios_extension legs' list, check/testdata/ios_extension_leg.txt, against the forwarding role's
# file closure, which check/legs_closure_test.go computes by compiling the legs round after round
# (DESIGN-DETAILS 4.2.3). It needs Xcode, as make size does, and make check holds the list as
# written. With SIDECAR_REGENERATE_IOS_EXTENSION_LEG=1 in the environment it rewrites the list.
ios-extension-leg:
	$(GO) test -count=1 -v -timeout $(TEST_TIMEOUT) -tags sidecar_check,sidecar_size -run '^TestIosExtensionLeg' ./check

# The search index's vectors on every leg this host has (SEARCH-M10-41; §22.9's Index determinism row, D-TEST-15):
# testdata/index/README.md's tests through the every-leg runner, darwin/arm64 natively, linux in a container of
# SIDECAR_LEGS_IMAGE, windows/amd64 compiled, js/wasm and the sidecar_http Worker in Node, the gomobile legs by the
# cells. It compiles the root's tests for each leg, so make check leaves it out; make check's own index rules, the
# x/text one among them, are check/'s, and go test runs the vectors under every runtime on this host.
index-vectors:
	$(GO) test -count=1 -v -timeout $(TEST_TIMEOUT) -tags sidecar_legs -run '^(TestIndexVectorLegsCoverEveryTarget|TestIndexVectorsOnEveryLeg)$$' ./sidecartest/legs

# What apps build Go apps with (DESIGN-COMPUTE §58.3, §58.10): Go's compiler and linker as one program, natively for
# GO_APPS_NATIVE's desktops and as wasm, with the standard library, in the new folder GO_APPS_TOOLCHAIN. gotoolchain
# holds what it made to cmd/gotoolchain/toolchain.sum. The library has ur/, the package that Go apps call sidecar with.
# It has ur.io's driver too, go-build.wasm, which the sdk's TestGoAppEnginePage builds with.
GO_APPS_TOOLCHAIN ?= $(CURDIR)/build/go-apps
GO_APPS_NATIVE ?= $(shell $(GO) env GOHOSTOS)/$(shell $(GO) env GOHOSTARCH)

# Beside it, in GO_APPS_TOOLCHAIN-ur, this host's ur with the same compiler inside it (cli/gotool).
GO_APPS_UR ?= $(GO_APPS_TOOLCHAIN)-ur/ur$(shell $(GO) env GOEXE)

go-apps-toolchain:
	$(GO) run ./cmd/gotoolchain build -native "$(GO_APPS_NATIVE)" -bridge ur -driver cmd/goappbuild -out "$(GO_APPS_TOOLCHAIN)"
	$(GO) run ./cmd/gotoolchain embed -toolchain "$(GO_APPS_TOOLCHAIN)" -into cli/gotool -out "$(GO_APPS_TOOLCHAIN)-ur/overlay"
	cd cli && $(GO) build -trimpath -overlay "$(abspath $(GO_APPS_TOOLCHAIN))-ur/overlay/overlay.json" -o "$(abspath $(GO_APPS_UR))" ./ur

# goapp's tests with that toolchain: the native and the wasm compiler and ur give the same file (WASM-3), and Go apps run,
# wait and end as in Go (WASM-10). They need node 22, whose wasi module stands in for a web view's host, and minutes of
# compiling, so make check leaves them out.
go-apps-test: go-apps-toolchain
	GO_APPS_TOOLCHAIN="$(GO_APPS_TOOLCHAIN)" GO_APPS_UR="$(abspath $(GO_APPS_UR))" $(GO) test -count=1 -timeout $(TEST_TIMEOUT) -tags sidecar_go_toolchain ./goapp ./goappbuilder

proto:
	$(MAKE) -C protocol GO="$(GO)"

# The store suites on §22.4's local stack, which needs Docker, so make check leaves it out.
stack-test:
	GO="$(GO)" local/stack.sh test

# The rooms of an evaluation's measured agents on a Linux kernel (DESIGN-COMPUTE §41.19), in a container of Docker's.
rooms-test:
	GO="$(GO)" local/rooms.sh

# The tests that only a build with a tag of its own has, which ./... leaves out: those that this machine runs, and those
# that need a Linux kernel, in a container of Docker's.
tagged-test:
	GO="$(GO)" TEST_TIMEOUT="$(TEST_TIMEOUT)" local/tagged.sh

tagged-linux-test:
	GO="$(GO)" TEST_TIMEOUT="$(TEST_TIMEOUT)" local/tagged.sh --linux

# §22.7's list: the fenced block under **The list** in §2.8, byte for byte and comments included, at
# the top of the repository. check/metadata_list_test.go fails when the two differ, so a row changes
# in the design and comes here through this target, never by hand. It stops rather than write nothing
# when §2.8 holds no such block.
metadata:
	awk '/^\*\*The list\*\*/ { found = 1; next } found && /^```yaml$$/ { open = 1; next } open && /^```$$/ { exit } open' \
		design/source/sections/02-TRUST.md > metadata_list.yml.new
	test -s metadata_list.yml.new
	mv metadata_list.yml.new metadata_list.yml

# The audit of every text this release's models read (DESIGN-COMPUTE §42.19): the weak prompt's count against its
# budget, the digest of each file read and the findings, which go into the release notes and fail nothing. The release
# keeps the report at RELEASE_AUDIT beside what it builds:
#
#	make release-audit RELEASE=v2026.12.22 RELEASE_AUDIT=/path/to/prompt-audit.json
release-audit:
	$(GO) run ./sidecartest/cmd/releaseaudit -source . -release "$(RELEASE)" -output "$(RELEASE_AUDIT)"
