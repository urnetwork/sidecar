# ur's release build (DESIGN.md §4.10; REPO-M1-01): the six targets, CGO_ENABLED=0 -trimpath, with
# GOEXPERIMENT=greenteagc and -ldflags "-w -s" as build/all/run.sh's sn_cli_release builds release
# binaries (plan-REPO-small-readings #13). Build info survives both, and make check's
# TestHygieneReleaseBinary reads it. build/all/build-ur.sh runs `make build OUT=<directory>`; each
# binary lands at <directory>/<os>/<arch>/ur, with .exe on windows, since go build -o adds no suffix to
# a named output. GOFLAGS is set here rather than taken from the caller, so no tag reaches a release
# leg through it. The version comes from the release's sed of sidecar.go (§4.9), never from here.

GO ?= go
OUT ?= build
TARGETS ?= darwin/amd64 darwin/arm64 linux/amd64 linux/arm64 windows/amd64 windows/arm64
# ur-engine, the local engine's helper (DESIGN-COMPUTE §6.5, D-INFER-2; QD-1401), built with the ur_engine tag, which
# selects the root's engine files, for the same six targets. `make engine OUT=<directory>` lands each at
# <directory>/<os>/<arch>/ur-engine, .exe on windows, beside that target's ur.
ENGINE_TARGETS ?= darwin/amd64 darwin/arm64 linux/amd64 linux/arm64 windows/amd64 windows/arm64

# ur-tun-helper, the root program that opens ur tun's tunnel (DESIGN.md §17.11.1), for the systems that have it. `make
# tun-helper OUT=<directory>` lands each at <directory>/<os>/<arch>/ur-tun-helper, beside that target's ur. Windows' is a
# program of its own, ur-tun-helper.exe, beside which a release has the pinned wintun.dll (owner decision 1704).
TUN_HELPER_TARGETS ?= darwin/amd64 darwin/arm64 linux/amd64 linux/arm64 windows/amd64 windows/arm64

# What apps and ur build Go apps with (DESIGN-COMPUTE §58.3; Q-WASM-9): `make go-apps OUT=<directory>` makes the toolchain
# in <directory>/go-apps, a folder that isn't there yet, which the apps and ur.io take go-tool.wasm and the library from.
# It also has go-build.wasm, the driver as a program for ur.io (cmd/goappbuild). `make build GO_APPS=<directory>` puts the
# same compiler and library inside every ur (gotool), so nothing lies beside ur for it: it writes an overlay for go build
# to <OUT>/ur-overlay first, anew each time. That names files by their paths in this checkout, so it belongs to build and
# not to go-apps, whose folder may come from anywhere. A release's ur always has both, so build stops without GO_APPS;
# GO_APPS=none builds a ur that builds no Go apps, as an enclave's is. All of it comes from the pinned Go release, ur/ and
# goapp/, and what is Go's own is held to toolchain.sum. The root module is above this one in development and in v2026/
# beside it on a release branch (§4.9).
GO_APPS ?=
GO_APPS_ROOT ?= $(patsubst %/cmd/gotoolchain/main.go,%,$(firstword $(wildcard ../v*/cmd/gotoolchain/main.go ../cmd/gotoolchain/main.go)))
.PHONY: build engine tun-helper try-linux enclave go-apps

build:
	@test -n "$(GO_APPS)" || { echo "make build: name the OUT of make go-apps in GO_APPS, or GO_APPS=none" >&2; exit 2; }
	$(if $(filter none,$(GO_APPS)),,rm -rf "$(abspath $(OUT))/ur-overlay" && cd "$(GO_APPS_ROOT)" && env GOFLAGS=-mod=readonly GOWORK=off $(GO) run ./cmd/gotoolchain embed \
		-toolchain "$(abspath $(GO_APPS))/go-apps" -into "$(CURDIR)/gotool" -out "$(abspath $(OUT))/ur-overlay")
	@set -e; for target in $(TARGETS); do \
		os=$${target%/*}; arch=$${target#*/}; suffix=; \
		if [ "$$os" = windows ]; then suffix=.exe; fi; \
		echo "ur $$os/$$arch"; \
		env GOFLAGS=-mod=readonly GOWORK=off GOTOOLCHAIN=local CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch GOEXPERIMENT=greenteagc \
			$(GO) build -trimpath $(if $(filter none,$(GO_APPS)),,-overlay "$(abspath $(OUT))/ur-overlay/overlay.json") \
			-ldflags "-w -s" -o "$(OUT)/$$os/$$arch/ur$$suffix" ./ur ; \
	done

engine:
	@set -e; for target in $(ENGINE_TARGETS); do \
		os=$${target%/*}; arch=$${target#*/}; suffix=; \
		if [ "$$os" = windows ]; then suffix=.exe; fi; \
		echo "ur-engine $$os/$$arch"; \
		env GOFLAGS=-mod=readonly GOWORK=off GOTOOLCHAIN=local CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch GOEXPERIMENT=greenteagc \
			$(GO) build -trimpath -tags ur_engine -ldflags "-w -s" -o "$(OUT)/$$os/$$arch/ur-engine$$suffix" ./ur-engine ; \
	done

tun-helper:
	@set -e; for target in $(TUN_HELPER_TARGETS); do \
		os=$${target%/*}; arch=$${target#*/}; suffix=; source=./ur-tun-helper; \
		if [ "$$os" = windows ]; then suffix=.exe; source=./ur-tun-helper/windows; fi; \
		echo "ur-tun-helper $$os/$$arch"; \
		env GOFLAGS=-mod=readonly GOWORK=off GOTOOLCHAIN=local CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch \
			$(GO) build -trimpath -ldflags "-w -s" -o "$(OUT)/$$os/$$arch/ur-tun-helper$$suffix" $$source ; \
	done

# What cli/ur-tun-helper/try-on-linux.sh needs on a computer with no Go: `make try-linux OUT=<directory> ARCH=<arm64|amd64>`
# puts it there with the script, in one folder to copy.
ARCH ?= $(shell go env GOARCH)
try-linux:
	mkdir -p "$(OUT)"
	cp ur-tun-helper/try-on-linux.sh ur-tun-helper/units/* "$(OUT)/"
	@set -e; for part in "build -trimpath -o $(OUT)/ur-tun-helper ./ur-tun-helper" "build -o $(OUT)/try ./ur-tun-helper/try" \
		"test -c -o $(OUT)/kernel ./ur-tun-helper" "build -gcflags=-N -o $(OUT)/ur ./ur"; do \
		env GOFLAGS=-mod=mod CGO_ENABLED=0 GOOS=linux GOARCH=$(ARCH) $(GO) $$part; \
	done

# The enclave image's ur (enclave/image/README.md), with the tag that puts the daemon's guest in it, at
# <directory>/linux/amd64/ur-enclave. It builds no Go apps. build/enclave/inputs.sh runs it.
enclave:
	env GOFLAGS=-mod=readonly GOWORK=off GOTOOLCHAIN=local CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOEXPERIMENT=greenteagc \
		$(GO) build -trimpath -tags ur_enclave -ldflags "-w -s" -o "$(OUT)/linux/amd64/ur-enclave" ./ur

go-apps:
	cd "$(GO_APPS_ROOT)" && env GOFLAGS=-mod=readonly GOWORK=off $(GO) run ./cmd/gotoolchain build \
		-bridge ur -driver cmd/goappbuild -out "$(abspath $(OUT))/go-apps"
