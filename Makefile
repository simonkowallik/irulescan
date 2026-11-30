# irulescan: development, packages, container images and releases
#
#   make build | make test       build and test from source, no container tools needed
#   make macos-binary            release binary for macOS on Apple Silicon, build it on a Mac
#   make macos-verify            the same twice, in two directories: the two must be identical
#   make all                     apk packages and local container images (melange, apko)
#   make image-test              test the local container images
#   make release                 build, publish and sign a release, see "release" below
#   make release-rehearsal       the same against a local registry with throwaway keys
#   make update-tool-images      pin the newest tool images by digest (files/tool-images.mk)
#   make update-build-packages   pin the packages of the build environments and of the images
#   make linux-verify            build the packages twice and compare them
#
# melange, apko and cosign are used as installed. With CONTAINER_TOOLS=1 they run from their
# container images and only docker is needed, for example:  make all CONTAINER_TOOLS=1

LIBTCL_MELANGE_CONFIG := files/melange-libtcl-irulescan.yaml
IRULESCAN_MELANGE_CONFIG := melange.yaml
# Not tracked (.gitignore): local/ holds the maintainer's own files and is never regenerated,
# build/ holds everything built or downloaded and can always be deleted.
KEYS_DIR := local/keys
SIGNING_KEY := $(KEYS_DIR)/melange.rsa
PACKAGES_DIR := build/packages
ARTIFACTS_DIR := build/artifacts
CARGO := cargo

VERSION := $(shell sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n 1)
# image flavors, one files/apko-<flavor>.yaml each
FLAVORS := latest apiserver mcpserver dev
# name of the images "make irulescan" loads into the local docker: $(LOCAL_IMAGE):<flavor>-<arch>
LOCAL_IMAGE ?= irulescan

# --- tools ---
SUDO ?= sudo
MELANGE ?= melange
APKO ?= apko
COSIGN ?= cosign
DOCKER ?= docker
# registry logins for apko and cosign when they run in containers
DOCKER_CONFIG_FILE ?= $(HOME)/.docker/config.json
# MELANGE_IMAGE, APKO_IMAGE, COSIGN_IMAGE, WOLFI_BASE_IMAGE, REGISTRY_IMAGE: pinned by digest
include files/tool-images.mk
# empty: every architecture the configs list (x86_64 and aarch64)
ARCH ?=
ARCH_OPT := $(if $(ARCH),--arch $(ARCH))

ifeq ($(CONTAINER_TOOLS),1)
  SUDO :=
  # melange needs privileges for its build sandbox; what it writes belongs to root, see fix-owner
  MELANGE := $(DOCKER) run --rm --privileged -v $(CURDIR):/work -w /work $(MELANGE_IMAGE)
  # apko and cosign run as the calling user, with the registry logins of ~/.docker
  TOOL_RUN := $(DOCKER) run --rm --network host --user $(shell id -u):$(shell id -g) -e HOME=/tmp \
    -v $(CURDIR):/work -w /work \
    $(if $(wildcard $(DOCKER_CONFIG_FILE)),-e DOCKER_CONFIG=/docker-config -v $(DOCKER_CONFIG_FILE):/docker-config/config.json:ro)
  APKO := $(TOOL_RUN) $(APKO_IMAGE)
  COSIGN := $(TOOL_RUN) -e COSIGN_PASSWORD $(COSIGN_IMAGE)
  FIX_OWNER := $(DOCKER) run --rm -v $(CURDIR):/work --entrypoint chown $(WOLFI_BASE_IMAGE) \
    -R $(shell id -u):$(shell id -g) /work/$(PACKAGES_DIR)
else
  FIX_OWNER := true
endif

MELANGE_BUILD := $(SUDO) $(MELANGE) build --signing-key $(SIGNING_KEY) --out-dir $(PACKAGES_DIR) $(ARCH_OPT)
MELANGE_SIGN_INDEX := $(MELANGE) sign-index
DOCKER_LOAD := $(SUDO) $(DOCKER) load
APKO_BUILD := $(APKO) build $(ARCH_OPT)

ALL_IRULESCAN_TARGETS := $(foreach flavor,$(FLAVORS),irulescan-$(flavor))

.PHONY: all packages libtcl-irulescan-pkg libtcl-irulescan-pkg-build irulescan-pkg irulescan-pkg-build
.PHONY: sign-apkindex fix-owner irulescan $(ALL_IRULESCAN_TARGETS) image-test signing-keys clean
.PHONY: dev-lib build test macos-binary macos-verify set-version release release-rehearsal update-tool-images
.PHONY: update-build-packages linux-verify

all: packages irulescan

# --- development: build and test from source, without melange ---

# patched Tcl library, see files/build-libtcl.sh
build/tcl/dist/lib/libtcl-irulescan.a: files/build-libtcl.sh files/irulescan_tcl8.4.6.patch
	files/build-libtcl.sh

dev-lib: build/tcl/dist/lib/libtcl-irulescan.a

build: dev-lib
	$(CARGO) build --release --locked

test: build
	$(CARGO) test --release --locked
	cd tests && PATH="$(CURDIR)/target/release:$$PATH" ./run-tests.sh

# Release binary for macOS (Apple Silicon), built on a Mac in a contained, reproducible build
# (files/macos-build.sh). The assets step of files/release.sh puts it into
# build/artifacts/release/<version>/assets next to the Linux binaries; sha256sums.txt and its
# signature cover it. When "make release" runs on another machine, copy it to the same path there.
MACOS_BINARY := $(ARTIFACTS_DIR)/macos/irulescan-$(VERSION)-macos-arm64

macos-binary:
	files/macos-build.sh

# builds the macOS binary twice, in two directories, and compares them
macos-verify:
	files/macos-build.sh verify

# --- packages and container images ---

packages: libtcl-irulescan-pkg irulescan-pkg

fix-owner:
	@$(FIX_OWNER)

sign-apkindex: fix-owner
	@echo "Signing APK indexes..."
	@for arch_dir in $(PACKAGES_DIR)/*/; do \
		if [ -f "$$arch_dir/APKINDEX.tar.gz" ]; then \
			echo "Signing APK index for $$(basename $$arch_dir)..."; \
			$(MELANGE_SIGN_INDEX) "$$arch_dir/APKINDEX.tar.gz" --signing-key $(SIGNING_KEY); \
		fi; \
	done
	@$(FIX_OWNER)

libtcl-irulescan-pkg: libtcl-irulescan-pkg-build sign-apkindex

# The output directory is created first, as the calling user: melange runs as root (sudo or its
# container) and would otherwise create build/ for root, where apko and others cannot write.
libtcl-irulescan-pkg-build:
	@echo "Building libtcl-irulescan package..."
	mkdir -p $(PACKAGES_DIR)
	$(MELANGE_BUILD) $(LIBTCL_MELANGE_CONFIG)

irulescan-pkg: irulescan-pkg-build sign-apkindex

irulescan-pkg-build:
	@echo "Building irulescan package..."
	mkdir -p $(PACKAGES_DIR)
	$(MELANGE_BUILD) $(IRULESCAN_MELANGE_CONFIG)

# container images for the local docker
irulescan: sign-apkindex $(ALL_IRULESCAN_TARGETS)

define IRULESCAN_TEMPLATE
irulescan-$(1):
	@echo "Building irulescan $(1) container..."
	mkdir -p $(ARTIFACTS_DIR)/$(1)/
	$(APKO_BUILD) \
		--sbom-path $(ARTIFACTS_DIR)/$(1)/ \
		files/apko-$(1).yaml \
		$(LOCAL_IMAGE):$(1) \
		$(ARTIFACTS_DIR)/$(1)/irulescan-$(1).tar
	$(DOCKER_LOAD) < $(ARTIFACTS_DIR)/$(1)/irulescan-$(1).tar
endef

$(foreach flavor,$(FLAVORS),$(eval $(call IRULESCAN_TEMPLATE,$(flavor))))

image-test:
	tests/run-image-tests.sh $(LOCAL_IMAGE)

signing-keys:
	@echo "Generating signing keys..."
	#melange keygen --key-size 4096 $(SIGNING_KEY)
	mkdir -p $(KEYS_DIR)
	COSIGN_PASSWORD="" cosign import-key-pair --key=$(SIGNING_KEY) --output-key-prefix=$(KEYS_DIR)/cosign
	rm $(KEYS_DIR)/cosign.pub
	# relative, so that the link keeps working when the directory moves
	ln -s $(notdir $(SIGNING_KEY)).pub $(KEYS_DIR)/cosign.pub
	mkdir -p signkeys/
	cp $(SIGNING_KEY).pub signkeys/
	cp $(KEYS_DIR)/cosign.pub signkeys/

# --- release ---
#
# Everything happens on this machine, the signing keys (local/keys/melange.rsa and cosign.key)
# never leave it.
#
#   make set-version NEW_VERSION=x.y.z    then add the "## x.y.z" section to CHANGELOG.md, commit, push
#   make release                          check, packages, test, publish, sign, verify, assets, github
#   make release-<step>                   one step, e.g. release-check or release-sign (files/release.sh)
#
# Needs: docker login for every registry, gh auth login, and for aarch64 on an x86_64 machine
# qemu-user-static / binfmt emulation. "make release" can be repeated: it rebuilds and replaces
# the tags and release assets of the version, the digests it prints identify each build.
#
#   REGISTRIES="..."   image repositories to publish to
#   MOVING_TAGS=0      publish only the <version> tags, leave latest, apiserver, ... untouched
#   ARCH=x86_64        one architecture only

REGISTRIES ?= ghcr.io/simonkowallik/irulescan docker.io/simonkowallik/irulescan
COSIGN_KEY ?= $(KEYS_DIR)/cosign.key
COSIGN_PUB ?= signkeys/cosign.pub
MOVING_TAGS ?= 1
export VERSION FLAVORS REGISTRIES ARCH SIGNING_KEY COSIGN_KEY COSIGN_PUB MOVING_TAGS LOCAL_IMAGE APKO COSIGN REHEARSAL
export PACKAGES_DIR ARTIFACTS_DIR MACOS_BINARY

set-version:
	@test -n "$(NEW_VERSION)" || { echo "usage: make set-version NEW_VERSION=x.y.z"; exit 1; }
	# -i.bak and rm: sed -i without a suffix differs between GNU and BSD sed
	sed -i.bak 's/^version = ".*"/version = "$(NEW_VERSION)"/' Cargo.toml && rm -f Cargo.toml.bak
	sed -i.bak 's/^  version: [0-9].*/  version: $(NEW_VERSION)/' $(IRULESCAN_MELANGE_CONFIG) $(LIBTCL_MELANGE_CONFIG) \
		&& rm -f $(addsuffix .bak,$(IRULESCAN_MELANGE_CONFIG) $(LIBTCL_MELANGE_CONFIG))
	$(CARGO) metadata --format-version 1 > /dev/null
	@git diff --stat -- Cargo.toml Cargo.lock $(IRULESCAN_MELANGE_CONFIG) $(LIBTCL_MELANGE_CONFIG)

release:
	files/release.sh all

release-rehearsal:
	files/release-rehearsal.sh

# Pins the tool images by digest after their signatures verify; review the diff and rehearse.
update-tool-images:
	files/update-tool-images.sh

# Builds the packages twice in two scratch copies and compares them (ARCH=x86_64|aarch64)
linux-verify:
	files/linux-verify.sh

# Pins every package of the melange build environments and of the images; review the diff and rehearse.
update-build-packages:
	files/update-build-packages.sh

release-%:
	files/release.sh $*

# for scripts: the command line of a tool as configured above
print-tool-%:
	@echo $($*)

clean:
	@echo "Cleaning up project..."
	$(CARGO) clean
	rm -rf $(PACKAGES_DIR)
	rm -rf $(ARTIFACTS_DIR)
	@echo "Cleanup complete."
