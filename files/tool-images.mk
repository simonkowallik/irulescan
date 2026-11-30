# Container images of the build tools, pinned by digest. Written by files/update-tool-images.sh
# (make update-tool-images), do not edit by hand. A value given on the command line or in the
# environment still wins.
# Chainguard images: signature verified for https://github.com/chainguard-images/images/.github/workflows/release.yaml@refs/heads/main
MELANGE_IMAGE ?= cgr.dev/chainguard/melange:latest@sha256:5bfe28fbe3770bdf4c9a953f670f6afa08fbb07f1597a70c255b765e97a60299
APKO_IMAGE ?= cgr.dev/chainguard/apko:latest@sha256:627d5cb31ef831748e2ae3528a0d7760276f823a6efc4f31b3a4cb87223fee73
COSIGN_IMAGE ?= cgr.dev/chainguard/cosign:latest@sha256:5a0483b9f2b69ce8a2097f090e54a23d5db713ef8ae878a5e18aff96aadec95c
WOLFI_BASE_IMAGE ?= cgr.dev/chainguard/wolfi-base:latest@sha256:f451ed0bb366a673c00f8c785c525714aee443096c7e2376b7b98aa0b74c88d7
# local registry of the rehearsal, digest only (no cosign signature)
REGISTRY_IMAGE ?= docker.io/library/registry:2@sha256:a3d8aaa63ed8681a604f1dea0aa03f100d5895b6a58ace528858a7b332415373
