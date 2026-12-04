# signkeys

Public keys to verify irulescan releases: the container images, the release files and the apk packages.

## Files

- `cosign.pub`: cosign public key, verifies the container images and `sha256sums.txt` of the release files
- `melange.rsa.pub`: RSA public key of the apk packages built with melange
- `cosign.pub.asc`, `melange.rsa.pub.asc`: the two keys, signed with GPG by Simon Kowallik
  (key `35BDB21E192D6C6F0E5484F56D14D74F437A2252`)

The commands below run in this directory, or with the path to the key.

## Verifying the keys

The `.asc` files contain the key and its signature. `gpg --decrypt` checks the signature and prints the
key, which must equal the file next to it:

```bash
gpg --decrypt cosign.pub.asc | cmp - cosign.pub && echo "cosign.pub: same key"
gpg --decrypt melange.rsa.pub.asc | cmp - melange.rsa.pub && echo "melange.rsa.pub: same key"
```

## Verifying Container Images

Images are signed with cosign 3 (from 3.1.0 on), in the bundle format of Sigstore. Verify them with
cosign 3 or later; cosign 2 reports `no signatures found`, also with `--new-bundle-format`.

```bash
cosign verify --key cosign.pub ghcr.io/simonkowallik/irulescan:3.1.0
cosign verify --key cosign.pub docker.io/simonkowallik/irulescan:3.1.0-mcpserver
```

Every tag works, the version tags (`3.1.0`, `3.1.0-apiserver`, `3.1.0-mcpserver`, `3.1.0-dev`) and the
moving ones (`latest`, `apiserver`, `mcpserver`, `dev`). The release notes list the digest of every image:
verify `ghcr.io/simonkowallik/irulescan@sha256:<digest>` to check exactly that image, and use the same
reference to run it. The signature covers the image index and the image of every architecture.

Without cosign installed, its container image does the same:

```bash
docker run --rm -v "$PWD:/keys:ro" cgr.dev/chainguard/cosign verify --key /keys/cosign.pub \
    ghcr.io/simonkowallik/irulescan:3.1.0
```

### Example Verification Output

```
Verification for ghcr.io/simonkowallik/irulescan:3.1.0 --
The following checks were performed on each of these signatures:
  - The cosign claims were validated
  - Existence of the claims in the transparency log was verified offline
  - The signatures were verified against the specified public key
```

followed by the signed claims as JSON, here formatted with `yq -oyaml -pjson`:

```yaml
- critical:
    identity:
      docker-reference: ghcr.io/simonkowallik/irulescan:3.1.0
    image:
      docker-manifest-digest: sha256:164704f238fddf1d8279b9100e81535160f6002bb8d681243bf8a4d9258d60b0
    type: https://sigstore.dev/cosign/sign/v1
  optional: {}
```

`docker-manifest-digest` is the digest of the image index, as in the release notes.

## Verifying Release Files

Releases from 3.1.0 on attach the file `sha256sums.txt` with the checksums of all release files (the
statically linked binaries for Linux, the binary for macOS and the package archives) and its signature
`sha256sums.txt.cosign.bundle`. Download them next to the files to check, for example with
`gh release download 3.1.0 --repo simonkowallik/irulescan`:

```bash
cosign verify-blob --key cosign.pub --bundle sha256sums.txt.cosign.bundle sha256sums.txt
sha256sum --check --ignore-missing sha256sums.txt       # macOS: shasum -a 256 --check --ignore-missing sha256sums.txt
```

The first command verifies that the checksums were signed with the cosign key (cosign 2 works too), the
second that the downloaded files match them.

## Verifying apk Packages

`x86_64.tgz` and `aarch64.tgz` contain an apk repository of the architecture: the packages and their
signed index `APKINDEX.tar.gz`, signed with `melange.rsa.pub`. In a Wolfi container:

```bash
docker run --rm -v "$PWD:/r:ro" --entrypoint sh cgr.dev/chainguard/wolfi-base -c '
    cp /r/melange.rsa.pub /etc/apk/keys/ && tar -xzf /r/x86_64.tgz -C /tmp && apk verify /tmp/x86_64/*.apk'
```

Every package is reported with `0 - OK`. The archives of 3.1.0, packed on macOS, also contain hidden
`._*.apk` files: macOS file attributes, not packages. apk does not read them, they can be deleted.
