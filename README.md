# catalog

Argo Workflows `WorkflowTemplate`s for dagweave. Each
item does one job, such as posting to Slack, building an image or waiting for an approval, and
a dagweave workflow calls it with `templateRef`. Any Argo Workflows install can use the
templates directly too: `kubectl apply -f catalog/<item>/template.yaml`.

dagweave pins a commit of this repository and vendors the items at that commit, so a change
here reaches dagweave only when dagweave moves its pin.

## Layout

```
catalog/<item-id>/
  template.yaml        the WorkflowTemplate; metadata.name is the item id
  metadata.yaml        title, description, category, version, minDagweaveVersion,
                       imageRefs, optional keywords and localSupport, changelog
  config.schema.json   JSON Schema for the item's parameters, one property per
                       input parameter of the entrypoint template
  Dockerfile           only for an item whose image has to be built
  test/inputs.yaml     parameters and test tier for hack/verify-catalog.sh
  test/expected.yaml   the phase a full-tier run has to reach
archive/<item-id>/      templates of versions older than this repository, one
                       <version>.yaml each, so the site can still install them
hack/                  the checks, the CVE scan and the test harness
```

## Versions

Each item has its own semver `version` in `metadata.yaml`. Bump it for any change to the
template, the schema or an image, and add a changelog entry, newest first. The version also
appears as the `dagweave.io/catalog-version` annotation in `template.yaml`, and the category
as `dagweave.io/catalog-category`. An item that cannot run on Dagweave Local says so in
`localSupport` and in matching `dagweave.io/local-support` annotations on its entrypoint
template.

`make check` fails if any of these copies disagree. Run it before opening a pull request.

## Images

Templates pin every image by digest, with the tag in a comment above it:

```yaml
# curlimages/curl:8.23.0
image: curlimages/curl@sha256:3fb7e13e...
```

`metadata.yaml` lists the same refs under `imageRefs`, and `make check` fails if the two
files name different images, a ref has no digest, or the tag comment is missing. Without that
comment Renovate cannot update the image.

Prefer a tag with a version in it. The kubectl, python, node and postgres items run Chainguard
images, which publish only `latest` and `latest-dev` for free and carry far fewer CVEs than
the versioned alternatives. When the site is built, `hack/image-versions.sh` reads the version
inside each image pinned under such a tag, and the item page shows it beside the tag.

Most items run a public image as it is. An item gets a Dockerfile only when no public image
has what it needs. `sql-to-s3` is the only one so far. The `publish-images` workflow builds
those images and pushes them to `ghcr.io/dagweave/catalog/<item-id>:<version>`.

## Renovate

[Renovate](https://docs.renovatebot.com/) updates the pinned images in `template.yaml` and
`metadata.yaml` together, and the base image of each Dockerfile. Minor, patch and digest
updates share one pull request a day, and each major gets its own. A pull request merges
itself once every check passes. `renovate.json` holds back helm 4 and MySQL 9 and later.

## Image CVE gate

`hack/scan-images.sh` scans every pinned image with [trivy](https://trivy.dev/) and fails on
a CRITICAL or HIGH CVE that has a fix upstream. CVEs with no fix are printed and do not fail
the run.

It judges the two halves of each image separately. CVEs in OS packages (apk, deb, rpm) usually
go away with a new digest, so a pin whose tag has moved on gets repinned. CVEs in vendored
code, such as Go binaries or npm and pip trees, stay until upstream rebuilds, which may never
happen.

A half that fails only for want of a record, and that only a publisher rebuild can clear, warns
as `REBUILD-ONLY` and does not fail the run. Its ref has to be the head of its tag, no newer tag
in its major can exist and, on a pull request, the digest it replaced must have had every one of
its IDs. Anything a change here could clear still fails: a repin, a newer tag, a pin behind its
tag, or a bump that adds findings. The nightly `sweep` job (hack/refresh-images.sh) repins every pin behind its tag, writes a
90-day record for each rebuild-only half and opens or updates one pull request with the result, queued
to auto-merge. The scheduled run never runs the gate itself, so a new advisory is a pull request and not a
red build; a pull request, a push to main and a manual run still gate. A finding it cannot clear is one open
issue labelled `image-scan`. It needs the `RECORDS_PR_TOKEN` secret for the pull request to get verify and cla.

A pin its tag has moved past is a repin Renovate should open and merge. While the tag's current
image is under 72 hours old (`REPIN_GRACE_HOURS`) the finding warns as `REPIN-PENDING`. Past that,
or when the image's age can't be read, it fails as `REPINNABLE` or `OS-REPINNABLE`.

A finding that can't be fixed yet needs a record in `hack/image-cve-exceptions.txt`. A record
covers one digest, sets a ceiling or an exact list of CVE IDs, and has a review date. The
header of that file has the format and every way a record can fail. Counts are distinct CVE
IDs, so an advisory found in nine binaries counts once.

```bash
make scan-images                       # every image; needs trivy, and crane for OS records
make scan-images IMAGES="ref ref"      # some of them
make scan-changed BASE=origin/main     # only the images this branch changes
```

## Testing on Argo (`verify-catalog`)

`hack/verify-catalog.sh` applies the templates to a cluster running Argo Workflows, creates
placeholder Secrets for any the items reference, runs one Workflow per item and sorts each
result:

| Result | Meaning |
|--------|---------|
| `RUN-OK` | the Workflow succeeded |
| `SUSPEND-OK` | it stopped at a suspend step, as an approval item should |
| `EXPECTED-FAIL` | the container ran and an outside service refused it (401, 403, DNS) |
| `BROKEN` | Argo rejected the template or parameters, or the container never started |
| `ASSERT-FAIL` | a full-tier item did not reach the phase in `test/expected.yaml` |
| `SLOW`, `INFRA` | no result in time, or the pod was evicted; printed, and the run still passes |

`BROKEN` and `ASSERT-FAIL` fail the run. A `tier: smoke` item only has to apply and start,
because getting further would need real credentials. A `tier: full` item has to reach its
expected phase. The script removes what it created when it exits.

```bash
export KUBECONFIG=...                  # a cluster with Argo Workflows in namespace argo
make verify-catalog                    # every item
make verify-catalog ITEMS="json-transform s3-upload"
KEEP=1 ./hack/verify-catalog.sh json-transform     # leave the Workflows for debugging
```

`CAP_SECONDS`, `SUSPEND_GRACE`, `BATCH`, `SKIP_APPLY`, `ARGO_NS` and `CONTROLLER_NS`
change the timeout, the batch size and the namespaces.

## CI

All of it runs on GitHub Actions:

- `checks` runs `make check`, scans the images (the ones a pull request changes, or all of
  them on `main` and daily) and builds each Dockerfile for amd64 and arm64.
- `verify` runs the changed items on Argo Workflows in a k3d cluster.
- `publish-images` is started by hand and pushes item images to ghcr.io.

## Licence

GNU Affero General Public License, version 3. See [LICENSE](LICENSE). Contributors sign the [CLA](CLA.md) in their first pull request. To report a vulnerability, see [SECURITY.md](SECURITY.md).
