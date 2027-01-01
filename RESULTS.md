# Shared CI and security scan: results (ECM-24)

2026-12-24. How to use it: [README.md](README.md). Local tests ran on the PC, everything else on GitHub-hosted runners.

Until 2027-01-01 this lived in the private repo `infra`, as `ci/` and with tags of its own, `v1.0.0` to `v2.0.0`. Everything up to
the section "Moved to this repo" was measured there: version numbers, `infra` and paths such as `ci/scan` mean that repo. Runs in
private repos open only for members.

## Result

- One reusable workflow, `.github/workflows/security-scan.yml`, runs in `infra`, `pricing`, `search` and `contracts`. It
  works between private repos on the Free plan; the only setting is Actions access of `infra`: "accessible from
  repositories in the organization".
- It needs no account, no secret and no paid feature. Its token can only read the calling repo.
- Each check was red on a planted problem and is green on `main`.

## Proof

| Run | Result |
|---|---|
| [pricing, planted problems](https://github.com/chienhalan5000-ecm/pricing/actions/runs/51515169600) | Red in all six checks, see below |
| [contracts, breaking change](https://github.com/chienhalan5000-ecm/contracts/actions/runs/51515782586) | Red: `version` became optional |
| [infra relay](https://github.com/chienhalan5000-ecm/infra/actions/runs/51513986272) | Green: `relay/test/run.sh` works on a GitHub runner, 435 s |
| [infra images](https://github.com/chienhalan5000-ecm/infra/actions/runs/51513986313) | Green |
| [pricing security](https://github.com/chienhalan5000-ecm/pricing/actions/runs/51514253502), [ci](https://github.com/chienhalan5000-ecm/pricing/actions/runs/51514252884) | Green |
| [search security](https://github.com/chienhalan5000-ecm/search/actions/runs/51514262639), [ci](https://github.com/chienhalan5000-ecm/search/actions/runs/51514262068) | Green |

    FAIL  secrets: proof/settings.ts:2 github-pat
    FAIL  dependencies: lodash 4.17.20 GHSA-35jh-r3h4-6jhm, CVSS 7.2; GHSA-r5fr-rjxr-66jc, CVSS 8.1
    FAIL  code: proof/login.ts:3 ecm-ts-jwt-none
    FAIL  dockerfiles: proof/Dockerfile:1 DS-0002 Image user should not be 'root'
    FAIL  pins: actions/checkout@v7 without commit SHA; alpine:3.10 without digest
    FAIL  image proof: apk-tools 2.10.6-r0 CVE-2021-36159 critical, fixed in 2.10.7-r0

The planted token was random text in the form of a GitHub token. Both branches are deleted.

Also tried locally: an exception with an end date works and stops working after that date (OSV-Scanner); a tool with a
wrong checksum gives `ERROR` and exit code 2, not a clean result.

Three mistakes that only the proof runs showed, now fixed:

- The comparison in `contracts` was skipped on every pull request, and the run was green. In a workflow condition GitHub
  takes a missing value and the text `000...` for equal.
- An example in a comment of `accepted-breaks.txt` counted as an accepted change. The file has no comments now.
- Betterleaks reads every branch by default, so a secret on one branch would turn `main` red. It reads `HEAD` now.

## What fails and what is reported

The rule: a build fails only for something the author can and should fix now. Otherwise people learn to ignore red.

| Check | Decision | Why |
|---|---|---|
| Secrets | Everything fails | Few false alarms (13 findings in three repos, 10 values, all known), and a missed one is expensive |
| Dependencies | CVSS 7 and up, and malicious packages, fail | We choose these versions ourselves. Go entries often have no score; `govulncheck` in the CI of the Go code decides by what is really called |
| Code | Severity error with medium or high confidence fails | On our code, the public rules gave 33 security findings outside `labs`; all were harmless. The 18 warnings with low confidence are not even shown |
| Dockerfiles | High and critical fail | One line fixes them |
| Pins | Everything fails | Cheap to fix, and the attack is real: `trivy-action`, March 2026 |
| Images | Critical with a fix fails, high is reported | Today the image of dbmate has 11 high ones with a fix. dbmate 2.39.0 is the newest release, so we can only wait |

False alarms are allowed by the SHA-256 of the exact value in `.github/scan/betterleaks-ignore`, each with a reason. The
same file with another password in it still fails.

`labs/` in `infra` is skipped, except by the secret scan: finished experiments, never deployed.

## Options

| Question | Chosen | Not chosen |
|---|---|---|
| Sharing | Reusable workflow plus a composite action in `infra`. The action brings `scan.py` along; a workflow alone could not read files of `infra` | A copy in 18 repos: 18 changes for each update |
| Version of the shared workflow | A tag, since ECM-62 (ADR 0027): a repo takes a new version by its own pull request | `@main`, used until ECM-62: a mistake on `main` of `infra` turned every repo red. A commit SHA: hard to read which version it is |
| Code patterns | Opengrep 2.2.0 (LGPL 2.1): one file with a checksum | Semgrep CE: same engine and licence, but a Python package with many dependencies |
| Rules | `semgrep/semgrep-rules` at a fixed commit. Its licence allows free use "for your own internal business purposes", without an account, and forbids passing the rules on. So they are downloaded and not copied into a repo | `opengrep-rules`: archived. Trail of Bits: AGPL |
| Tools | Release files with a SHA-256 in `scan.py` | Marketplace actions: one more party to trust, and `trivy-action` was the one that was attacked |
| Pins | About 50 lines in `scan.py` | zizmor: good for workflows, does not read Dockerfiles or compose files. GitHub has a setting that requires SHAs, for actions only |
| Runner | `ubuntu-slim` for everything without Docker: 0.002 instead of 0.006 USD per minute | |

The public rules find injection in Go and PHP code, but missed the same mistakes in TypeScript written the NestJS way
(`exec('ls ' + name)`, a JWT with algorithm `none` behind an `import`). `scan/rules/ecm.yaml` has rules of our own for
that, with a test.

Checked on 2026-12-24: the signatures of Betterleaks 2.0.3, Opengrep 2.2.0 and Trivy 0.77.0 (cosign) belong to the
release workflows of their repos. OSV-Scanner 2.8.0 matches its published checksum; its provenance file was not checked.
OSV-Scanner 2.8.1 is two days old, so 2.8.0 is used.

## Minutes

The Free plan includes 12 USD per month, which is 2,000 minutes on the normal runner. Each job is rounded up to a minute.
GitHub's usage report shows `ubuntu-slim` at 0.002 USD and a net amount of 0. Below, everything is converted to normal
minutes.

Measured, in seconds: `security` source 17 to 45, images 45 (pricing) and 109 (search); `ci` 64 (pricing), 498 and 575
(search), 17 (contracts), 18 (infra); relay 435.

**Weekly scan, 18 repos:** 18 slim jobs, 16 image jobs of 2 minutes and the images of `infra`: 40 minutes a week, **173 a
month, 9% of the budget**. A daily scan without images would cost about the same on top (182). The baseline document asks
for daily; weekly is what this ticket chose. GitHub's Dependabot alerts would tell us within a day, without minutes; that is a
setting per repo and the owner's decision.

**One pull request**, assuming three pushes and the merge, so four runs:

| Repo | Per run | Per pull request | Of this, the scan |
|---|---|---|---|
| like `pricing` | 3.3 | 13 | 5 |
| like `search` | 12.3 | 49 | 9 |
| `contracts`, or documents in `infra` | 0.7 | 3 | 1 |
| `relay/` in `infra` | 10.7 | 43 | |

After the weekly scan, a month has room for about 137 pull requests like `pricing` or 37 like `search`. Five Go services
and most consumers will look like `search`, so **the tests are what will use up the budget, not the scan**. ADR 0003 looks
at this again at 80%.

Already done: `ci.yml` of `pricing` and `search` skips commits that change only Markdown, and the image is built once
(in the scan) instead of twice.

`search` needs 8 to 10 minutes: containers 73 to 79 s, linters 99 to 136 s, tests 318 to 361 s, of which 247 to 267 s is running
and the rest compiling. Proposals, none of them done or measured:

1. Keep the Go build cache between runs (volume `ecm-dev-search-test-go`). Linters and compiling start from zero today;
   a guess is 2 to 3 minutes less.
2. Do not run `ci.yml` again on `main` when the pull request already ran on the same content: one run of four less. This is
   only safe when nobody pushes to `main` directly.
3. The tests run one after the other and mostly wait for outages and timeouts. Running them in parallel would save the
   most, but changes the tests, so it needs its own ticket.

## Called by tag, and the shared CI for NestJS and Go (ECM-62)

2026-12-26. Tried from branches of three repos before the first tag; the runs called this branch instead of a tag.

| Run | Result |
|---|---|
| `pricing` [ci](https://github.com/chienhalan5000-ecm/pricing/actions/runs/51924376259), [security](https://github.com/chienhalan5000-ecm/pricing/actions/runs/51924376065) | Green, same steps, 37 of 37 tests as before. 97 s, before 101 s |
| `search` [ci](https://github.com/chienhalan5000-ecm/search/actions/runs/51924389151), [security](https://github.com/chienhalan5000-ecm/search/actions/runs/51924388568) | Green, same steps and test packages. 573 s, before 580 s |
| `seller` [ci](https://github.com/chienhalan5000-ecm/seller/actions/runs/51924401608), [security](https://github.com/chienhalan5000-ecm/seller/actions/runs/51924402054) | Green, same steps. 323 s, before 312 s |
| [A changed migration](https://github.com/chienhalan5000-ecm/pricing/actions/runs/51924449700) | Red in `nestjs.yml`: `write a new migration instead of changing: ...` |
| [Image build with a key and a token](https://github.com/chienhalan5000-ecm/pricing/actions/runs/51924875843) | Image `proof` built: `ssh-keygen` accepted the key and it was the right one, the token read a private repo. Image `proof leak` printed both and failed on purpose: neither is in the log |
| [A mistake in `infra`](https://github.com/chienhalan5000-ecm/pricing/actions/runs/51925102892) | Two calls in one run: by tag green, by the branch with the mistake red |

- **`$/ci/scan`** means "this repo at the commit of this file" (GitHub, 2026-07-30, runner 2.336.0 or newer). So a tag runs the scan of
  that tag, no version is written inside `infra`, and a pull request of `infra` tests its own scan. Before, it tested the one on `main`.
- `gh secret set` drops the last line break of a key, and ssh refuses such a key. `scan.py` puts it back.
- The key of the proof was made for it and opened nothing. Key, branches and tag of the proof are deleted.
- `docker build --quiet` does not show what a failed step printed. That keeps secrets out of the log, but also hides messages such as
  `E401` of npm. Build the image on the PC to see them.

### The six repos on `v1.0.0`

2026-12-26, runs of the pull requests, all merged. The job log names `nestjs.yml@refs/tags/v1.0.0`, and `ci/migrations` comes from that tag.

| Repo | Run | Result | Minutes per round |
|---|---|---|---|
| `pricing` | [ci](https://github.com/chienhalan5000-ecm/pricing/actions/runs/51931302094) | Green, 42 of 42 tests | 3.3 |
| `catalog` | [ci](https://github.com/chienhalan5000-ecm/catalog/actions/runs/51931379154) | Green, 42 of 42 tests | 3.3 |
| `search` | [ci](https://github.com/chienhalan5000-ecm/search/actions/runs/51931318447) | Green in the second attempt, see below | about 12 |
| `seller` | [ci](https://github.com/chienhalan5000-ecm/seller/actions/runs/51931335720) | Green, same steps | 9.3 |
| `storefront-web` | [security](https://github.com/chienhalan5000-ecm/storefront-web/actions/runs/51931380161) | Green | 7.3 |
| `contracts` | [security](https://github.com/chienhalan5000-ecm/contracts/actions/runs/51931378424) | Green | 0.7 |

One round of all six is about 36 minutes, 72 with the run on `main`. Two red runs did not come from the shared CI:

- `search`, `TestErrorsAreProblemsWithoutInternals`: the test reads the log of the service right after the answer, but a goroutine of the
  test copies that log and was not done. The log had the right line. Fixed, see below.
- `pricing`, scan on `main`: Docker Hub answered 502 for the image of dbmate. The second attempt was green.

### `v1.1.0`: `pins` refuses a call without a version

2026-12-26. The scan of the tag, run on the files of the six repos: the commit before they moved is refused (`security-scan.yml@main`),
`main` with `v1.0.0` passes. A branch name and `@v1` are refused too, a full commit SHA passes (`ci/scan/test_scan.py`). No repo
calls `v1.1.0` yet; `infra` runs the same files from its own commit.

### The test of `search` that was red now and then

`TestErrorsAreProblemsWithoutInternals` waits up to 5 seconds for the log line. Runs on the PC, on a copy of the repo:

| Case | Old test | New test |
|---|---|---|
| The copy of the log is 300 ms late | Red | Green |
| Nothing changed, 10 runs | | Green, 10 of 10 |
| The service does not log the cause | | Red |
| The service logs without the trace id | | Red |

## The five checks of Go repos (ECM-81)

2026-12-31. `go/check.sh` instead of five lines in `test/run.sh` of each repo. Runs on GitHub, each repo calling this version from a branch:

| Run | Result |
|---|---|
| [search](https://github.com/chienhalan5000-ecm/search/actions/runs/52907075887), [go-platform](https://github.com/chienhalan5000-ecm/go-platform/actions/runs/52907093506), [outbox](https://github.com/chienhalan5000-ecm/outbox/actions/runs/52907083364) with its two modules | Green |
| go-platform with [wrong format](https://github.com/chienhalan5000-ecm/go-platform/actions/runs/52907104407), [a wrong `Sprintf`](https://github.com/chienhalan5000-ecm/go-platform/actions/runs/52907111568), [an unused module in `go.mod`](https://github.com/chienhalan5000-ecm/go-platform/actions/runs/52907120555), [an unused function](https://github.com/chienhalan5000-ecm/go-platform/actions/runs/52907137642), [a call into `jwt-go` 3.2.0](https://github.com/chienhalan5000-ecm/go-platform/actions/runs/52907173373) | Red, each time in the check meant for it |

On the PC also: a problem in a second module, a repo without `go.mod`, a repo without the command `exec`. All fail.

The standard way of Go is a `tool` line in `go.mod`. Tried on a copy of `search` 4771d39:

| | `tool` in `go.mod` | A second file, `tools.mod` | `ci/go/check.sh` |
|---|---|---|---|
| Lines in each repo | 34 more, in `go.mod` and `go.sum` | 39, in two files | 0 |
| Places to change for a new staticcheck | Every repo | Every repo | One, then the tag in every repo |
| **Modules of the service** | **`x/net`, `x/sys` and `x/text` in the binary move to newer versions** | Not touched | Not touched |
| `go mod download` in the image build | 382 instead of 339 MB | Not touched | Not touched |
| Dependabot | Can raise it | Not tried | Cannot, somebody has to look for new versions |

So a linter would decide which libraries a service ships with. The price of the script is the last line.

## Raw HTML in React and Blade (ECM-76)

2026-12-30. Two rules in `scan/rules/ecm.yaml`: `ecm-react-raw-html` and `ecm-blade-raw-html`. The files in `scan/test/` show what each one
catches; without any one of their patterns `test_scan.py` fails.

| Case | Before | Now |
|---|---|---|
| `dangerouslySetInnerHTML` as attribute, in an object, in `createElement`, assigned later | At most a report | Fails |
| `{!!` in `*.blade.php` | Not seen | Fails |
| The word in a string, in text of a page, in a comment, in Markdown, in a type | Not seen | Not seen |
| `nosemgrep: <rule id>` on the line | | Passes, the id of another rule does not help |

The code check finds nothing on `main` of all 12 repos that day; `bff`, `identity` and `outbox` are still empty. On GitHub, a branch with
sample files called this version: [storefront-web](https://github.com/chienhalan5000-ecm/storefront-web/actions/runs/52768960506) and
[seller](https://github.com/chienhalan5000-ecm/seller/actions/runs/52768985217) are red with exactly the lines without an exception (and in
`pins`, because a branch is no version). The whole source scan of `main` of both repos passes with this version, run on the VPS.

Not caught: a name that is put together or stored first (`{[key]: ...}`), a class field, code in test folders, and `innerHTML` or
`document.write`. The scan also cannot tell whether an exception gives a reason, that is for the review. `@{!! x !!}`, which Blade prints as
text, is refused although it is harmless.

## Moved to this repo (ECM-104)

2027-01-01. `v1.0.0` here has the content of `v2.0.0` of `infra`. One rule is new: `pins` accepts, of our own repos, only `ci` by full version.

Planted problems, on throwaway branches of a private repo that called the commit of `v1.0.0` by branch name. All are red where they should be:

| Run | Red in |
|---|---|
| [Security scan](https://github.com/chienhalan5000-ecm/infra/actions/runs/53123356199) | All six checks: a token in git and in an image layer, `lodash` 4.17.20, a JWT without signature, raw HTML in React and in Blade, a root user, an image with a critical CVE. `pins`: `infra` by tag, `ci@v1`, `ci@main`, an action by tag, an image without digest |
| [Go checks](https://github.com/chienhalan5000-ecm/infra/actions/runs/53123356061) | Format, `go vet`, `go mod tidy`, staticcheck, govulncheck |
| [`test/run.sh check`](https://github.com/chienhalan5000-ecm/infra/actions/runs/53123356931), [a data race](https://github.com/chienhalan5000-ecm/infra/actions/runs/53123357050) | The step meant for it |
| [`npm run check`, and a publish with a wrong tag](https://github.com/chienhalan5000-ecm/infra/actions/runs/53123357028) | The step meant for it |
| [A changed migration](https://github.com/chienhalan5000-ecm/infra/actions/runs/53123361684) | `go.yml`, `nestjs.yml` and `migrations` called alone |
| The same small repos without a problem: [Go](https://github.com/chienhalan5000-ecm/infra/actions/runs/53123356642), [NestJS](https://github.com/chienhalan5000-ecm/infra/actions/runs/53123356453) | Nothing, green |

The pull requests that moved the repos, all green with `v1.0.0`, in the private repos and with their keys and tokens:

| Repo | From | Runs | Images built and scanned |
|---|---|---|---|
| `go-platform` | `infra` `v2.0.0` | [ci](https://github.com/chienhalan5000-ecm/go-platform/actions/runs/53124079461), [security](https://github.com/chienhalan5000-ecm/go-platform/actions/runs/53124079469) | |
| `outbox` | `v2.0.0` | [ci](https://github.com/chienhalan5000-ecm/outbox/actions/runs/53124079135), [security](https://github.com/chienhalan5000-ecm/outbox/actions/runs/53124079147) | 1 |
| `inbox` | `v2.0.0` | [ci](https://github.com/chienhalan5000-ecm/inbox/actions/runs/53124080233), [security](https://github.com/chienhalan5000-ecm/inbox/actions/runs/53124080125) | |
| `search` | `v2.0.0` | [ci](https://github.com/chienhalan5000-ecm/search/actions/runs/53124082265), [security](https://github.com/chienhalan5000-ecm/search/actions/runs/53124082340) | 2 |
| `catalog` | `v1.5.0` | [ci](https://github.com/chienhalan5000-ecm/catalog/actions/runs/53124081403), [security](https://github.com/chienhalan5000-ecm/catalog/actions/runs/53124081583) | 2 |
| `pricing` | `v1.5.0` | [ci](https://github.com/chienhalan5000-ecm/pricing/actions/runs/53124080190), [security](https://github.com/chienhalan5000-ecm/pricing/actions/runs/53124080203) | 2 |
| `seller` | `v1.5.0` | [ci](https://github.com/chienhalan5000-ecm/seller/actions/runs/53124080201), [security](https://github.com/chienhalan5000-ecm/seller/actions/runs/53124080550) | 2 |
| `storefront-web` | `v1.7.0` | [ci](https://github.com/chienhalan5000-ecm/storefront-web/actions/runs/53124081073), [security](https://github.com/chienhalan5000-ecm/storefront-web/actions/runs/53124081364) | 1 |
| `nest-platform` | `v1.1.0` | [ci](https://github.com/chienhalan5000-ecm/nest-platform/actions/runs/53124082125), [security](https://github.com/chienhalan5000-ecm/nest-platform/actions/runs/53124082008) | |
| `contracts` | `v1.0.0` | [ci](https://github.com/chienhalan5000-ecm/contracts/actions/runs/53124080825), [security](https://github.com/chienhalan5000-ecm/contracts/actions/runs/53124081208) | |
| `infra` | its own files | [security](https://github.com/chienhalan5000-ecm/infra/actions/runs/53125439379), [images](https://github.com/chienhalan5000-ecm/infra/actions/runs/53125439192) | 1 |

No repo had to change anything but the address. Moving and deleting the tag `v1.0.0` and a force push to `main` were tried as the owner of the
organisation: GitHub refuses them, also through its API. Nobody is on the list of exceptions of the two rule sets.

Not tried here: publishing a package with `npm-publish.yml`, that needs a release of `outbox` or `inbox`. Its check of the tag ran.

## `v2.0.0`: no deploy keys

2027-01-01. The shared repos are public, so Go modules and Composer packages need no key. The secrets `go_platform_key`, `inbox_key` and
`outbox_key` are gone from `go.yml`, `security-scan.yml` and `scan`. GitHub refuses a workflow that still passes one, so a repo has to remove
them with the same pull request. No check was removed or changed.

Tried on branches that call this version before its tag, in repos without a key:

| Repo | Runs |
|---|---|
| `search`, two public Go modules, two images | [ci](https://github.com/chienhalan5000-ecm/search/actions/runs/53130007549), [security](https://github.com/chienhalan5000-ecm/search/actions/runs/53130007544) |
| `inbox`, a Go module and an npm package with its token | [ci](https://github.com/chienhalan5000-ecm/inbox/actions/runs/53130013621), [security](https://github.com/chienhalan5000-ecm/inbox/actions/runs/53130013679) |
| `seller`, a Composer package, two images | [ci](https://github.com/chienhalan5000-ecm/seller/actions/runs/53130020438), [security](https://github.com/chienhalan5000-ecm/seller/actions/runs/53130020785) |
| `pricing`, two images with the npm token | [ci](https://github.com/chienhalan5000-ecm/pricing/actions/runs/53130027429), [security](https://github.com/chienhalan5000-ecm/pricing/actions/runs/53130027270) |

`security` is red there for one reason only: `pins` refuses a call by branch.

## Not proven

- A deploy key that opens a real private repo (ECM-56), and reading a real package with `npm_token` (ECM-57).

- The weekly runs: the first one is on Monday, 2026-12-28. Only a manual start and pushes have run.
- That somebody notices a red weekly run. GitHub sends a mail to the person who last changed the schedule; not tested.
- PHP: `composer.lock` and the Laravel rules were not tried on a real repo, `catalog` is still being written.
- The code rules look at one file at a time and skip test folders. They cannot know who owns an order. See the checklist.
- `pins` does not see an image under `source:` in a compose volume (there is one, and it is pinned).
- The estimate of pushes per pull request is an assumption. Compare it with the usage report after a month.
