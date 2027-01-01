# CI of the ECM repos

Every repo has two short workflows of its own: `ci.yml` (its tests) and `security.yml` (the scan). What they run lives here
and is **called by tag**, so each repo decides by its own pull request when it takes a new version (ADR 0027). Why each tool
was chosen, what it costs and the proof that it works: [RESULTS.md](RESULTS.md).

This repo is **public**, because a public repo can only call shared workflows of a public repo. Write nothing here that only the
project should know: no addresses of machines, no accounts, no internal documents.

| Shared part | What it does | Called by |
|---|---|---|
| `.github/workflows/nestjs.yml` | Migrations unchanged, `npm ci`, `npm run check` with PostgreSQL on port 5432 | NestJS services |
| `.github/workflows/go.yml` | Migrations unchanged, `test/run.sh up`, the checks of `go`, `test/run.sh check`, `go test -race` | Go repos |
| `go/check.sh` | Format, vet, `go.mod`, staticcheck, govulncheck, in every Go module of a repo | `go.yml`, and you on the PC |
| `.github/workflows/security-scan.yml` | The security scan of the source and of the images | Every repo |
| `.github/workflows/npm-publish.yml` | Publishes the npm package of a repo when a version tag is pushed | `outbox`, `inbox` |
| `migrations` | Only the step "migrations on `main` are unchanged" | A repo with a CI of its own, such as `seller` |

## Add the CI to a repo

Take the newest tag from `git tag --list 'v*' --sort=-v:refname`. Write no steps that a shared workflow already has.

`.github/workflows/ci.yml`, with `go.yml` instead of `nestjs.yml` for Go:

    name: ci

    on:
      pull_request:
        paths-ignore: &docs ['**.md']
      push:
        branches: [main]
        paths-ignore: *docs

    permissions:
      contents: read

    concurrency:
      group: ci-${{ github.ref }}
      cancel-in-progress: true

    jobs:
      check:
        uses: chienhalan5000-ecm/ci/.github/workflows/nestjs.yml@v1.0.0

`.github/workflows/security.yml`, with a minute of its own in the `cron` line:

    name: security

    on:
      pull_request:
      push:
        branches: [main]
      schedule:
        - cron: '37 3 * * 1' # Mondays: new vulnerabilities appear without a commit
      workflow_dispatch:

    permissions:
      contents: read

    concurrency:
      group: security-${{ github.ref }}
      cancel-in-progress: true

    jobs:
      scan:
        uses: chienhalan5000-ecm/ci/.github/workflows/security-scan.yml@v1.0.0
        with:
          images: |
            .
            . migrate

`images` has one line per image, `CONTEXT [TARGET]`. A repo without images leaves `with` out. The scan builds the images, so
`ci.yml` does not.

Only the step for the migrations, in a job that checks out with `fetch-depth: 0`:

    - uses: chienhalan5000-ecm/ci/migrations@v1.0.0

## A Go repo

`go.yml` calls `test/run.sh` of the repo, which starts the containers. It needs these commands:

| Command | What it does |
|---|---|
| `up` | Starts the containers and downloads the modules |
| `exec <command>` | Runs a command in the Go container, in the folder of the repo. The shared checks go through it |
| `check` | Checks that only this repo has, such as those of its npm package. None: print that and nothing else |
| `go <args>` | The go command, for the tests |

A repo writes none of the shared checks itself. `go/check.sh` has them, with the versions of staticcheck and govulncheck, and finds every
`go.mod` on its own. It leaves out `vendor`, `node_modules` and folders that start with a dot.

Without `exec` the repo is red.

## Tests that need a key

`go.yml` takes `go_platform_key` and `inbox_key`, the deploy keys of two private modules, and `npm_token` for a repo that also has an npm
package. All are optional. Only `test/run.sh up` gets them, as `GO_PLATFORM_KEY`, `INBOX_KEY` and `NODE_AUTH_TOKEN`; that command downloads
what the tests need and must delete the keys before it ends. So `check` and the tests run without them.

    jobs:
      check:
        uses: chienhalan5000-ecm/ci/.github/workflows/go.yml@v1.0.0
        secrets:
          go_platform_key: ${{ secrets.GO_PLATFORM_KEY }}

## Publish an npm package

A repo with an npm package publishes it when a tag is pushed, `.github/workflows/publish.yml`. The tag has to be the version in
`package.json` and on `main`:

    on:
      push:
        tags: ['v*']

    jobs:
      check:
        uses: chienhalan5000-ecm/ci/.github/workflows/nestjs.yml@v1.0.0
      publish:
        needs: check
        permissions:
          contents: read
          packages: write # the shared workflow has the rights of the caller, never more
        uses: chienhalan5000-ecm/ci/.github/workflows/npm-publish.yml@v1.0.0

## An image build that needs a token or a key

The scan takes `npm_token`, `go_platform_key`, `outbox_key` and `inbox_key`. All are optional, and only `docker build` gets them.
Pass the ones that the Dockerfile uses:

    jobs:
      scan:
        permissions:
          contents: read
          packages: read # for npm_token; the shared workflow has the rights of the caller, never more
        uses: chienhalan5000-ecm/ci/.github/workflows/security-scan.yml@v1.0.0
        with:
          images: .
        secrets:
          npm_token: ${{ secrets.GITHUB_TOKEN }}
          go_platform_key: ${{ secrets.GO_PLATFORM_KEY }}

In the Dockerfile the id is the same name. With `required=true` a missing secret stops the build and is named:

    RUN --mount=type=secret,id=npm_token,env=NODE_AUTH_TOKEN,required=true npm ci
    RUN --mount=type=secret,id=go_platform_key,required=true ... # the file /run/secrets/go_platform_key

A file on the PC may end with a line break, which `env=` hands on and the registry refuses. This form drops it:

    RUN --mount=type=secret,id=npm_token,required=true NODE_AUTH_TOKEN="$(cat /run/secrets/npm_token)" npm ci

`nestjs.yml` takes `npm_token` too, with the same `permissions` and `secrets` in the job `check` of `ci.yml`. Only `npm ci` gets it. A repo
with `@chienhalan5000-ecm/nest-platform` needs it in both workflows, and read access to the package (README of `nest-platform`).

## What fails a build

| Check | Fails | Only reported |
|---|---|---|
| secrets (Betterleaks) | Any finding in any commit of the branch | |
| dependencies (OSV-Scanner) | CVSS 7 or higher, known malicious packages | Lower or no score |
| code (Opengrep) | Security rules: severity error with medium or high confidence | Other errors, warnings with medium or high confidence |
| dockerfiles (Trivy) | High and critical, for example a root user | |
| pins (`scan.py`) | Action without commit SHA, call to another repo of ours than `ci`, call to `ci` without a full version such as `@v1.0.0`, image without digest, `pull_request_target` | |
| image (Trivy) | Critical with a fix, any secret in a layer | High with a fix |

A check that cannot run fails too.

## When it is red

- **Secret:** replace it at its source first; a pushed secret counts as known, also after you delete the line. If it is no
  secret, add its fingerprint from the log to `.github/scan/betterleaks-ignore` with a comment that says why.
- **Dependency:** update it. If that is not possible now, accept it with an end date in `.github/scan/osv-scanner.toml`:

      [[IgnoredVulns]]
      id = "GHSA-xxxx-xxxx-xxxx"
      ignoreUntil = 2027-01-31
      reason = "Only reachable with a setting that we do not use"

- **Code:** fix it, or put `nosemgrep: <rule id>` and the reason in a comment on that line. In JSX that is the line of the attribute,
  inside the tag; in Blade the comment is `{{-- nosemgrep: ecm-blade-raw-html - reason --}}`.
- **Image or Dockerfile:** update the base image, or add an entry with `id`, `statement` and `expired_at` to
  `.github/scan/trivyignore.yaml`.

An exception does not wait for the owner; name it with its reason in the "Kết quả" of the ticket. `skip` in `security.yml` is only for code that is never
deployed.

## Run it before you push

On the PC, in the repo, with a clone of this repo beside it:

    python3 ../ci/scan/scan.py source .
    python3 ../ci/scan/scan.py images . --image . --image ". migrate"
    ../ci/go/check.sh                       # a Go repo, after test/run.sh up; the same file as in CI

An image that needs a key takes it from the same variable as in CI, for example
`GO_PLATFORM_KEY="$(cat <file with the key>)" python3 ../ci/scan/scan.py images ...`.

The secret scan reads commits, so commit first. The tools are kept in `~/.cache/ecm-scan`.

## Change something and release it

1. Change it here on a branch. For staticcheck or govulncheck, change the version in `go/check.sh`; for a tool of the scan, the URL and the
   SHA-256 in `scan/scan.py`. At the earliest 7 days after the release unless it fixes a security problem. Run `python3 -m unittest discover -s scan` and the scan on two repos.
2. Try it in one repo: on a branch there, call `...@<your branch>` instead of the tag and look at the run. The workflows find
   the other files of this repo with `$/`, which means "this repo at this commit", so there is only this one place to change.
   Do not merge that branch; `pins` is red there, because it accepts a full version only.
3. Merge the pull request here with `tools/git/ship.py` of `infra`. Commit with the noreply address of GitHub, not with a private one.
4. After the merge, tag the merge commit, with the next free number:

       git fetch origin && git tag -a v1.1.0 -m "What changed" origin/main && git push origin v1.1.0

   Third number: a fix. Second: a new check or input, which can turn a repo red. First: a repo has to change its own files.
5. A pull request in every repo that raises the number. Red: that repo stays on its old version until it is fixed.

**A tag cannot be moved or deleted,** a rule set of this repo refuses it, and a force push to `main` too. A mistake gets a new number. In an emergency open the pull requests of step 5 in all repos at once.
List of vulnerabilities: not part of the version, every run downloads the newest.
