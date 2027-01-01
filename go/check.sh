#!/bin/sh
# The checks of every Go repo: format, vet, go.mod, staticcheck, known vulnerabilities. go.yml runs this file. On the PC, in the
# folder of the repo and after "test/run.sh up":
#   ../ci/go/check.sh
# It hands itself to the Go container of the repo, so the Go version is the one of the repo, and checks every Go module there.
# It changes nothing and reports all problems, not only the first. The versions of the two tools are only here.
staticcheck=honnef.co/go/tools/cmd/staticcheck@v0.8.2
govulncheck=golang.org/x/vuln/cmd/govulncheck@v1.11.0

[ "${1:-}" = inside ] || exec test/run.sh exec sh -c "$(cat "$0")" check.sh inside

# Without the code of others. A folder with a dot holds copies, such as the earlier release that the tests of outbox unpack.
files() { find . \( -name '.?*' -o -name node_modules -o -name vendor \) -prune -o -type f -name "$1" -print; }

failed=
check() {
  echo "== $module: $*"
  "$@" || { failed="$failed
  $module: $*"; }
}

format() {
  unformatted=$(files '*.go' | tr '\n' '\0' | xargs -0 -r gofmt -l) || return 1
  [ -z "$unformatted" ] || { echo "not formatted: $unformatted"; return 1; }
}

module=.
check format
modules=$(files go.mod) && [ -n "$modules" ] || { echo "no go.mod in $PWD"; exit 1; }
root=$PWD
for file in $modules; do
  module=$(dirname "$file")
  cd "$root/$module" || exit 1
  check go vet ./...
  check go mod tidy -diff
  check go run "$staticcheck" ./...
  check go run "$govulncheck" ./...
done
[ -z "$failed" ] || { echo "FAILED:$failed"; exit 1; }
echo "all checks passed in:" $modules
