#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

GO="${GO:-go}"
COVERAGE_MIN="${COVERAGE_MIN:-80}"
FUZZ_TIME="${FUZZ_TIME:-5s}"
RUN_FUZZ="${RUN_FUZZ:-1}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

# Packages whose statement coverage is part of the Envelope v2 gate.  Later
# milestones add pkg/trust and pkg/replay; until they land they are reported
# as missing rather than being silently excluded from the gate.
COVERAGE_PKGS=(
  ./pkg/envelope/v2
  ./pkg/trust
  ./pkg/keystore
  ./pkg/replay
)

printf '[1/6] go vet ./...\n'
"$GO" vet ./...

printf '[2/6] go test ./...\n'
"$GO" test ./...

printf '[3/6] go test -race ./...\n'
"$GO" test -race ./...

printf '[4/6] per-package statement coverage >= %s%%\n' "$COVERAGE_MIN"
MISSING_COVERAGE_PKGS=()
for pkg in "${COVERAGE_PKGS[@]}"; do
  rel="${pkg#./}"
  if [[ ! -d "$ROOT/$rel" ]]; then
    echo "coverage package $pkg: SKIP (directory not present yet)"
    MISSING_COVERAGE_PKGS+=("$pkg")
    continue
  fi
  name="$(echo "$rel" | tr '/' '_')"
  profile="$TMP_DIR/${name}.cover"
  "$GO" test -coverprofile="$profile" "$pkg" >/dev/null
  coverage="$("$GO" tool cover -func="$profile" | awk '/^total:/ {gsub(/%/, "", $3); print $3}')"
  if [[ -z "$coverage" ]]; then
    echo "coverage package $pkg: total is missing" >&2
    exit 1
  fi
  printf 'coverage package %s: %s%%\n' "$pkg" "$coverage"
  if ! awk -v actual="$coverage" -v minimum="$COVERAGE_MIN" 'BEGIN { exit !(actual + 0 >= minimum + 0) }'; then
    echo "coverage gate failed for $pkg: ${coverage}% < ${COVERAGE_MIN}%" >&2
    exit 1
  fi
done

printf '[5/6] whole-module statement coverage (report only, P0 threshold not enforced)\n'
"$GO" test -coverprofile="$TMP_DIR/whole-module.cover" ./... >/dev/null
WHOLE_COVERAGE="$("$GO" tool cover -func="$TMP_DIR/whole-module.cover" | awk '/^total:/ {gsub(/%/, "", $3); print $3}')"
if [[ -z "$WHOLE_COVERAGE" ]]; then
  echo 'whole-module coverage total is missing' >&2
  exit 1
fi
echo "whole-module coverage: ${WHOLE_COVERAGE}% (report baseline; not a P0 pass/fail threshold)"

if [[ ${#MISSING_COVERAGE_PKGS[@]} -gt 0 ]]; then
  echo "coverage packages not present yet: ${MISSING_COVERAGE_PKGS[*]}"
fi

printf '[6/6] Envelope v2 fuzz smoke (%s)\n' "$FUZZ_TIME"
if [[ "$RUN_FUZZ" == "0" ]]; then
  echo 'fuzz explicitly disabled for this invocation; CI must not set RUN_FUZZ=0'
  exit 0
fi
if [[ ! -d pkg/envelope/v2 ]]; then
  echo 'pkg/envelope/v2 is missing; T01 and its fuzz targets must land before this gate can pass' >&2
  exit 1
fi
for target in FuzzFraming FuzzVerifiedOpen; do
  "$GO" test ./pkg/envelope/v2 -run='^$' -fuzz="^${target}$" -fuzztime="$FUZZ_TIME"
done

echo 'envelope v2 gate passed'
