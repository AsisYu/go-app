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

printf '[1/4] go test ./...\n'
"$GO" test ./...

printf '[2/4] go test -race ./...\n'
"$GO" test -race ./...

printf '[3/4] whole-module statement coverage >= %s%%\n' "$COVERAGE_MIN"
"$GO" test -coverprofile="$TMP_DIR/coverage.out" ./...
COVERAGE="$("$GO" tool cover -func="$TMP_DIR/coverage.out" | awk '/^total:/ {gsub(/%/, "", $3); print $3}')"
if [[ -z "$COVERAGE" ]]; then
  echo 'coverage total is missing' >&2
  exit 1
fi
if ! awk -v actual="$COVERAGE" -v minimum="$COVERAGE_MIN" 'BEGIN { exit !(actual + 0 >= minimum + 0) }'; then
  echo "coverage gate failed: ${COVERAGE}% < ${COVERAGE_MIN}%" >&2
  exit 1
fi
echo "coverage gate passed: ${COVERAGE}%"

printf '[4/4] Envelope v2 fuzz smoke (%s)\n' "$FUZZ_TIME"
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
