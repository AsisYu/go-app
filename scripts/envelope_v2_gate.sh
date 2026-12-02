#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

GO="${GO:-go}"
COVERAGE_MIN="${COVERAGE_MIN:-80}"
FUZZ_TIME="${FUZZ_TIME:-5s}"
RUN_FUZZ="${RUN_FUZZ:-1}"

# Packages whose statement coverage is part of the Envelope v2 gate.  Every
# entry must be present and measured or the gate fails.  The runtime and legacy
# protect packages are included because execution authorization must never
# regress below the same coverage floor as the envelope checks.
COVERAGE_PKGS=(
  ./pkg/envelope/v2
  ./pkg/keystore
  ./pkg/replay
  ./pkg/trust
  ./pkg/runtime
  ./pkg/protect
  ./cmd/app-server
)

# Packages whose directory may legitimately be absent from the coverage gate
# because their milestone has not landed.  A missing package that is NOT in this
# list fails the gate, so the gate can never silently shrink its coverage
# surface.  Every COVERAGE_PKGS entry has now merged, so the default is empty:
# no package may be missing.
#
# `${VAR-default}` (no colon) keeps an explicitly empty value empty instead of
# substituting a fallback, so `ALLOW_MISSING_PKGS=` stays "no package may be
# missing".
ALLOW_MISSING_PKGS="${ALLOW_MISSING_PKGS-}"

declare -A MISSING_REASON=()

# The gate honors exactly the knobs named here.  Any other environment variable
# that looks like a gate knob (COVERAGE_*/FUZZ_*/SKIP_*/ALLOW_*/GATE_*) is
# refused, so a mistyped or future knob cannot be silently ignored while the
# gate runs weaker than intended.
reject_unknown_gate_env() {
  local name
  while IFS= read -r name; do
    [[ -z "$name" ]] && continue
    case "$name" in
      GO|COVERAGE_MIN|FUZZ_TIME|RUN_FUZZ|ALLOW_MISSING_PKGS|CI) continue ;;
      COVERAGE_*|FUZZ_*|SKIP_*|ALLOW_*|GATE_*)
        echo "gate: unrecognized gate-control env var '$name'; refusing to run" >&2
        exit 1
        ;;
    esac
  done < <(env | sed 's/=.*//')
}
reject_unknown_gate_env

# CI must not disable the fuzz smoke; that would let the gate report green
# without exercising the fixed fuzz targets.
if [[ "${CI:-}" == "true" && "$RUN_FUZZ" == "0" ]]; then
  echo 'gate: RUN_FUZZ=0 is forbidden in CI (would silently skip fuzz smoke)' >&2
  exit 1
fi

# The coverage floor may only be raised, never lowered below 80%.  A lower bar
# would let untested code pass the gate.
if [[ "$COVERAGE_MIN" =~ ^[0-9]+$ ]]; then
  if (( COVERAGE_MIN < 80 )); then
    echo "gate: COVERAGE_MIN=$COVERAGE_MIN is below the minimum 80%; refusing to lower the bar" >&2
    exit 1
  fi
else
  echo "gate: COVERAGE_MIN must be a non-negative integer, got '$COVERAGE_MIN'" >&2
  exit 1
fi

is_allowed_missing() {
  local pkg="$1" item
  for item in $ALLOW_MISSING_PKGS; do
    [[ "$item" == "$pkg" ]] && return 0
  done
  return 1
}

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

printf '[1/7] go vet ./...\n'
"$GO" vet ./...

printf '[2/7] go test ./...\n'
"$GO" test ./...

printf '[3/7] go test -race ./...\n'
"$GO" test -race ./...

printf '[4/7] per-package statement coverage >= %s%%\n' "$COVERAGE_MIN"
for pkg in "${COVERAGE_PKGS[@]}"; do
  rel="${pkg#./}"
  if [[ ! -d "$ROOT/$rel" ]]; then
    if is_allowed_missing "$pkg"; then
      echo "coverage package $pkg: SKIP (allowed missing: ${MISSING_REASON[$pkg]:-not merged yet})"
      continue
    fi
    echo "coverage package $pkg: MISSING and not in ALLOW_MISSING_PKGS; refusing to shrink the gate" >&2
    exit 1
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

printf '[5/7] whole-module statement coverage (report only, P0 threshold not enforced)\n'
"$GO" test -coverprofile="$TMP_DIR/whole-module.cover" ./... >/dev/null
WHOLE_COVERAGE="$("$GO" tool cover -func="$TMP_DIR/whole-module.cover" | awk '/^total:/ {gsub(/%/, "", $3); print $3}')"
if [[ -z "$WHOLE_COVERAGE" ]]; then
  echo 'whole-module coverage total is missing' >&2
  exit 1
fi
echo "whole-module coverage: ${WHOLE_COVERAGE}% (report baseline; not a P0 pass/fail threshold)"

printf '[6/7] verify fuzz seed corpus is present\n'
FUZZ_CORPUS="pkg/envelope/v2/testdata/fuzz"
if [[ ! -d "$FUZZ_CORPUS" ]]; then
  echo 'gate: fuzz seed corpus directory is missing' >&2
  exit 1
fi
corpus_count="$(find "$FUZZ_CORPUS" -type f ! -empty | wc -l | tr -d ' ')"
if (( corpus_count < 1 )); then
  echo 'gate: fuzz seed corpus is empty; a fixed malformed input must be committed' >&2
  exit 1
fi
echo "fuzz seed corpus: $corpus_count file(s) under $FUZZ_CORPUS"

printf '[7/7] Envelope v2 fuzz smoke (%s)\n' "$FUZZ_TIME"
if [[ "$RUN_FUZZ" == "0" ]]; then
  echo 'fuzz SKIPPED (RUN_FUZZ=0): local diagnostics only; CI forbids this'
else
  if [[ ! -d pkg/envelope/v2 ]]; then
    echo 'pkg/envelope/v2 is missing; T01 and its fuzz targets must land before this gate can pass' >&2
    exit 1
  fi
  for target in FuzzFraming FuzzVerifiedOpen; do
    "$GO" test ./pkg/envelope/v2 -run='^$' -fuzz="^${target}$" -fuzztime="$FUZZ_TIME"
  done
fi

if [[ "$RUN_FUZZ" == "0" ]]; then
  echo 'envelope v2 gate passed (fuzz SKIPPED — do not treat as full green)'
else
  echo 'envelope v2 gate passed'
fi
