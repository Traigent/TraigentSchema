#!/usr/bin/env bash
#
# local_gate.sh — run the locally-checkable CI/policy gates BEFORE pushing.
#
# Why: coding agents (and humans) routinely miss a check that is cheap to run
# locally and only find out when the cloud PR goes red — a ruff/lint red, an
# mypy red, a stale structural/parity gate, the spine-trail gate, or SonarQube.
# This runs those gates locally so the failure is caught before the push rather
# than after a push + a full CI round-trip. Budget 5-15 min: lint, type-check
# and the manifest gates take seconds, the pytest step is the full suite.
#
# Runs (fast → slow), mirroring .github/workflows/*:
#   0. freshness preflight   (origin/develop + origin/main)
#   1. ruff check            (CI: ci.yml "Run linting")
#   2. mypy                  (CI: ci.yml "Run type checking")
#   3. pytest (structural)   (CI: ci.yml "Run tests" — incl. structural_validity)
#   4. parity --check        (CI: parity-check.yml — schema manifest freshness)
#   5. spine preflight       (CI: spine-trail-gate.yml — trail reminder)
#   6. SonarQube quality gate (approximates the `SonarCloud Code Analysis` required
#                             check; main-bound branches only)
#
# Usage:
#   scripts/local_gate.sh            # auto: 1-5 always; sonar if main-bound
#   LOCAL_GATE_SONAR=1 scripts/local_gate.sh      # force the sonar step
#   LOCAL_GATE_SKIP=sonar scripts/local_gate.sh          # skip optional named steps
#   LOCAL_GATE_STRICT_FRESHNESS=1 scripts/local_gate.sh   # fail on any remote drift
# It is also installed as a git pre-push hook (see `make install-hooks`).
#
# This repo is a pure JSON-Schema / contracts library: there is NO policy-surface
# globs file and NO require-spine-session workflow, so the spine step is a
# trail REMINDER only (the authoritative spine-trail check reads the PR body in
# CI). If a require-spine-session gate is ever added, port BE's
# scripts/ci/spine_preflight.py and wire it in here.
#
# SonarQube: there is no self-hosted SonarQube workflow, so no such pull-request
# check exists. The required static-analysis check on a PR
# into main is `SonarCloud Code Analysis`; PRs into develop have no SonarCloud check
# at all. This local scan approximates SonarCloud's verdict (see docs/LOCAL_CI_GATE.md).
#   The gate runs it only for main-bound branches (release/*, hotfix/*, or a PR
#   whose base is main) or when LOCAL_GATE_SONAR=1. Set SONAR_HOST_URL +
#   SONAR_TOKEN (the in-cluster/self-hosted SonarQube, or SonarCloud), or keep a
#   .env.sonar entry. Needs Docker (or a local sonar-scanner). Runs with
#   -Dsonar.qualitygate.wait=true so a failing gate fails the push.
#
# Bypass (discouraged, leaves a paper trail in reflog): git push --no-verify
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"
BRANCH="$(git rev-parse --abbrev-ref HEAD 2>/dev/null || echo HEAD)"
FAIL=0
skip() { [[ ",${LOCAL_GATE_SKIP:-}," == *",$1,"* ]]; return $?; }

hr() { printf '─%.0s' {1..64}; echo; return $?; }
section() { hr; echo "▶ $1"; return $?; }

# ── 0. project environment preflight (fails fast, before any gate runs) ────
# Why: with no venv active, the bare system python3 lacks mypy, pytest and the
# `.[dev,tvl]` extras, so the gate printed "not installed" plus ~190 pytest import
# errors instead of saying what to do. Interpreter choice, in order:
#   1. an active venv ($VIRTUAL_ENV) -- its python is used;
#   2. no venv active and $REPO_ROOT/.venv exists -- its python is used
#      AUTOMATICALLY, and its bin dir is put first on PATH so ruff/mypy/pytest
#      come from the same environment;
#   3. otherwise python3 from PATH.
# Every later python call in this script uses $GATE_PY.
GATE_PY="python3"
GATE_PY_SOURCE="python3 from PATH"
if [[ -n "${VIRTUAL_ENV:-}" && -x "${VIRTUAL_ENV}/bin/python" ]]; then
  GATE_PY="${VIRTUAL_ENV}/bin/python"
  GATE_PY_SOURCE="active venv ${VIRTUAL_ENV}"
  export PATH="${VIRTUAL_ENV}/bin:$PATH"
elif [[ -z "${VIRTUAL_ENV:-}" && -x "$REPO_ROOT/.venv/bin/python" ]]; then
  GATE_PY="$REPO_ROOT/.venv/bin/python"
  GATE_PY_SOURCE="no venv was active, so the gate AUTO-USED $REPO_ROOT/.venv"
  export PATH="$REPO_ROOT/.venv/bin:$PATH"
fi
# Case 3 (python3 from PATH): put python3's own bin dir first so every tool the
# gate runs through PATH resolves in the same place as $GATE_PY.
if [[ "$GATE_PY" == "python3" ]] && py_path="$(command -v python3)"; then
  export PATH="$(dirname "$py_path"):$PATH"
fi

GATE_MISSING=""
if ! command -v "$GATE_PY" >/dev/null 2>&1; then
  GATE_MISSING="interpreter $GATE_PY not found"
else
  GATE_MISSING="$("$GATE_PY" -c 'import importlib.util as u
print(" ".join(m for m in ("mypy", "pytest", "jsonschema", "traigent_schema") if u.find_spec(m) is None))' 2>/dev/null)" \
    || GATE_MISSING="python import check failed"
fi
if [[ -n "$GATE_MISSING" ]]; then
  hr
  echo "❌ No project environment active (python: $GATE_PY_SOURCE; missing: $GATE_MISSING)."
  echo "   Run: source .venv/bin/activate"
  echo "   (create it with: python3.12 -m venv .venv && .venv/bin/python -m pip install -e '.[dev,tvl]')"
  echo "   Then re-run: scripts/local_gate.sh"
  exit 1
fi
echo "  • project interpreter: $GATE_PY ($GATE_PY_SOURCE)"

# release/hotfix branches target main; a checkout literally ON main (the
# core_project/main/<repo> surface) targets main too -- it IS main, so its
# meaningful comparison base is main, not develop; everything else targets
# develop.
#
# Defect (witnessed 2026-09-18, local gate defect 2): before this branch, a
# checkout on BRANCH=main fell through to base_branch="develop" (the regex
# above only matches "release/*"/"hotfix/*", never the literal string
# "main"), so breaking_schema_check.py ran `origin/develop -> working tree`.
# main is the RELEASED contract and develop is ahead of it BY DESIGN (see the
# freshness comment below), so every feature develop had added read as a
# BREAKING removal run in that direction -- endpoint_removed/file_removed/
# property_removed findings on x-restricted-scopes / x-resource-alias-of /
# x-known-resource-aliases, all false. Comparing main against ITSELF
# (origin/main) makes the check ask the right question instead: "does what's
# about to be pushed to main break the contract main already ships" -- and
# also makes it correctly REQUIRED (MAIN_BOUND=1 below), which a literal
# `main` checkout was previously skipping same as base_branch.
if [[ "$BRANCH" == "main" ]]; then
  base_branch="main"
elif [[ "$BRANCH" =~ ^(release|hotfix)/ ]]; then
  base_branch="main"
else
  base_branch="develop"
fi
base_ref="origin/$base_branch"

MAIN_BOUND=0
[[ "$BRANCH" == "main" || "$BRANCH" =~ ^(release|hotfix)/ ]] && MAIN_BOUND=1
[[ "${LOCAL_GATE_SONAR:-0}" == "1" ]] && MAIN_BOUND=1

freshness_preflight() {
  section "remote freshness preflight (origin/develop + origin/main)"
  local rc=0 strict=0 ref sha counts ahead behind
  [[ "$MAIN_BOUND" == "1" || "${LOCAL_GATE_STRICT_FRESHNESS:-0}" == "1" ]] && strict=1

  echo "  • branch=${BRANCH}; base=${base_branch}; strict_freshness=${strict}"
  for remote_branch in develop main; do
    ref="origin/${remote_branch}"
    if ! git rev-parse --verify --quiet "$ref" >/dev/null; then
      if [[ "$ref" == "$base_ref" || "$strict" == "1" ]]; then
        echo "  ❌ required remote ref $ref is missing; fetch origin before trusting local gates"
        rc=1
      else
        echo "  ⚠️  remote ref $ref is missing; not used for this ${base_branch}-bound gate"
      fi
      continue
    fi

    sha="$(git rev-parse --short=12 "$ref")"
    if counts="$(git rev-list --left-right --count "HEAD...$ref" 2>/dev/null)"; then
      read -r ahead behind <<< "$counts"
      echo "  • $ref@$sha (HEAD ahead $ahead / behind $behind)"
      if [[ "$behind" =~ ^[0-9]+$ && "$behind" -gt 0 ]]; then
        # Hard-fail only on drift from the branch's OWN base. A release/*
        # branch is a pinned snapshot: it is promoted to main from a
        # reviewed revision, so it is behind origin/develop by design and
        # gets more so the longer the release review takes. Being behind
        # origin/main is still a hard stop -- that promotion would lose
        # content main already has. LOCAL_GATE_STRICT_FRESHNESS=1 restores
        # the previous behaviour of failing on drift from either line.
        if [[ "${LOCAL_GATE_STRICT_FRESHNESS:-0}" == "1" ]] || { [[ "$ref" == "$base_ref" ]] && [[ "$MAIN_BOUND" == "1" ]]; }; then
          echo "    ❌ HEAD is behind its base $ref; merge/rebase before pushing -- this branch would lose content $ref already has"
          rc=1
        else
          echo "    ⚠️  HEAD is behind $ref; local results may differ from hosted CI on that line"
        fi
      fi
    else
      if [[ "$strict" == "1" || "$ref" == "$base_ref" ]]; then
        echo "  ❌ unable to compare HEAD with $ref; local gate freshness is untrusted"
        rc=1
      else
        echo "  ⚠️  unable to compare HEAD with $ref"
      fi
    fi
  done

  return "$rc"
}

if ! freshness_preflight; then FAIL=1; fi

for required_step in ruff mypy pytest; do
  if skip "$required_step"; then
    hr
    echo "❌ LOCAL_GATE_SKIP cannot skip required CI mirror step: $required_step"
    echo "   Run the tool directly for partial checks; the Schema local gate must mirror CI."
    FAIL=1
  fi
done

# ── 1. ruff check (lint) ──────────────────────────────────────────────────
# Mirrors ci.yml exactly: `ruff check traigent_schema/`. NOTE: CI does NOT run
# `ruff format --check`, and the tree is not format-clean, so we deliberately do
# not add a format gate here (it would block on pre-existing, unrelated drift).
if ! skip ruff; then
  section "ruff check (ci.yml: Run linting)"
  if "$GATE_PY" -m ruff --version >/dev/null 2>&1; then
    if "$GATE_PY" -m ruff check traigent_schema/; then echo "  ✅ ruff check clean"
    else echo "  ❌ ruff check found issues — run 'ruff check --fix traigent_schema/'"; FAIL=1; fi
  else
    echo "  ❌ ruff not installed (pip install -e '.[dev]'); required because this gate mirrors CI"
    FAIL=1
  fi
fi

# ── 2. mypy (type check) ──────────────────────────────────────────────────
if ! skip mypy; then
  section "mypy (ci.yml: Run type checking)"
  if "$GATE_PY" -m mypy --version >/dev/null 2>&1; then
    if "$GATE_PY" -m mypy traigent_schema/ --ignore-missing-imports; then echo "  ✅ mypy clean"
    else echo "  ❌ mypy found issues — fix the types above"; FAIL=1; fi
  else
    echo "  ❌ mypy not installed (pip install -e '.[dev]'); required because this gate mirrors CI"
    FAIL=1
  fi
fi

# ── 3. pytest — the structural / contract gate ────────────────────────────
# The schema-integrity gate IS the pytest suite (test_structural_validity.py +
# the per-contract tests). It is DB-free, so it needs no services and belongs
# in the local gate - but it is the slow step: ~7.2k tests, 5-15 min depending
# on the machine. It is not hung.
if ! skip pytest; then
  section "pytest — structural + contract gate (ci.yml: Run tests)"
  if "$GATE_PY" -m pytest --version >/dev/null 2>&1; then
    if "$GATE_PY" -m pytest tests/ -q -p no:cacheprovider; then echo "  ✅ pytest clean"
    else echo "  ❌ pytest failed — fix the contract/structural breakage above"; FAIL=1; fi
  else
    echo "  ❌ pytest not installed (pip install -e '.[dev]'); required because this gate mirrors CI"
    FAIL=1
  fi
fi

# ── 4. parity manifest freshness ──────────────────────────────────────────
# Mirrors parity-check.yml. Fails if schema files changed without re-stamping
# parity/python-js-sdk.json. Only meaningful when scripts/refresh_parity.py and
# the schema tree are present.
if ! skip parity; then
  section "parity manifest freshness (parity-check.yml)"
  if [[ -f scripts/refresh_parity.py ]]; then
    if "$GATE_PY" scripts/refresh_parity.py --check; then echo "  ✅ parity manifest up-to-date"
    else echo "  ❌ parity manifest stale — run 'python3 scripts/refresh_parity.py --update' and commit"; FAIL=1; fi
  else
    echo "  ℹ️  scripts/refresh_parity.py absent; skipping parity check"
  fi
fi

# ── 4b. auth-taxonomy parity detector (NON-BLOCKING) ──────────────────────
# Mirrors auth-taxonomy-parity.yml (Schema#219). This is a DETECTOR that makes
# cross-repo auth-taxonomy drift visible; it is intentionally NON-BLOCKING here
# exactly as in CI (continue-on-error). It never sets FAIL — a red is surfaced
# as a warning only. DETECT->ENFORCE (SCHEMA_219_ENFORCE) is a later issue.
if ! skip authparity; then
  section "auth-taxonomy parity detector (auth-taxonomy-parity.yml — NON-BLOCKING)"
  if "$GATE_PY" -m pytest --version >/dev/null 2>&1 && [[ -f tests/test_auth_taxonomy_parity.py ]]; then
    if "$GATE_PY" -m pytest tests/test_auth_taxonomy_parity.py -q -p no:cacheprovider; then
      echo "  ✅ auth-taxonomy parity detector clean (all drift covered by the allowlist)"
    else
      echo "  ⚠️  auth-taxonomy drift not covered by the allowlist (or a stale row)."
      echo "      NON-BLOCKING (Schema#219 DETECT phase). Refresh"
      echo "      tests/data/auth_taxonomy_surfaces.json + reconcile"
      echo "      tests/data/auth_taxonomy_known_drift.yaml (shrink-only)."
    fi
  else
    echo "  ℹ️  detector/test absent or pytest missing; skipping"
  fi
fi

# ── 4c. contract breaking-change gate (BLOCKING) ───────────────────────────
# Mirrors ci.yml's breaking-schema-check job (moved there from its own
# breaking-schema-check.yml file so it can be a `needs:` dependency of
# ci-required — TraigentSchema#392; `needs:` cannot cross workflow files).
# Diffs changed traigent_schema/schemas/**/*.json files against $base_ref and
# classifies each difference BREAKING/non-breaking via the request/response
# mirror-image rules (see the script's module docstring). BLOCKING by owner
# decision (2026-08-07): the rule is "you may not break the contract
# silently" — a genuine tightening is one scripts/breaking_schema_allowlist.json
# entry with a real reason (see reason_rejection() — placeholders don't count), not a
# reason to relax the gate. The script's own failure output names each finding and
# prints the exact JSON to add.
if ! skip breakingschema; then
  section "contract breaking-change gate (ci.yml: breaking-schema-check)"
  # Print the comparison direction up front (defect 2 fix, 2026-09-18): a
  # wrong base_ref used to fail SILENTLY as a wall of false BREAKING
  # findings with no cue that the comparison itself was backwards. Stating
  # "base=$base_ref" here means a bad direction is visible on sight instead
  # of only inferable from the findings.
  # Hosted CI compares the TIP of origin/<PR base> with the head, so the default
  # here is the tip too: the gate must say what CI will say. CI is unchanged.
  # LOCAL_GATE_BREAKING_BASE=merge-base is an explicit opt-in for branches that
  # will never open a PR (a dependency pin branch behind develop, where the tip
  # reads develop's newer additions as removals). It is never a substitute for
  # CI: any PR is still judged against the tip by CI, which stays authoritative.
  breaking_base="$base_ref"
  case "${LOCAL_GATE_BREAKING_BASE:-}" in
    "")
      echo "  • base=${base_ref} (branch=${BRANCH}, base_branch=${base_branch})"
      ;;
    merge-base)
      if ! breaking_base="$(git merge-base HEAD "$base_ref" 2>/dev/null)" || [[ -z "$breaking_base" ]]; then
        echo "  ❌ LOCAL_GATE_BREAKING_BASE=merge-base: cannot compute git merge-base HEAD ${base_ref}; no fallback to the tip"
        FAIL=1
        breaking_base=""
      else
        echo "  • base=${breaking_base} (branch=${BRANCH}, base_branch=${base_branch})"
        echo "  ⚠️  LOCAL_GATE_BREAKING_BASE=merge-base: comparing against fork commit ${breaking_base}, computed from ${base_ref}@$(git rev-parse --short=12 "$base_ref")."
        echo "      Hosted CI still compares against the TIP of ${base_ref}; this result does not replace CI."
      fi
      ;;
    *)
      echo "  ❌ LOCAL_GATE_BREAKING_BASE='${LOCAL_GATE_BREAKING_BASE}' is not valid; the only accepted value is 'merge-base' (or leave it unset)"
      FAIL=1
      breaking_base=""
      ;;
  esac
  if [[ -z "$breaking_base" ]]; then
    echo "  ❌ breaking-change check not run: no valid comparison base (see above)"
  elif command -v "$GATE_PY" >/dev/null 2>&1 && [[ -f scripts/breaking_schema_check.py ]]; then
    if "$GATE_PY" scripts/breaking_schema_check.py --check --base-ref "$breaking_base"; then
      echo "  ✅ no un-acknowledged BREAKING contract changes"
    else
      echo "  ❌ BREAKING contract change(s) found (see above) — add a reviewed"
      echo "      scripts/breaking_schema_allowlist.json entry (JSON printed above) or fix the schema"
      FAIL=1
    fi
  else
    echo "  ❌ scripts/breaking_schema_check.py not found; required because this gate mirrors CI"
    FAIL=1
  fi
fi

# ── 5. spine preflight (trail reminder) ───────────────────────────────────
# This repo has no policy-surface globs / require-spine-session gate, so this is
# a REMINDER, not a blocker: CI's spine-trail-gate.yml checks the PR BODY for a
# Spine-Trail:/Spine: line, which doesn't exist pre-push. Surface it so the
# branch gets a trail before `gh pr create`.
if ! skip spine; then
  section "spine preflight (spine-trail-gate.yml — reminder)"
  range="HEAD"; git rev-parse --verify --quiet "$base_ref" >/dev/null && range="${base_ref}..HEAD"
  if git log "$range" --format=%B 2>/dev/null | grep -Eqi '^[[:space:]]*Spine-Trail:[[:space:]]*st_[0-9a-f]{12}' \
     || git log "$range" --format=%B 2>/dev/null | grep -Eqi '^[[:space:]]*Spine:[[:space:]]*(cs_[0-9a-z]{6,}|none[[:space:]]*\(reason:)'; then
    echo "  ✅ a Spine-Trail/Spine mark is present in this branch's commits"
  else
    echo "  ⚠️  no Spine-Trail detected on this branch (CI's spine-trail-gate reads the PR BODY)."
    echo "      Create one BEFORE 'gh pr create', then add its line to the PR body:"
    echo "        python3 <workspace>/tools/spine-trail/spine_trail.py get-or-create \\"
    echo "          --repo TraigentSchema --branch ${BRANCH} --base-branch ${base_branch} \\"
    echo "          --kind <feature|bug_fix|change> --source-type <type> \\"
    echo "          --source-ref \"<ref>\" --changed-paths \"<files>\""
    echo "      Accepted PR-body markers: 'Spine-Trail: st_…', 'Spine: cs_…', 'Spine: none (reason: …)'."
  fi
fi

# ── 6. SonarQube quality gate (main-bound only) ───────────────────────────
# `SonarCloud Code Analysis` is a required check on main-targeting PRs and is not
# required on develop, so this approximation runs for main-bound work only and
# develop pushes stay fast.
if [[ "$MAIN_BOUND" == "1" ]] && ! skip sonar; then
  section "SonarQube quality gate (main-bound: $BRANCH)"
  have_creds=0
  { [[ -n "${SONAR_TOKEN:-}" ]] || [[ -f .env.sonar ]]; } && have_creds=1
  if [[ "$have_creds" == "0" ]]; then
    echo "  ❌ main-bound push: the SonarCloud Code Analysis check is required on this PR,"
    echo "     and no SONAR_TOKEN/.env.sonar was found to approximate it locally."
    echo "     Set SONAR_HOST_URL + SONAR_TOKEN (self-hosted SonarQube or SonarCloud) and re-run,"
    echo "     or run the scan another way, then push. (bypass: git push --no-verify)"
    FAIL=1
  elif ! command -v docker >/dev/null 2>&1 && ! command -v sonar-scanner >/dev/null 2>&1; then
    echo "  ❌ need Docker or sonar-scanner for the local SonarQube gate (main-bound)."
    FAIL=1
  else
    host="${SONAR_HOST_URL:-http://localhost:9000}"
    echo "  🔎 scanning against $host with qualitygate.wait=true …"
    # Produce coverage so the gate's new-code conditions can evaluate it.
    # relative_files makes the report's paths repo-relative (traigent_schema/...),
    # which resolve inside the scanner container where the repo is mounted at /usr/src.
    rm -f coverage.xml
    covrc="$(mktemp)"; printf '[run]\nrelative_files = True\n' > "$covrc"
    covlog="$(mktemp)"
    "$GATE_PY" -m pytest tests/ -q -p no:cacheprovider \
      --cov=traigent_schema --cov-config="$covrc" --cov-report=xml:coverage.xml >"$covlog" 2>&1 || true
    rm -f "$covrc"
    if [[ ! -s coverage.xml ]]; then
      echo "  ❌ coverage run produced no coverage.xml; refusing to scan with no coverage. Last output:"
      tail -n 20 "$covlog" | sed 's/^/     /'
      rm -f "$covlog"
      FAIL=1
    else
    rm -f "$covlog"
    rc=0
    if command -v docker >/dev/null 2>&1; then
      net=""; [[ "$host" == *localhost* || "$host" == *127.0.0.1* ]] && net="--network=host"
      # In a linked worktree `.git` is a file pointing at the git common dir, outside
      # the mount, so the scanner cannot open the repository. Mount that dir read-only
      # at the same absolute path so the pointer resolves.
      git_mount=()
      common_dir="$(git rev-parse --path-format=absolute --git-common-dir 2>/dev/null || true)"
      if [[ -n "$common_dir" && -d "$common_dir" && "$common_dir" != "$PWD/.git" ]]; then
        git_mount=(-v "$common_dir":"$common_dir":ro)
      fi
      docker run --rm $net -e SONAR_HOST_URL="$host" -e SONAR_TOKEN \
        -v "$PWD":"$PWD" ${git_mount[@]+"${git_mount[@]}"} -w "$PWD" sonarsource/sonar-scanner-cli:latest \
        -Dsonar.projectBaseDir="$PWD" \
        -Dsonar.projectKey=Traigent_TraigentSchema \
        -Dsonar.python.coverage.reportPaths=coverage.xml \
        -Dsonar.qualitygate.wait=true -Dsonar.qualitygate.timeout=300 || rc=$?
    else
      sonar-scanner -Dsonar.host.url="$host" \
        -Dsonar.projectKey=Traigent_TraigentSchema \
        -Dsonar.python.coverage.reportPaths=coverage.xml \
        -Dsonar.qualitygate.wait=true -Dsonar.qualitygate.timeout=300 || rc=$?
    fi
    if [[ $rc -eq 0 ]]; then echo "  ✅ SonarQube quality gate passed"
    else echo "  ❌ SonarQube quality gate FAILED — fix locally before the main PR"; FAIL=1; fi
    fi
  fi
else
  hr; echo "ℹ️  SonarQube step skipped (not a release/hotfix branch). For main-bound"
  echo "   work set LOCAL_GATE_SONAR=1 or push a release/* branch."
fi

hr
if [[ "$FAIL" == "0" ]]; then
  echo "✅ local gate PASSED — safe to push"
else
  echo "❌ local gate FAILED — fix the items above (or 'git push --no-verify' to bypass)"
fi
exit "$FAIL"
