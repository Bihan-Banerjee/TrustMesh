#!/usr/bin/env bash
# TrustMesh end-to-end demo (Linux/macOS).
# Runs the full pipeline against the starter-org scenario using the CLI.
#
#   bash scripts/demo.sh
#
# Assumes the package is installed in .venv (see the README quick start).

set -euo pipefail
cd "$(dirname "$0")/.."

if [ -x ".venv/bin/trustmesh" ]; then
  TRUSTMESH=".venv/bin/trustmesh"
else
  TRUSTMESH="trustmesh"
fi

section() {
  echo
  printf '=%.0s' {1..70}; echo
  echo "  $1"
  printf '=%.0s' {1..70}; echo
}

section "1. Which matcher backend is active"
"$TRUSTMESH" version

section "2. Materialize the built-in scenarios"
"$TRUSTMESH" scenarios list
"$TRUSTMESH" scenarios emit

section "3. Find, score, and explain escalation paths"
"$TRUSTMESH" analyze scenarios/starter-org/environment.json --explain

section "4. Remediate: recommend fixes and measure the effect"
"$TRUSTMESH" remediate scenarios/starter-org/environment.json --diff

section "5. Temporal drift: how the attack surface grew over time"
"$TRUSTMESH" timeline starter-org

section "6. Plain-language stakeholder report (deterministic)"
"$TRUSTMESH" report scenarios/starter-org/environment.json

echo
echo "Demo complete. Start the API with 'trustmesh serve' and the UI with 'npm run dev' in frontend/."
