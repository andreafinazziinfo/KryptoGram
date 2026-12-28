#!/usr/bin/env bash
# Applica le impostazioni di sicurezza del repository GitHub (LOCAL_TODO.md sez. 1).
# Da eseguire UNA VOLTA dal tuo PC, con la GitHub CLI autenticata come proprietario del repository
# (gh auth login). Non puo' girare da CI ne' dall'ambiente dell'AI: servono permessi di amministratore.
#
#   scripts/apply_github_settings.sh --dry-run    mostra cosa farebbe, senza cambiare nulla
#   scripts/apply_github_settings.sh              applica
#
# Cosa fa (tutto idempotente, si puo' rilanciare):
#   1. protezione di `main`: PR obbligatoria (0 approvazioni: sei l'unico utente), controlli obbligatori
#      (lint, mypy, security, web, interop, test Linux e Windows su Python 3.10 e 3.13), niente force push,
#      niente cancellazione, cronologia lineare. macOS NON e' obbligatorio (i runner a volte non partono).
#      `enforce_admins` resta disattivato: se la CI e' rotta puoi ancora unire da amministratore.
#   2. regola sui tag `v*`: niente cancellazione ne' riscrittura (le attestazioni vincolano refs/tags/vX.Y.Z).
#   3. ambiente `pypi`: revisore obbligatorio = il proprietario, deploy solo da tag `v*`.
#   4. Dependabot alerts, aggiornamenti di sicurezza e segnalazione privata delle vulnerabilita'.
#   5. permessi del workflow in sola lettura (default) e senza approvare PR da workflow.
set -euo pipefail

REPO="${KRYPTOGRAM_REPO:-andreafinazziinfo/KryptoGram}"
DRY=0
[ "${1:-}" = "--dry-run" ] && DRY=1

command -v gh >/dev/null || { echo "Serve la GitHub CLI (gh)." >&2; exit 1; }
if [ "$DRY" = 0 ]; then
  gh auth status >/dev/null 2>&1 || { echo "Esegui prima: gh auth login" >&2; exit 1; }
fi

run() {  # run <descrizione> <comando gh api ...>
  local desc="$1"; shift
  if [ "$DRY" = 1 ]; then echo "[dry-run] $desc"; return 0; fi
  echo "-> $desc"
  "$@" >/dev/null
}

OWNER_ID="$(gh api "users/${REPO%%/*}" --jq .id 2>/dev/null || echo 0)"

PROTECTION=$(cat <<JSON
{
  "required_status_checks": {"strict": false, "contexts": [
    "Lint (ruff)", "Type check (mypy)", "Security (bandit, pip-audit)",
    "Web Terminal (node 22)", "Interop Python <-> Web (vettori NXS3)",
    "Test (py3.10, ubuntu-latest)", "Test (py3.13, ubuntu-latest)",
    "Test (py3.10, windows-latest)", "Test (py3.13, windows-latest)"
  ]},
  "enforce_admins": false,
  "required_pull_request_reviews": {"required_approving_review_count": 0, "dismiss_stale_reviews": false,
                                     "require_code_owner_reviews": false},
  "restrictions": null,
  "required_linear_history": true,
  "allow_force_pushes": false,
  "allow_deletions": false,
  "required_conversation_resolution": false
}
JSON
)
run "protezione del ramo main" \
  bash -c "printf '%s' '$PROTECTION' | gh api -X PUT repos/$REPO/branches/main/protection --input -"

TAG_RULESET=$(cat <<'JSON'
{
  "name": "Tag di release v* protetti",
  "target": "tag",
  "enforcement": "active",
  "conditions": {"ref_name": {"include": ["refs/tags/v*"], "exclude": []}},
  "rules": [{"type": "deletion"}, {"type": "non_fast_forward"}, {"type": "update"}]
}
JSON
)
EXISTING="$(gh api "repos/$REPO/rulesets" --jq '.[] | select(.name=="Tag di release v* protetti") | .id' 2>/dev/null || true)"
if [ -n "$EXISTING" ]; then
  run "aggiorno la regola sui tag v* (id $EXISTING)" \
    bash -c "printf '%s' '$TAG_RULESET' | gh api -X PUT repos/$REPO/rulesets/$EXISTING --input -"
else
  run "creo la regola sui tag v*" \
    bash -c "printf '%s' '$TAG_RULESET' | gh api -X POST repos/$REPO/rulesets --input -"
fi

ENV_BODY=$(cat <<JSON
{"reviewers": [{"type": "User", "id": $OWNER_ID}],
 "deployment_branch_policy": {"protected_branches": false, "custom_branch_policies": true}}
JSON
)
run "ambiente pypi con revisore obbligatorio" \
  bash -c "printf '%s' '$ENV_BODY' | gh api -X PUT repos/$REPO/environments/pypi --input -"
run "ambiente pypi: deploy solo da tag v*" \
  gh api -X POST "repos/$REPO/environments/pypi/deployment-branch-policies" -f name='v*' -f type=tag \
  || echo "   (la regola sul tag esiste gia', va bene)"

run "Dependabot alerts" gh api -X PUT "repos/$REPO/vulnerability-alerts"
run "aggiornamenti di sicurezza automatici" gh api -X PUT "repos/$REPO/automated-security-fixes"
run "segnalazione privata delle vulnerabilita'" gh api -X PUT "repos/$REPO/private-vulnerability-reporting"
run "permessi del workflow in sola lettura" \
  gh api -X PUT "repos/$REPO/actions/permissions/workflow" -f default_workflow_permissions=read \
  -F can_approve_pull_request_reviews=false

echo
echo "Fatto. Controlla: gh api repos/$REPO/branches/main/protection --jq '.required_status_checks.contexts'"
echo "Nota: l'ambiente pypi serve solo quando pubblichi su PyPI (docs/RELEASE.md sez. 5)."
