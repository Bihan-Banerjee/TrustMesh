"""Generate a synthetic capture history for a scenario.

Produces a sequence of snapshots of the same organization over time by removing
escalation-enabling statements to reconstruct earlier, less-exposed states. This
gives the temporal drift and time-travel features real, deterministic data to
work with: the attack surface visibly grows as risky permissions are added.
"""

from __future__ import annotations

from trustmesh.ingest.scenarios import build_starter_org
from trustmesh.remediate.apply import apply_edits
from trustmesh.remediate.model import EditKind, PolicyEdit
from trustmesh.snapshots.model import Snapshot

ACCOUNT = "111122223333"
_ALICE_INLINE = f"arn:aws:iam::{ACCOUNT}:user/alice::self-service-iam"
_CI_POLICY = f"arn:aws:iam::{ACCOUNT}:policy/ci-deployer-permissions"
_ADMIN_TRUST = f"arn:aws:iam::{ACCOUNT}:role/admin::trust"
_CI_TRUST = f"arn:aws:iam::{ACCOUNT}:role/ci-deployer::trust"
_PARTNER_TRUST = f"arn:aws:iam::{ACCOUNT}:role/partner-access::trust"


def build_starter_history() -> list[Snapshot]:
    """Four captures of the starter org as its attack surface grows."""

    full = build_starter_org()

    # Cumulative removals reconstruct earlier states from the current one.
    remove_self_attach = PolicyEdit(
        EditKind.REMOVE_ACTION, _ALICE_INLINE, "SelfAttach", action="iam:AttachUserPolicy"
    )
    remove_passrole = PolicyEdit(EditKind.REMOVE_STATEMENT, _CI_POLICY, "PassAdminRole")
    remove_admin_trust = PolicyEdit(
        EditKind.REMOVE_STATEMENT, _ADMIN_TRUST, "AllowCiAssume"
    )
    remove_ci_trust = PolicyEdit(EditKind.REMOVE_STATEMENT, _CI_TRUST, "AllowAliceAssume")
    remove_partner_trust = PolicyEdit(
        EditKind.REMOVE_STATEMENT, _PARTNER_TRUST, "AllowCrossAccount"
    )

    t2 = apply_edits(full, [remove_self_attach])
    t1 = apply_edits(t2, [remove_passrole])
    t0 = apply_edits(t1, [remove_admin_trust, remove_ci_trust, remove_partner_trust])

    stamps = [
        "2026-06-01T00:00:00Z",
        "2026-07-01T00:00:00Z",
        "2026-08-15T00:00:00Z",
        "2026-09-24T00:00:00Z",
    ]
    envs = [t0, t1, t2, full]
    snapshots: list[Snapshot] = []
    for stamp, env in zip(stamps, envs, strict=True):
        # Stamp the environment itself so persisted snapshots are distinct.
        stamped = env.model_copy(update={"captured_at": stamp})
        snapshots.append(
            Snapshot(environment_id="starter-org", captured_at=stamp, environment=stamped)
        )
    return snapshots


HISTORIES = {
    "starter-org": build_starter_history,
}
