"""Colors for the terminal renderer.

Edges are colored by what they let an attacker do (their verb); nodes by what they
are (identity type, or resource sensitivity), with escalation targets and the
nodes on an attack path standing out. Colors are 0-255 RGB triples.
"""

from __future__ import annotations

from trustmesh.ir.edges import EdgeVerb

RGB = tuple[int, int, int]

BACKGROUND: RGB = (11, 13, 20)

EDGE_COLORS: dict[str, RGB] = {
    # Becoming another principal.
    EdgeVerb.CAN_ASSUME.value: (92, 172, 255),
    EdgeVerb.CAN_RUN_AS.value: (178, 132, 255),
    EdgeVerb.CAN_PASS_ROLE.value: (255, 166, 64),
    # Minting credentials for another principal.
    EdgeVerb.CAN_CREATE_CREDENTIAL.value: (255, 92, 132),
    # Rewriting another principal's permissions or trust.
    EdgeVerb.CAN_MODIFY_POLICY_OF.value: (255, 214, 10),
    EdgeVerb.CAN_ATTACH_POLICY_TO.value: (255, 214, 10),
    # Reaching data.
    EdgeVerb.CAN_ACCESS.value: (80, 206, 140),
    EdgeVerb.MEMBER_OF.value: (124, 134, 156),
}
DEFAULT_EDGE: RGB = (124, 134, 156)

IDENTITY_COLORS: dict[str, RGB] = {
    "user": (120, 200, 255),
    "role": (186, 156, 255),
    "group": (150, 160, 184),
    "federated": (255, 150, 60),
    "service": (110, 220, 210),
    "root": (255, 70, 70),
}
SENSITIVITY_COLORS: dict[str, RGB] = {
    "secrets": (255, 70, 70),
    "financial": (255, 120, 60),
    "pii": (255, 160, 60),
    "prod": (240, 200, 80),
    "internal": (130, 200, 150),
    "none": (120, 132, 150),
}
EXTERNAL: RGB = (255, 150, 60)
ADMIN_TARGET: RGB = (255, 56, 72)
PATH_SOURCE: RGB = (255, 236, 140)
DEFAULT_NODE: RGB = (160, 170, 190)

# Labels drawn over character backends.
LABEL: RGB = (232, 236, 244)
LABEL_FOCUS: RGB = (255, 236, 140)

# Verb legend shown by the CLI: (label, color) for the groups above.
LEGEND: tuple[tuple[str, RGB], ...] = (
    ("assume", EDGE_COLORS[EdgeVerb.CAN_ASSUME.value]),
    ("run-as", EDGE_COLORS[EdgeVerb.CAN_RUN_AS.value]),
    ("pass-role", EDGE_COLORS[EdgeVerb.CAN_PASS_ROLE.value]),
    ("mint credential", EDGE_COLORS[EdgeVerb.CAN_CREATE_CREDENTIAL.value]),
    ("rewrite policy", EDGE_COLORS[EdgeVerb.CAN_MODIFY_POLICY_OF.value]),
    ("access data", EDGE_COLORS[EdgeVerb.CAN_ACCESS.value]),
    ("member of", EDGE_COLORS[EdgeVerb.MEMBER_OF.value]),
)
