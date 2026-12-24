"""Edge cases of graph construction and the incremental rebuild."""

from __future__ import annotations

from typing import Any

from trustmesh.graph import build_graph, to_networkx
from trustmesh.graph.incremental import rebuild_for_edit
from trustmesh.graph.tiling import tile_graph
from trustmesh.ingest.aws import parse_policy_document, parse_trust_statements
from trustmesh.ir.edges import EdgeVerb
from trustmesh.ir.models import (
    Account,
    Environment,
    Identity,
    IdentityType,
    InlinePolicy,
    Policy,
    PolicyKind,
    Resource,
)
from trustmesh.policy.context import RequestContext
from trustmesh.remediate.apply import apply_edits
from trustmesh.remediate.model import EditKind, PolicyEdit

ACCT = "111122223333"
PARTNER = "444455556666"


def _arn(kind: str, name: str, account: str = ACCT) -> str:
    return f"arn:aws:iam::{account}:{kind}/{name}"


def _inline(name: str, *statements: dict[str, Any]) -> InlinePolicy:
    policy = parse_policy_document(
        {"Version": "2012-10-17", "Statement": list(statements)},
        policy_id=f"inline::{name}",
        name=name,
        kind=PolicyKind.INLINE,
    )
    return InlinePolicy(name=name, statements=policy.statements)


def _allow(
    action: str | list[str], resource: str | list[str] = "*", **extra: Any
) -> dict[str, Any]:
    return {"Effect": "Allow", "Action": action, "Resource": resource, **extra}


def _role(name: str, trust: list[dict[str, Any]], **fields: Any) -> Identity:
    arn = _arn("role", name)
    return Identity(
        identity_id=arn,
        name=name,
        type=IdentityType.ROLE,
        account=ACCT,
        trust_policy=parse_trust_statements(
            {"Version": "2012-10-17", "Statement": trust}, role_id=arn
        ),
        **fields,
    )


def _user(name: str, *statements: dict[str, Any], **fields: Any) -> Identity:
    inline = [_inline(f"{name}-policy", *statements)] if statements else []
    return Identity(
        identity_id=_arn("user", name),
        name=name,
        type=IdentityType.USER,
        account=ACCT,
        inline_policies=inline,
        **fields,
    )


def _env(
    identities: list[Identity],
    resources: list[Resource] | None = None,
    policies: list[Policy] | None = None,
    accounts: list[Account] | None = None,
) -> Environment:
    return Environment(
        environment_id="edges",
        accounts=accounts or [Account(account_id=ACCT)],
        identities=identities,
        resources=resources or [],
        policies={p.policy_id: p for p in policies or []},
    )


def _edges(
    env: Environment, verb: EdgeVerb, context: RequestContext | None = None
) -> set[tuple[str, str]]:
    graph = build_graph(env, context)
    return {(e.src, e.dst) for e in graph.edges if e.verb is verb}


# -- identity-driven edges ----------------------------------------------------------


def test_wildcard_targets_join_concrete_ones_and_wrong_types_are_skipped() -> None:
    attacker = _user(
        "attacker",
        _allow(
            "iam:AttachUserPolicy",
            [_arn("user", "dev-a"), _arn("user", "dev-*")],
        ),
        _allow("iam:AttachRolePolicy"),
        group_ids=[_arn("group", "never-defined")],
    )
    env = _env(
        [
            attacker,
            _user("dev-a"),
            _user("dev-b"),
            _user("ops"),
            _role("app", []),
            Identity(
                identity_id=_arn("group", "staff"),
                name="staff",
                type=IdentityType.GROUP,
                account=ACCT,
            ),
        ]
    )
    graph = build_graph(env)
    attach = {
        e.dst
        for e in graph.out_edges(attacker.identity_id)
        if e.action == "iam:AttachUserPolicy"
    }
    assert attach == {_arn("user", "dev-a"), _arn("user", "dev-b")}
    roles = {
        e.dst
        for e in graph.out_edges(attacker.identity_id)
        if e.action == "iam:AttachRolePolicy"
    }
    assert roles == {_arn("role", "app")}
    # A membership in a group the environment does not define draws no edge.
    assert not [
        e for e in graph.out_edges(attacker.identity_id) if e.verb is EdgeVerb.MEMBER_OF
    ]


def test_pass_role_needs_an_allow_and_a_trusted_service() -> None:
    ec2 = {"Service": "ec2.amazonaws.com"}
    passer = _user(
        "passer",
        _allow(["iam:PassRole", "ec2:RunInstances"]),
        {"Effect": "Deny", "Action": "iam:PassRole", "Resource": _arn("role", "denied")},
    )
    env = _env(
        [
            passer,
            _role(
                "denied",
                [{"Effect": "Allow", "Principal": ec2, "Action": "sts:AssumeRole"}],
            ),
            _role(
                "guarded",
                [
                    {"Effect": "Deny", "Principal": ec2, "Action": "sts:AssumeRole"},
                    {"Effect": "Allow", "Principal": ec2, "Action": "sts:TagSession"},
                    {
                        "Effect": "Allow",
                        "Principal": {"AWS": passer.identity_id},
                        "Action": "sts:AssumeRole",
                    },
                    {
                        "Effect": "Allow",
                        "Principal": ec2,
                        "Action": "sts:AssumeRole",
                        "Condition": {"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}},
                    },
                ],
            ),
            _role(
                "open",
                [{"Effect": "Allow", "Principal": ec2, "Action": "sts:AssumeRole"}],
            ),
        ]
    )
    context = RequestContext({"aws:SourceIp": ("203.0.113.9",)})
    passes = _edges(env, EdgeVerb.CAN_PASS_ROLE, context)
    assert (passer.identity_id, _arn("role", "denied")) not in passes
    assert (passer.identity_id, _arn("role", "guarded")) in passes
    run_as = {dst for _, dst in _edges(env, EdgeVerb.CAN_RUN_AS, context)}
    assert run_as == {_arn("role", "open")}


def test_targets_that_are_missing_or_denied_draw_no_edge() -> None:
    ec2 = {"Service": "ec2.amazonaws.com"}
    attacker = _user(
        "attacker",
        _allow("iam:AttachUserPolicy", [_arn("user", "missing"), _arn("user", "locked")]),
        {
            "Effect": "Deny",
            "Action": "iam:AttachUserPolicy",
            "Resource": _arn("user", "locked"),
        },
        _allow("iam:PassRole", _arn("role", "worker")),
    )
    worker = _role(
        "worker", [{"Effect": "Allow", "Principal": ec2, "Action": "sts:AssumeRole"}]
    )
    graph = build_graph(_env([attacker, _user("locked"), worker]))
    verbs = {(e.verb, e.dst) for e in graph.out_edges(attacker.identity_id)}
    assert verbs == {(EdgeVerb.CAN_PASS_ROLE, worker.identity_id)}


# -- trust ----------------------------------------------------------------------


def test_trust_skips_the_role_itself_repeats_groups_and_blocked_externals() -> None:
    root = f"arn:aws:iam::{ACCT}:root"
    partner_root = f"arn:aws:iam::{PARTNER}:root"
    dev = _user("dev")
    role = _role(
        "shared",
        [
            {
                "Effect": "Allow",
                "Principal": {"AWS": [root, dev.identity_id]},
                "Action": "sts:AssumeRole",
            },
            {
                "Effect": "Allow",
                "Principal": {"AWS": partner_root},
                "Action": "sts:AssumeRole",
            },
            {
                "Effect": "Allow",
                "Principal": {"AWS": partner_root},
                "Action": "sts:AssumeRole",
            },
            {
                "Effect": "Allow",
                "Principal": {"AWS": _arn("role", "deployer", PARTNER)},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-mine"}},
            },
        ],
    )
    group = Identity(
        identity_id=_arn("group", "staff"),
        name="staff",
        type=IdentityType.GROUP,
        account=ACCT,
    )
    env = _env(
        [dev, role, group],
        accounts=[
            Account(account_id=ACCT, org_id="o-mine"),
            Account(account_id=PARTNER, org_id="o-theirs"),
        ],
    )
    assumers = {
        src for src, dst in _edges(env, EdgeVerb.CAN_ASSUME) if dst == role.identity_id
    }
    assert assumers == {dev.identity_id, partner_root}


def test_public_trust_reaches_every_user_and_role_but_no_group() -> None:
    role = _role(
        "public", [{"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole"}]
    )
    dev = _user("dev")
    group = Identity(
        identity_id=_arn("group", "staff"),
        name="staff",
        type=IdentityType.GROUP,
        account=ACCT,
    )
    assumers = {src for src, dst in _edges(_env([role, dev, group]), EdgeVerb.CAN_ASSUME)}
    assert assumers == {dev.identity_id, "external:public"}


def test_specific_external_principals_become_nodes() -> None:
    partner_role = _arn("role", "deployer", PARTNER)
    role = _role(
        "shared",
        [
            {
                "Effect": "Allow",
                "Principal": {
                    "AWS": [partner_role, _arn("user", "gone"), "AIDAEXAMPLEUNIQUEID"],
                    "Federated": "cognito-identity.amazonaws.com",
                },
                "Action": "sts:AssumeRole",
            }
        ],
    )
    graph = build_graph(_env([role, _user("dev")]))
    assert graph.nodes[partner_role].attrs["external"] == "true"
    assert graph.nodes[partner_role].label == f"external principal {partner_role}"
    sources = {
        e.src for e in graph.in_edges(role.identity_id) if e.verb is EdgeVerb.CAN_ASSUME
    }
    assert sources == {partner_role}


# -- resource policies ------------------------------------------------------------


def _bucket(name: str, policy_id: str | None) -> Resource:
    return Resource(
        arn=f"arn:aws:s3:::{name}",
        name=name,
        service="s3",
        resource_type="bucket",
        account=ACCT,
        resource_policy_id=policy_id,
    )


def _resource_policy(arn: str, *statements: dict[str, Any]) -> Policy:
    return parse_policy_document(
        {"Version": "2012-10-17", "Statement": list(statements)},
        policy_id=f"{arn}::resource-policy",
        name="resource",
        kind=PolicyKind.RESOURCE,
        attached_to=arn,
    )


def test_resource_policies_only_expose_what_they_allow() -> None:
    partner = {"AWS": f"arn:aws:iam::{PARTNER}:root"}
    data = _bucket("data", "arn:aws:s3:::data::resource-policy")
    queue = Resource(
        arn=f"arn:aws:sqs:us-east-1:{ACCT}:jobs",
        name="jobs",
        service="sqs",
        resource_type="queue",
        account=ACCT,
        resource_policy_id=f"arn:aws:sqs:us-east-1:{ACCT}:jobs::resource-policy",
    )
    topic = Resource(
        arn=f"arn:aws:sns:us-east-1:{ACCT}:alerts",
        name="alerts",
        service="sns",
        resource_type="topic",
        account=ACCT,
        resource_policy_id=f"arn:aws:sns:us-east-1:{ACCT}:alerts::resource-policy",
    )
    policies = [
        _resource_policy(
            data.arn,
            {"Effect": "Deny", "Principal": partner, "Action": "s3:*", "Resource": "*"},
            {
                "Effect": "Allow",
                "Principal": partner,
                "Action": "sqs:SendMessage",
                "Resource": "*",
            },
            {
                "Effect": "Allow",
                "Principal": partner,
                "NotAction": "s3:Delete*",
                "Resource": "*",
            },
            {
                "Effect": "Allow",
                "Principal": {"AWS": _arn("role", "reader", PARTNER)},
                "Action": "s3:GetObject",
                "Resource": "*",
                "Condition": {"StringEquals": {"aws:PrincipalAccount": ACCT}},
            },
        ),
        _resource_policy(
            queue.arn,
            {"Effect": "Allow", "Principal": partner, "Action": "sqs:*", "Resource": "*"},
        ),
        _resource_policy(
            topic.arn,
            {"Effect": "Allow", "Principal": partner, "Action": "*", "Resource": "*"},
            {
                "Effect": "Allow",
                "Principal": partner,
                "Action": "s3:GetObject",
                "Resource": "*",
            },
        ),
    ]
    env = _env(
        [_user("dev")],
        resources=[data, queue, topic, _bucket("orphan", "arn:aws:s3:::orphan::missing")],
        policies=policies,
    )
    graph = build_graph(env)
    access = {(e.dst, e.action) for e in graph.edges if e.verb is EdgeVerb.CAN_ACCESS}
    assert access == {
        (data.arn, "s3:GetObject"),
        (queue.arn, "sqs:*"),
        (topic.arn, "*"),
    }
    # The blocked statement never draws the reader's node.
    assert _arn("role", "reader", PARTNER) not in graph.nodes


# -- incremental rebuild ----------------------------------------------------------


def _same_edges(env: Environment, edit: PolicyEdit) -> None:
    edited = apply_edits(env, [edit])
    incremental = rebuild_for_edit(build_graph(env), edited, edit)
    full = build_graph(edited)
    key = lambda g: {(e.src, e.dst, e.verb, e.action) for e in g.edges}  # noqa: E731
    assert key(incremental) == key(full)


def test_incremental_group_admin_and_resource_edits_match_a_full_build() -> None:
    group_arn = _arn("group", "builders")
    group = Identity(
        identity_id=group_arn,
        name="builders",
        type=IdentityType.GROUP,
        account=ACCT,
        inline_policies=[
            _inline("build", {**_allow("iam:AttachUserPolicy"), "Sid": "Attach"})
        ],
    )
    member = _user("member", group_ids=[group_arn])
    admin = _user(
        "admin",
        {**_allow("*"), "Sid": "Everything"},
        {**_allow("iam:PassRole"), "Sid": "Pass"},
    )
    reader = _user("reader", _allow("s3:GetObject", "arn:aws:s3:::data/*"))
    data = _bucket("data", "arn:aws:s3:::data::resource-policy")
    bucket_policy = _resource_policy(
        data.arn,
        {
            "Sid": "Partner",
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{PARTNER}:root"},
            "Action": "s3:GetObject",
            "Resource": "*",
        },
        {
            "Sid": "Keep",
            "Effect": "Deny",
            "Principal": "*",
            "Action": "s3:DeleteBucket",
            "Resource": "*",
        },
    )
    env = _env(
        [group, member, admin, reader, _user("bystander")], [data], [bucket_policy]
    )
    _same_edges(
        env, PolicyEdit(EditKind.REMOVE_STATEMENT, f"{group_arn}::build", "Attach")
    )
    _same_edges(
        env,
        PolicyEdit(
            EditKind.REMOVE_STATEMENT, f"{admin.identity_id}::admin-policy", "Pass"
        ),
    )
    _same_edges(
        env, PolicyEdit(EditKind.REMOVE_STATEMENT, bucket_policy.policy_id, "Partner")
    )


# -- exports and tiling -------------------------------------------------------------


def test_networkx_export_keeps_nodes_and_edges() -> None:
    graph = build_graph(
        _env([_user("dev", _allow("iam:AttachUserPolicy")), _user("ops")])
    )
    nx_graph = to_networkx(graph)
    assert nx_graph.number_of_nodes() == len(graph.nodes)
    assert nx_graph.number_of_edges() == len(graph.edges)


def test_tiling_bounds_seeds_drops_unknown_focus_and_dangling_edges() -> None:
    nodes = [{"key": f"n{i}", "attributes": {"kind": "identity"}} for i in range(6)]
    edges = [
        {"source": "n0", "target": "n1", "attributes": {"verb": "can-assume"}},
        {"source": "ghost", "target": "n1", "attributes": {"verb": "can-assume"}},
        {"source": "n4", "target": "n5", "attributes": {"verb": "can-assume"}},
    ]
    tiled = tile_graph(
        {"nodes": nodes, "edges": edges},
        focus="missing",
        limit=2,
        priority={"n0", "n1", "n2", "n3", "absent"},
    )
    assert tiled["meta"]["tiled"] is True
    shown = {n["key"] for n in tiled["nodes"] if not n["key"].startswith("summary:")}
    assert len(shown) == 2
    assert all(e["source"] != "ghost" for e in tiled["edges"])
