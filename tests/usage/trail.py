"""Synthetic CloudTrail records for the starter-org scenario.

The story: alice assumes ci-deployer, and from that session assumes admin, which
then lists users (the alice -> ci-deployer -> admin path, exercised hop by hop).
ci-deployer also creates a Lambda function, but passes it an unrelated role, so
its PassRole edge to admin is used without being exercised. alice's attempt to
attach a policy to herself is denied, so that grant stays unused.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

ACCOUNT = "111122223333"
ALICE = f"arn:aws:iam::{ACCOUNT}:user/alice"
DEPLOYER = f"arn:aws:iam::{ACCOUNT}:role/ci-deployer"
ADMIN = f"arn:aws:iam::{ACCOUNT}:role/admin"
T0 = datetime(2026, 12, 1, 9, 0, tzinfo=UTC)


def at(minutes: int) -> str:
    return (T0 + timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")


def user(arn: str) -> dict[str, Any]:
    return {
        "type": "IAMUser",
        "arn": arn,
        "accountId": ACCOUNT,
        "userName": arn.split("/")[-1],
    }


def session(role_arn: str, name: str, source_identity: str = "") -> dict[str, Any]:
    role = role_arn.split("/")[-1]
    context: dict[str, Any] = {
        "sessionIssuer": {"type": "Role", "arn": role_arn, "userName": role},
        "attributes": {"creationDate": at(0)},
    }
    if source_identity:
        context["sourceIdentity"] = source_identity
    return {
        "type": "AssumedRole",
        "arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/{role}/{name}",
        "accountId": ACCOUNT,
        "sessionContext": context,
    }


def assume(
    minutes: int, caller: dict[str, Any], role_arn: str, name: str
) -> dict[str, Any]:
    role = role_arn.split("/")[-1]
    return {
        "eventTime": at(minutes),
        "eventSource": "sts.amazonaws.com",
        "eventName": "AssumeRole",
        "userIdentity": caller,
        "requestParameters": {
            "roleArn": role_arn,
            "roleSessionName": name,
            "sourceIdentity": "alice",
        },
        "responseElements": {
            "assumedRoleUser": {
                "arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/{role}/{name}",
                "assumedRoleId": f"AROA:{name}",
            },
            "sourceIdentity": "alice",
        },
    }


def call(
    minutes: int,
    caller: dict[str, Any],
    source: str,
    name: str,
    params: dict[str, Any] | None = None,
    error: str | None = None,
) -> dict[str, Any]:
    record: dict[str, Any] = {
        "eventTime": at(minutes),
        "eventSource": source,
        "eventName": name,
        "userIdentity": caller,
        "requestParameters": params,
    }
    if error:
        record["errorCode"] = error
    return record


def records() -> list[dict[str, Any]]:
    return [
        assume(0, user(ALICE), DEPLOYER, "alice-1"),
        assume(5, session(DEPLOYER, "alice-1", "alice"), ADMIN, "alice-2"),
        call(10, session(ADMIN, "alice-2", "alice"), "iam.amazonaws.com", "ListUsers"),
        call(
            30,
            session(DEPLOYER, "build"),
            "lambda.amazonaws.com",
            "CreateFunction20150331",
            {
                "functionName": "build",
                "role": f"arn:aws:iam::{ACCOUNT}:role/build-runner",
            },
        ),
        call(
            40,
            user(ALICE),
            "iam.amazonaws.com",
            "AttachUserPolicy",
            {
                "userName": "alice",
                "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess",
            },
            error="AccessDenied",
        ),
        call(
            50,
            {"type": "AWSService", "invokedBy": "lambda.amazonaws.com"},
            "sts.amazonaws.com",
            "AssumeRole",
            {"roleArn": DEPLOYER},
        ),
    ]


def document() -> dict[str, Any]:
    return {"Records": records()}
