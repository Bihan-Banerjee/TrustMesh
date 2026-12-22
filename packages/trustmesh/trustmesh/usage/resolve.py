"""Map the principals and names CloudTrail reports onto environment identities."""

from __future__ import annotations

from trustmesh.ir.models import Environment, IdentityType

_TYPE_PREFIX = {
    IdentityType.ROLE: "role",
    IdentityType.USER: "user",
    IdentityType.GROUP: "group",
}


def parse_iam_arn(arn: str) -> tuple[str, str, str] | None:
    """(account, kind, name) of an IAM or STS ARN; the path is dropped.

    ``arn:aws:sts::123:assumed-role/Deployer/session`` maps to the role ``Deployer``.
    """

    parts = arn.split(":", 5)
    if len(parts) != 6 or parts[0] != "arn" or parts[2] not in {"iam", "sts"}:
        return None
    account, resource = parts[4], parts[5]
    if resource == "root":
        return account, "root", ""
    kind, _, rest = resource.partition("/")
    if not rest:
        return None
    if kind == "assumed-role":
        return account, "role", rest.split("/", 1)[0]
    if kind in {"role", "user", "group"}:
        return account, kind, rest.rsplit("/", 1)[-1]
    return None


class Resolver:
    """Resolve ARNs (with or without a path) and ``role/NAME`` names to identity ids."""

    def __init__(self, env: Environment) -> None:
        self.ids = {i.identity_id for i in env.identities}
        self._by_arn: dict[tuple[str, str, str], str] = {}
        self._by_name: dict[tuple[str, str], list[str]] = {}
        self.groups: dict[str, list[str]] = {}
        for identity in env.identities:
            kind = _TYPE_PREFIX.get(identity.type)
            if identity.type is IdentityType.ROOT:
                self._by_arn[(identity.account, "root", "")] = identity.identity_id
            parsed = parse_iam_arn(identity.identity_id)
            if parsed is not None:
                self._by_arn.setdefault(parsed, identity.identity_id)
                kind = kind or parsed[1]
            if kind is not None:
                name = parsed[2] if parsed is not None else identity.name
                self._by_name.setdefault((kind, name.lower()), []).append(
                    identity.identity_id
                )
            for group in identity.group_ids:
                self.groups.setdefault(group, []).append(identity.identity_id)

    def identity(self, value: str) -> str | None:
        if not value:
            return None
        if value in self.ids:
            return value
        parsed = parse_iam_arn(value)
        if parsed is not None:
            if parsed[1] == "root":
                # An account root that is not an identity here is an external
                # principal; the graph names it by its root ARN.
                return self._by_arn.get(parsed, f"arn:aws:iam::{parsed[0]}:root")
            found = self._by_arn.get(parsed)
            if found is None:
                candidates = self._by_name.get((parsed[1], parsed[2].lower()), [])
                same_account = [c for c in candidates if f"::{parsed[0]}:" in c]
                found = same_account[0] if len(same_account) == 1 else None
            return found
        kind, _, name = value.partition("/")
        if kind in {"role", "user", "group"} and name:
            candidates = self._by_name.get((kind, name.lower()), [])
            return candidates[0] if len(candidates) == 1 else None
        return None

    def reference(self, value: str) -> str:
        """An identity id for an identity reference, otherwise the value unchanged."""

        return self.identity(value) or value

    def members(self, group_id: str) -> list[str]:
        return self.groups.get(group_id, [])
