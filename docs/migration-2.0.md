# Migrating to 2.0

TrustMesh 2.0 turns the protections that were opt-in during 1.x into defaults,
and removes what 1.x deprecated. If you followed the 1.x deprecation warnings,
you have nothing to configure. 2.0 also fixes analysis bugs found in its audit,
so some results change: see [Analysis fixes](#analysis-fixes-that-change-results).

Upgrade from 1.16, the last 1.x release, so its warnings show anything still in
use:

1. Run 1.16 and read its startup log and `trustmesh doctor` output.
2. Fix each item below that applies.
3. Run `trustmesh db upgrade` (the schema is unchanged from 1.14; this is a no-op
   when you are current), then start 2.0.

## The API refuses to start without keys

| | 1.x | 2.0 |
| --- | --- | --- |
| No API keys configured | starts open, logs `api_open_mode_deprecated` | refuses to start |
| `TRUSTMESH_REQUIRE_AUTH` | default `false` | default `true` |

What to do:

- **Production:** create a key per client and configure only the hashed entries.

  ```
  trustmesh keys generate --tenant team-a
  TRUSTMESH_API_KEYS=sha256:<hex>:team-a
  ```

- **Local work:** `trustmesh serve --dev` still runs without keys, on the loopback
  interface only.
- **Behind a gateway that authenticates every request:** set
  `TRUSTMESH_REQUIRE_AUTH=false` to run without keys. The API logs
  `api_open_mode` at startup. Use it only when nothing can reach the API except
  through that gateway.

The Helm chart and the Compose file required keys already; they need no change.

## Plaintext API keys are refused

1.x accepted `key:tenant` entries in `TRUSTMESH_API_KEYS`, and a plaintext key in
`TRUSTMESH_API_KEY`, with the warning `api_plaintext_keys_deprecated`. 2.0 refuses
to start with either. The error names the entry by its key id, never by the key.

Convert each entry without rotating the key, which keeps working for its clients:

```
echo -n "$OLD_KEY" | trustmesh keys hash --tenant team-a
# sha256:<hex>:team-a
```

`TRUSTMESH_API_KEY` takes the same `sha256:<hex>` form and belongs to the
`default` tenant.

**Tenant names.** Hashed entries need tenant names of 1 to 128 letters, digits,
`.`, `_` or `-`, starting with a letter or digit. 1.x plaintext entries allowed
any name. If a 1.x tenant name does not fit, choose a new name and rename the
tenant in the database before you switch, or its data stays under the old name.
Every tenant-scoped table has a `tenant` column: `environments`, `runs`,
`audit_events`, `schedules`, `integrations` and `notifications`.

```sql
-- one statement per table, in one transaction
UPDATE environments SET tenant = 'team-a' WHERE tenant = 'team a';
```

## Helm values from the 1.2 chart are refused

The 1.3 chart renamed these values. 1.x still read the old names and printed a
deprecation note; 2.0 fails the render with the new name to use.

| 1.2 value | 2.0 value |
| --- | --- |
| `replicaCount` | `api.replicaCount` |
| `service` | `api.service` |
| `resources` | `api.resources` |
| `env.TRUSTMESH_DATABASE_URL` | `database.url` (or `database.existingSecret`) |

## Analysis fixes that change results

2.0.0 fixes engine bugs that 1.x had, so a re-scan can differ from a 1.16 scan of
the same environment. Review new findings, and expect baselines
(`check --baseline`) to show them as new:

- **New findings:** a trust policy that names a specific role or user in another
  account now produces a cross-account path (1.x modeled only account-root and
  public trusts). `NotPrincipal` statements are evaluated. GCP grants scoped with
  `projects/<p>/serviceAccounts/<email>` are now scoped to that service account,
  and live GCP scans read service-account policies through the IAM API.
- **Findings that disappear:** a Deny in a role's trust policy now removes the
  paths it blocks, and groups named in a trust policy no longer assume the role
  (their members still do).
- **Findings that become conditional:** a Deny whose conditions might hold makes
  the path conditional, listing those conditions, instead of being ignored.
- **Live AWS scans** read permissions boundaries and tags, so the scanner role
  needs `iam:GetRole` and `iam:GetUser`; `docs/permissions/` has the updated
  policy and StackSet template.

Fingerprints are unchanged for paths that exist in both versions, so
suppressions keep matching.

## Python API changes

These matter only if you import TrustMesh as a library:

- `trustmesh.config.Settings.api_key_map()` is removed. Use
  `trustmesh.api.keys.load_keyring(settings)`.
- `KeyRing.plaintext_count` and `ApiKey.hashed_in_config` are removed: every
  configured key is hashed.
- `Settings.require_auth` defaults to `True`.
- `UsageIndex.extend` and `UsageIndex.by_principal` are removed; nothing used them.

## Changes during 1.x worth knowing about

None of these break a 1.x configuration, but if you are coming from an early 1.x
release they change what you see:

- **1.7:** findings carry a stable `fingerprint`. `check --baseline`, `monitor`,
  and suppressions (`.trustmesh.yml`) match findings by fingerprint, so a reworded
  policy statement no longer shows up as a new path.
- **1.8:** SCPs are evaluated per level of the organization (every level must
  allow), and RCPs apply on the resource side. An environment's flat `scp_ids` is
  still read, as one level. Paths an SCP at a parent OU blocks no longer appear.
- **1.9:** the action catalog covers every AWS action (about 24,000), so
  `NotAction` statements and wildcards expand over the full list instead of 161
  curated actions. Technique matching uses a separate curated list of
  escalation-relevant actions, so the paths found did not change.
- **2.0:** GCP roles can expand over a generated catalog of every predefined role
  (`trustmesh catalog gcp-roles`, `TRUSTMESH_GCP_ROLES`). Without one, predefined
  roles outside the curated set still grant nothing escalation-relevant.
- **1.14:** integration secrets are encrypted with `TRUSTMESH_SECRET_KEY`; set it
  before creating integrations through the API.

## Supported versions

2.x receives fixes. 1.16.x receives security fixes until 2027-06-30; see the
[security model](security.md).
