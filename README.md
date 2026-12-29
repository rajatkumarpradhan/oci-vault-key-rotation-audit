# oci-vault-key-rotation-audit

Checks every vault key and secret against the rotation interval it claims to follow, and names the ones that are already overdue.

A rotation policy is easy to write and easy to drift from. A key whose interval is 90 days and whose last rotation was 106 days ago is overdue today, and nothing in the console says so. This tool reads an inventory of keys and secrets with their intervals and last rotation dates, works out the age and the overdue days for each one, and reports the ones that need attention. It does not call the Vault or KMS API.

## What it reports

```
$ python -m rotations.cli samples/vault.json --fail-on high
as of 2026-12-30: 4 key(s), 3 secret(s), 2 key(s) and 1 secret(s) overdue

  key orders-master        HSM      AES-256  age   106d  interval 90d    versions 5
  key archive-key          SOFTWARE AES-256  age   568d  interval none   versions 1
  key legacy-signing       HSM      RSA-2048  age  1085d  interval 730d   versions 3
  key reports-master       HSM      AES-256  age    29d  interval 180d   versions 14
  secret db-password       age   10d  interval 30d    used by checkout-api, reporting-batch
  secret smtp-password     age   59d  interval 90d    used by notifier
  secret old-api-token     age  212d  interval 90d    used by none

9 finding(s):
  high   ROT001  archive-key: has automatic rotation switched off, so its age is whatever the last person to rotate it left behind
  high   ROT002  legacy-signing: last rotated 1085 days ago against an interval of 730 days, 355 days overdue
  high   ROT002  orders-master: last rotated 106 days ago against an interval of 90 days, 16 days overdue
  high   ROT005  old-api-token: last rotated 212 days ago against an interval of 90 days, 122 days overdue
  medium ROT003  archive-key: has no rotation interval, so nothing can say whether it is overdue
  medium ROT003  legacy-signing: rotates every 730 days, longer than the 365 a year this audit expects of a master key
  medium ROT004  smtp-password: has automatic rotation switched off, so the credential in it outlives whatever policy named its interval
  low    ROT006  reports-master: holds 14 versions, past the 10 this audit keeps before old versions should be retired
  low    ROT007  old-api-token: has no consumer listed, so either the inventory is stale or the secret is still live with nothing that should be reading it
```

Exit codes: `0` nothing at or above `--fail-on`, `2` something is, `1` the inventory could not be read.

## The arithmetic

```
age_days     = as_of - (last_rotated or created)
overdue_days = max(0, age_days - rotation_interval_days)
```

A key that has never been rotated is aged from its creation date, which is the honest reading of "how long has this material been in use". A secret with no last rotation date is not called overdue, because a secret imported from elsewhere has no age this tool can vouch for; it shows as `never` in the table instead.

## Rules

| Code | Severity | What it catches |
| --- | --- | --- |
| ROT001 | high | A key with automatic rotation switched off |
| ROT002 | high | A key past its rotation interval |
| ROT003 | medium | A key with no interval, or an interval longer than a year |
| ROT004 | medium | A secret with automatic rotation switched off |
| ROT005 | high | A secret past its rotation interval |
| ROT006 | low | A key holding more than ten versions |
| ROT007 | low | A secret with no consumer listed |

## The input

```json
{
  "as_of": "2026-12-30",
  "keys": [
    {
      "name": "orders-master",
      "protection_mode": "HSM",
      "algorithm": "AES",
      "length": 256,
      "created": "2025-03-01",
      "rotation_interval_days": 90,
      "last_rotated": "2026-09-15",
      "versions": 5,
      "auto_rotation": true
    }
  ],
  "secrets": [
    {
      "name": "db-password",
      "rotation_interval_days": 30,
      "last_rotated": "2026-12-20",
      "auto_rotation": true,
      "consumers": ["checkout-api"]
    }
  ]
}
```

`as_of` pins the run to a date so the report is reproducible; without it the tool uses today. `--json` prints the whole result. An empty estate, a duplicate name, a protection mode outside HSM, SOFTWARE and EXTERNAL, a date that is not ISO, an interval above ten years, a fractional interval, and a flag that is not true or false all stop the run.

## Terraform

`terraform/` creates the vault, a master key that rotates on its own, and a secret with scheduled rotation through a function, which are the three things the audit expects to find.

```
cd terraform
terraform init -backend=false
terraform validate
terraform test
```

`terraform test` runs nine cases against a mocked provider: two plans (a 90-day key with a 30-day secret, and a 30-day key with a 7-day secret) and seven refusals (a vault name with capitals, an unknown protection mode, an AES key of 200 bits, a 366-day rotation interval, a secret interval written as "30 days", a rotation target that is not a function OCID, and a compartment that is not an OCID).

## Deployment status

**Not deployed.** Nothing in `terraform/` has been applied to a tenancy. CI plans against a mocked provider only, so there are no credentials and no OCI account involved. The secret content in the variables is a placeholder that no vault ever received, and the inventory in `samples/` describes fictional keys.

## Limits

- The audit trusts the inventory. A key rotated in the console yesterday still shows as overdue here until the inventory is refreshed.
- Overdue is measured against the interval the inventory claims, not against any policy document. A key that rotates every 90 days when the policy says 30 is reported as fine.
- Automatic rotation is read as a flag. A key whose scheduled rotation has been failing shows as enabled, because the failures are not in the inventory.
- Version sprawl is a count, not a decision: ten versions of a key used by one application may be exactly right, and this tool cannot tell.
- Consumer lists go stale faster than anything else in a vault. ROT007 is a prompt to check, not proof that a secret is unused.
