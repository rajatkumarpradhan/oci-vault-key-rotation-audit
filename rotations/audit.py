"""Compare every key and secret with the rotation it claims to follow."""

from __future__ import annotations

from dataclasses import dataclass

from .inventory import Estate

SEVERITIES = ("low", "medium", "high")
_RANK = {name: position for position, name in enumerate(SEVERITIES)}

RULES = {
    "ROT001": ("a key has automatic rotation switched off", "high"),
    "ROT002": ("a key is past its rotation interval", "high"),
    "ROT003": ("a key rotation interval is missing or longer than a year", "medium"),
    "ROT004": ("a secret has automatic rotation switched off", "medium"),
    "ROT005": ("a secret is past its rotation interval", "high"),
    "ROT006": ("a key has more versions than it needs", "low"),
    "ROT007": ("a secret has no consumer", "low"),
}

MAX_INTERVAL_DAYS = 365
MAX_VERSIONS = 10


@dataclass(frozen=True)
class Finding:
    code: str
    severity: str
    subject: str
    message: str

    def as_row(self) -> dict:
        return {"code": self.code, "severity": self.severity, "subject": self.subject, "message": self.message}


@dataclass(frozen=True)
class Audit:
    estate: Estate
    findings: tuple[Finding, ...]

    @property
    def counts(self) -> dict[str, int]:
        counts = {name: 0 for name in SEVERITIES}
        for finding in self.findings:
            counts[finding.severity] += 1
        return counts

    @property
    def overdue_keys(self) -> tuple[str, ...]:
        return tuple(key.name for key in self.estate.keys if key.overdue_days(self.estate.as_of) > 0)

    @property
    def overdue_secrets(self) -> tuple[str, ...]:
        return tuple(secret.name for secret in self.estate.secrets if secret.overdue_days(self.estate.as_of) > 0)

    @property
    def worst_overdue(self) -> int:
        ages = [key.overdue_days(self.estate.as_of) for key in self.estate.keys]
        ages += [secret.overdue_days(self.estate.as_of) for secret in self.estate.secrets]
        return max(ages, default=0)

    def at_or_above(self, severity: str) -> list[Finding]:
        floor = _RANK[severity]
        return [item for item in self.findings if _RANK[item.severity] >= floor]

    def as_dict(self) -> dict:
        return {
            "as_of": self.estate.as_of.isoformat(),
            "keys": [
                {
                    "name": key.name,
                    "protection_mode": key.protection_mode,
                    "age_days": key.age_days(self.estate.as_of),
                    "overdue_days": key.overdue_days(self.estate.as_of),
                    "auto_rotation": key.auto_rotation,
                    "versions": key.versions,
                }
                for key in self.estate.keys
            ],
            "secrets": [
                {
                    "name": secret.name,
                    "age_days": secret.age_days(self.estate.as_of),
                    "overdue_days": secret.overdue_days(self.estate.as_of),
                    "auto_rotation": secret.auto_rotation,
                    "consumers": list(secret.consumers),
                }
                for secret in self.estate.secrets
            ],
            "overdue_keys": list(self.overdue_keys),
            "overdue_secrets": list(self.overdue_secrets),
            "counts": self.counts,
            "findings": [finding.as_row() for finding in self.findings],
        }


def audit(estate: Estate) -> Audit:
    """Check every key and secret, then sort what needs attention."""

    findings: list[Finding] = []

    for key in estate.keys:
        age = key.age_days(estate.as_of)
        if not key.auto_rotation:
            findings.append(
                Finding(
                    "ROT001",
                    RULES["ROT001"][1],
                    key.name,
                    "has automatic rotation switched off, so its age is whatever the last person to rotate it left behind",
                )
            )
        if key.rotation_interval_days <= 0:
            findings.append(
                Finding(
                    "ROT003",
                    RULES["ROT003"][1],
                    key.name,
                    "has no rotation interval, so nothing can say whether it is overdue",
                )
            )
        elif key.rotation_interval_days > MAX_INTERVAL_DAYS:
            findings.append(
                Finding(
                    "ROT003",
                    RULES["ROT003"][1],
                    key.name,
                    f"rotates every {key.rotation_interval_days} days, longer than the {MAX_INTERVAL_DAYS} a year "
                    f"this audit expects of a master key",
                )
            )
        overdue = key.overdue_days(estate.as_of)
        if overdue > 0:
            findings.append(
                Finding(
                    "ROT002",
                    RULES["ROT002"][1],
                    key.name,
                    f"last rotated {age} days ago against an interval of {key.rotation_interval_days} days, "
                    f"{overdue} days overdue",
                )
            )
        if key.versions > MAX_VERSIONS:
            findings.append(
                Finding(
                    "ROT006",
                    RULES["ROT006"][1],
                    key.name,
                    f"holds {key.versions} versions, past the {MAX_VERSIONS} this audit keeps before old versions "
                    f"should be retired",
                )
            )

    for secret in estate.secrets:
        if not secret.auto_rotation:
            findings.append(
                Finding(
                    "ROT004",
                    RULES["ROT004"][1],
                    secret.name,
                    "has automatic rotation switched off, so the credential in it outlives whatever policy named "
                    "its interval",
                )
            )
        overdue = secret.overdue_days(estate.as_of)
        if overdue > 0:
            age = secret.age_days(estate.as_of)
            findings.append(
                Finding(
                    "ROT005",
                    RULES["ROT005"][1],
                    secret.name,
                    f"last rotated {age} days ago against an interval of {secret.rotation_interval_days} days, "
                    f"{overdue} days overdue",
                )
            )
        if not secret.consumers:
            findings.append(
                Finding(
                    "ROT007",
                    RULES["ROT007"][1],
                    secret.name,
                    "has no consumer listed, so either the inventory is stale or the secret is still live with "
                    "nothing that should be reading it",
                )
            )

    findings.sort(key=lambda finding: (-_RANK[finding.severity], finding.code, finding.subject))
    return Audit(estate, tuple(findings))
