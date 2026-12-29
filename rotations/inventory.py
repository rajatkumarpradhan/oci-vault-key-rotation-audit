"""Read the vault inventory and refuse anything it cannot trust."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import date
from pathlib import Path

PROTECTION_MODES = ("HSM", "SOFTWARE", "EXTERNAL")


class InventoryError(ValueError):
    """Raised when the vault inventory cannot be read."""


@dataclass(frozen=True)
class Key:
    """One master encryption key and its rotation settings."""

    name: str
    protection_mode: str
    algorithm: str
    length: int
    created: date
    rotation_interval_days: int
    last_rotated: date | None
    versions: int
    auto_rotation: bool

    @property
    def rotated_at(self) -> date:
        """When the key was last rotated, or when it was created if never."""

        return self.last_rotated or self.created

    def age_days(self, as_of: date) -> int:
        return (as_of - self.rotated_at).days

    def overdue_days(self, as_of: date) -> int:
        """Days past the interval, zero when the key is inside it."""

        if self.rotation_interval_days <= 0:
            return 0
        return max(0, self.age_days(as_of) - self.rotation_interval_days)


@dataclass(frozen=True)
class Secret:
    """One vault secret and what depends on it."""

    name: str
    rotation_interval_days: int
    last_rotated: date | None
    auto_rotation: bool
    consumers: tuple[str, ...]

    @property
    def rotated_at(self) -> date | None:
        return self.last_rotated

    def age_days(self, as_of: date) -> int | None:
        if self.last_rotated is None:
            return None
        return (as_of - self.last_rotated).days

    def overdue_days(self, as_of: date) -> int:
        age = self.age_days(as_of)
        if age is None or self.rotation_interval_days <= 0:
            return 0
        return max(0, age - self.rotation_interval_days)


@dataclass(frozen=True)
class Estate:
    """Every key and secret the run knows about, as of one date."""

    as_of: date
    keys: tuple[Key, ...]
    secrets: tuple[Secret, ...]

    def key(self, name: str) -> Key | None:
        for item in self.keys:
            if item.name == name:
                return item
        return None

    def secret(self, name: str) -> Secret | None:
        for item in self.secrets:
            if item.name == name:
                return item
        return None


def _require(payload: dict, key: str, where: str):
    if key not in payload:
        raise InventoryError(f"{where} is missing {key}")
    return payload[key]


def _text(value, where: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise InventoryError(f"{where} must be a non-empty string")
    return value.strip()


def _whole(value, where: str, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise InventoryError(f"{where} is not a number")
    number = int(value)
    if number != value:
        raise InventoryError(f"{where} must be a whole number")
    if number < minimum:
        raise InventoryError(f"{where} must be at least {minimum}")
    return number


def _flag(value, where: str) -> bool:
    if not isinstance(value, bool):
        raise InventoryError(f"{where} must be true or false")
    return value


def _day(value, where: str) -> date:
    if not isinstance(value, str):
        raise InventoryError(f"{where} must be a date like 2026-12-30")
    try:
        return date.fromisoformat(value.strip())
    except ValueError as exc:
        raise InventoryError(f"{where} is not a date like 2026-12-30") from exc


def _optional_day(value, where: str) -> date | None:
    if value is None:
        return None
    return _day(value, where)


def _key(payload: dict, position: int) -> Key:
    where = f"key {position}"
    name = _text(_require(payload, "name", where), f"{where} name")
    mode = _text(payload.get("protection_mode", "HSM"), f"{name} protection_mode").upper()
    if mode not in PROTECTION_MODES:
        raise InventoryError(f"{name} protection_mode must be one of {', '.join(PROTECTION_MODES)}")
    interval = _whole(payload.get("rotation_interval_days", 0), f"{name} rotation_interval_days")
    if interval > 3650:
        raise InventoryError(f"{name} claims a rotation interval above ten years")
    return Key(
        name=name,
        protection_mode=mode,
        algorithm=_text(payload.get("algorithm", "AES"), f"{name} algorithm").upper(),
        length=_whole(payload.get("length", 256), f"{name} length", minimum=1),
        created=_day(_require(payload, "created", f"key {name}"), f"{name} created"),
        rotation_interval_days=interval,
        last_rotated=_optional_day(payload.get("last_rotated"), f"{name} last_rotated"),
        versions=_whole(payload.get("versions", 1), f"{name} versions", minimum=1),
        auto_rotation=_flag(payload.get("auto_rotation", False), f"{name} auto_rotation"),
    )


def _secret(payload: dict, position: int) -> Secret:
    where = f"secret {position}"
    name = _text(_require(payload, "name", where), f"{where} name")
    interval = _whole(payload.get("rotation_interval_days", 0), f"{name} rotation_interval_days")
    if interval > 3650:
        raise InventoryError(f"{name} claims a rotation interval above ten years")
    consumers = payload.get("consumers", [])
    if not isinstance(consumers, list):
        raise InventoryError(f"{name} consumers must be a list")
    return Secret(
        name=name,
        rotation_interval_days=interval,
        last_rotated=_optional_day(payload.get("last_rotated"), f"{name} last_rotated"),
        auto_rotation=_flag(payload.get("auto_rotation", False), f"{name} auto_rotation"),
        consumers=tuple(_text(entry, f"{name} consumer") for entry in consumers),
    )


def load_estate(path: str | Path, today: date | None = None) -> Estate:
    """Read the vault inventory from a JSON file."""

    try:
        with open(path, encoding="utf-8") as handle:
            payload = json.load(handle)
    except json.JSONDecodeError as exc:
        raise InventoryError(f"the inventory is not valid JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise InventoryError("the inventory must be a JSON object")

    as_of = _day(payload["as_of"], "as_of") if "as_of" in payload else (today or date.today())
    raw_keys = payload.get("keys", [])
    raw_secrets = payload.get("secrets", [])
    if not isinstance(raw_keys, list):
        raise InventoryError("keys must be a list")
    if not isinstance(raw_secrets, list):
        raise InventoryError("secrets must be a list")
    if not raw_keys and not raw_secrets:
        raise InventoryError("the inventory needs at least one key or secret")

    keys: list[Key] = []
    seen: set[str] = set()
    for position, entry in enumerate(raw_keys, start=1):
        if not isinstance(entry, dict):
            raise InventoryError(f"key {position} must be a JSON object")
        item = _key(entry, position)
        if item.name in seen:
            raise InventoryError(f"key {item.name} appears twice")
        seen.add(item.name)
        keys.append(item)

    secrets: list[Secret] = []
    seen_secrets: set[str] = set()
    for position, entry in enumerate(raw_secrets, start=1):
        if not isinstance(entry, dict):
            raise InventoryError(f"secret {position} must be a JSON object")
        item = _secret(entry, position)
        if item.name in seen_secrets:
            raise InventoryError(f"secret {item.name} appears twice")
        seen_secrets.add(item.name)
        secrets.append(item)

    return Estate(as_of, tuple(keys), tuple(secrets))
