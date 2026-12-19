from __future__ import annotations

import json

import pytest
from pydantic import ValidationError

from enterprise_mcp.schemas import DenialReason, Role
from enterprise_mcp.security.identity import ActorDirectory, ActorGrant, IdentityError


@pytest.fixture
def directory() -> ActorDirectory:
    return ActorDirectory.load()  # 內建 seed/actors.json


def test_packaged_directory_has_one_actor_per_role(directory: ActorDirectory) -> None:
    assert directory.resolve("u-admin-01", "admin").max_role is Role.ADMIN
    assert directory.resolve("u-operator-01", "operator").max_role is Role.OPERATOR
    assert directory.resolve("u-viewer-01", "viewer").max_role is Role.VIEWER


@pytest.mark.parametrize("lower", ["operator", "viewer"])
def test_admin_may_downscope(directory: ActorDirectory, lower: str) -> None:
    identity = directory.resolve("u-admin-01", lower)
    assert identity.role is Role(lower)
    assert identity.max_role is Role.ADMIN


@pytest.mark.parametrize(
    ("actor_id", "role", "reason"),
    [
        ("u-operator-01", "admin", DenialReason.ROLE_NOT_GRANTED),  # 提權
        ("u-viewer-01", "operator", DenialReason.ROLE_NOT_GRANTED),
        ("u-ghost-99", "viewer", DenialReason.UNKNOWN_ACTOR),
        (None, "viewer", DenialReason.UNKNOWN_ACTOR),
        (123, "viewer", DenialReason.UNKNOWN_ACTOR),
        ("u-admin-01", "superuser", DenialReason.INVALID_ROLE),
        ("u-admin-01", "Admin", DenialReason.INVALID_ROLE),  # 大小寫不同也不算
        ("u-admin-01", None, DenialReason.INVALID_ROLE),
        ("u-admin-01", ["admin"], DenialReason.INVALID_ROLE),
    ],
)
def test_resolve_rejects(directory: ActorDirectory, actor_id, role, reason) -> None:
    with pytest.raises(IdentityError) as caught:
        directory.resolve(actor_id, role)
    assert caught.value.reason is reason


def test_directory_rejects_duplicate_actor_ids() -> None:
    grant = ActorGrant(actor_id="u-dup-01", max_role=Role.VIEWER, display_name="dup")
    with pytest.raises(ValidationError):
        ActorDirectory([grant, grant])


def test_directory_loads_custom_file(tmp_path) -> None:
    path = tmp_path / "actors.json"
    path.write_text(
        json.dumps(
            {"actors": [{"actor_id": "svc-x", "max_role": "operator", "display_name": "x"}]}
        ),
        encoding="utf-8",
    )
    directory = ActorDirectory.load(path)
    assert directory.resolve("svc-x", "viewer").role is Role.VIEWER
    with pytest.raises(IdentityError):
        directory.resolve("u-admin-01", "admin")  # 內建名冊的人不在自訂檔裡
