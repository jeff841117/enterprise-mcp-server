"""Actor 名冊：呼叫端聲稱的 role 必須不高於名冊上的上限。

正式環境的身分應該來自 transport 層的認證（例如 OAuth token），這份名冊是它的替身；
介面（``resolve(actor_id, role) -> Identity``）不變，之後換成 token 驗證只動這裡。
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from importlib.resources import files
from pathlib import Path
from typing import Self

from pydantic import Field, model_validator

from ..schemas.common import DenialReason, Role, StrictModel
from .rbac import ROLE_RANK


class ActorGrant(StrictModel):
    actor_id: str = Field(pattern=r"^[a-z0-9][a-z0-9._-]{1,63}$")
    max_role: Role
    display_name: str = Field(min_length=1, max_length=100)


class ActorDirectoryFile(StrictModel):
    actors: list[ActorGrant] = Field(min_length=1)

    @model_validator(mode="after")
    def _unique_actor_ids(self) -> Self:
        ids = [grant.actor_id for grant in self.actors]
        if len(ids) != len(set(ids)):
            raise ValueError("actor_id must be unique in the actor directory")
        return self


@dataclass(frozen=True, slots=True)
class Identity:
    actor_id: str
    role: Role  # 這次呼叫採用的角色（可能是降權後的）
    max_role: Role  # 名冊上限


class IdentityError(Exception):
    def __init__(self, reason: DenialReason, message: str) -> None:
        super().__init__(message)
        self.reason = reason
        self.message = message


class ActorDirectory:
    def __init__(self, grants: Iterable[ActorGrant]) -> None:
        directory = ActorDirectoryFile(actors=list(grants))  # 重用唯一性檢查
        self._grants = {grant.actor_id: grant for grant in directory.actors}

    @classmethod
    def load(cls, path: Path | None = None) -> ActorDirectory:
        if path is None:
            raw = files("enterprise_mcp").joinpath("seed/actors.json").read_text(encoding="utf-8")
        else:
            raw = path.read_text(encoding="utf-8")
        return cls(ActorDirectoryFile.model_validate_json(raw).actors)

    def resolve(self, actor_id: object, role: object) -> Identity:
        """驗證身分；任何不符都丟 ``IdentityError``，由攔截器轉成 PERMISSION_DENIED。"""
        try:
            claimed = Role(role) if isinstance(role, str) else None
        except ValueError:
            claimed = None
        if claimed is None:
            raise IdentityError(
                DenialReason.INVALID_ROLE, "role must be one of: viewer, operator, admin"
            )

        grant = self._grants.get(actor_id) if isinstance(actor_id, str) else None
        if grant is None:
            raise IdentityError(
                DenialReason.UNKNOWN_ACTOR, "actor_id is not registered in the actor directory"
            )

        if ROLE_RANK[claimed] > ROLE_RANK[grant.max_role]:
            raise IdentityError(
                DenialReason.ROLE_NOT_GRANTED,
                f"actor may act as at most '{grant.max_role.value}', not '{claimed.value}'",
            )
        return Identity(actor_id=grant.actor_id, role=claimed, max_role=grant.max_role)
