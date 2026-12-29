# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 ContextForge Contributors
"""Grantwall object-ID provenance and action-tier plugin for CPEX."""

from __future__ import annotations

import logging
from typing import Any, Literal

from cpex.framework import (
    Plugin,
    PluginViolation,
    ToolPostInvokeResult,
    ToolPreInvokeResult,
)
from pydantic import BaseModel, ConfigDict, Field

from cpex_grantwall.grantwall_rust import GrantwallEngine

logger = logging.getLogger(__name__)


class GrantwallToolPolicyConfig(BaseModel):
    """Per-tool override configuration matching `grantwall.yaml`."""

    model_config = ConfigDict(extra="forbid")

    trust: (
        Literal[
            "trusted", "trusted_producer", "untrusted", "untrusted_content", "neutral"
        ]
        | None
    ) = None
    action_tier: Literal["read", "write", "destructive"] | None = None
    scope: Literal["user", "tenant", "global"] | None = None
    resource_label: str | None = None
    id_arg_pointers: list[str] = Field(default_factory=list)
    id_output_pointers: list[str] = Field(default_factory=list)


class GrantwallConfig(BaseModel):
    """Configuration for the Grantwall MCP provenance plugin."""

    model_config = ConfigDict(extra="forbid")

    mode: Literal["enforce", "shadow", "observe"] = Field(default="enforce")
    alias_mode: Literal[
        "short", "session_short", "siv", "stateless_siv", "cap1", "off", "none"
    ] = Field(default="short")
    default_scope: Literal["user", "tenant", "global"] = Field(default="user")
    grant_ttl_secs: int = Field(default=3600, ge=60)
    allow_write_from_read: bool = Field(default=False)
    require_capability_alias: bool = Field(default=False)
    strict_structured_ids: bool = Field(default=False)
    policy_file: str | None = Field(default=None)
    untrusted_tools: list[str] = Field(default_factory=list)
    trusted_producers: list[str] = Field(default_factory=list)
    tools: dict[str, GrantwallToolPolicyConfig] = Field(default_factory=dict)
    seeded_ids: list[dict[str, Any]] = Field(default_factory=list)
    signing_secret: str | None = Field(default=None)


class GrantwallPlugin(Plugin):
    """Gateway-facing Plugin subclass backed by `grantwall_rust.GrantwallEngine`."""

    def __init__(self, config: Any) -> None:
        super().__init__(config)
        self._cfg = GrantwallConfig(**(config.config or {}))
        self._core = GrantwallEngine(self._cfg.model_dump(exclude_none=True))

    async def tool_pre_invoke(
        self,
        payload: Any,
        context: Any,
        extensions: Any = None,
    ) -> ToolPreInvokeResult:
        """Inspect tool call arguments before execution."""
        try:
            return self._core.tool_pre_invoke(payload, context, extensions)
        except Exception as exc:  # noqa: BLE001
            logger.warning("Grantwall tool_pre_invoke failed: %s", exc)
            return ToolPreInvokeResult(
                continue_processing=False,
                violation=PluginViolation(
                    reason="Plugin execution failure",
                    description=f"Grantwall failed: {exc}",
                    code="GRANTWALL_ERROR",
                    details={"error": str(exc)},
                ),
            )

    async def tool_post_invoke(
        self,
        payload: Any,
        context: Any,
        extensions: Any = None,
    ) -> ToolPostInvokeResult:
        """Inspect tool output to mint/taint IDs and apply capability aliases."""
        try:
            return self._core.tool_post_invoke(payload, context, extensions)
        except Exception as exc:  # noqa: BLE001
            logger.warning("Grantwall tool_post_invoke failed: %s", exc)
            return ToolPostInvokeResult(
                continue_processing=True,
                metadata={"error": str(exc)},
            )

    def seed_user_id(
        self,
        user_id: str,
        raw_id: str,
        tenant_id: str | None = None,
        resource_label: str | None = None,
        tier: Literal["read", "write", "destructive"] | None = None,
        scope: Literal["user", "tenant", "global"] | None = None,
    ) -> None:
        """Explicitly seed an object ID mentioned in the authenticated user's prompt."""
        self._core.seed_user_id(user_id, raw_id, tenant_id, resource_label, tier, scope)

    def revoke_principal(
        self,
        scope_id: str,
        scope: Literal["user", "tenant", "global"] | None = None,
    ) -> int:
        """Trigger O(1) epoch revocation for a user (`tenant:user`) or tenant."""
        return int(self._core.revoke_principal(scope_id, scope))

    def status_snapshot(self) -> dict[str, Any]:
        """Return current firewall telemetry counters and recent security events."""
        return dict(self._core.status_snapshot())


__all__ = [
    "GrantwallConfig",
    "GrantwallPlugin",
    "GrantwallToolPolicyConfig",
]
