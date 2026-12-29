# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 ContextForge Contributors
from __future__ import annotations

from cpex.framework import (
    GlobalContext,
    PluginConfig,
    PluginContext,
    ToolHookType,
    ToolPostInvokePayload,
    ToolPreInvokePayload,
)
from cpex_grantwall.grantwall import GrantwallConfig, GrantwallPlugin

__all__ = [
    "GlobalContext",
    "GrantwallConfig",
    "GrantwallPlugin",
    "PluginConfig",
    "PluginContext",
    "ToolHookType",
    "ToolPostInvokePayload",
    "ToolPreInvokePayload",
    "make_config",
    "make_context",
]


def make_context(user: str = "alice", tenant_id: str = "acme") -> PluginContext:
    return PluginContext(
        global_context=GlobalContext(
            request_id="req-grantwall",
            server_id="srv-billing",
            user=user,
            tenant_id=tenant_id,
        )
    )


def make_config(**overrides) -> PluginConfig:
    config = {
        "mode": "enforce",
        "alias_mode": "short",
        "untrusted_tools": ["email_read_inbox"],
        "tools": {
            "billing_refund_invoice": {"action_tier": "destructive"},
        },
    }
    config.update(overrides)
    return PluginConfig(
        name="grantwall",
        kind="cpex_grantwall.grantwall.GrantwallPlugin",
        hooks=[ToolHookType.TOOL_PRE_INVOKE, ToolHookType.TOOL_POST_INVOKE],
        config=config,
    )
