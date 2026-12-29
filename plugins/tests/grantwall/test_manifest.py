# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 ContextForge Contributors
from __future__ import annotations

from importlib.resources import files
from pathlib import Path

import yaml
from real_cpex_imports import assert_real_cpex_imports


def test_manifest_declares_tool_hooks() -> None:
    manifest = yaml.safe_load(
        files("cpex_grantwall")
        .joinpath("plugin-manifest.yaml")
        .read_text(encoding="utf-8")
    )

    assert manifest["kind"] == "cpex_grantwall.grantwall.GrantwallPlugin"
    assert "tool_pre_invoke" in manifest["available_hooks"]
    assert "tool_post_invoke" in manifest["available_hooks"]


def test_imports_with_real_cpex_package() -> None:
    plugin_root = (
        Path(__file__).resolve().parents[3]
        / "plugins"
        / "rust"
        / "python-package"
        / "grantwall"
    )
    assert_real_cpex_imports(
        plugin_root,
        [
            "from cpex_grantwall import GrantwallConfig, GrantwallEngine, GrantwallPlugin",
        ],
    )
