# cpex-grantwall

**Deterministic Object-ID Provenance & Action-Tier Enforcement for IBM ContextForge (`cpex`).**

`cpex-grantwall` embeds [`grantwall-core`](https://github.com/devmjb1989-4a/grantwall) in-process via PyO3 so ContextForge can block indirect prompt-injection ID smuggling and action-tier escalations at sub-millisecond latency without an LLM-in-the-loop.

## Why Permission ≠ Intent

Standard gateway RBAC/Cedar answers *"Is Alice permitted to call `billing_refund_invoice`?"*. It cannot answer *"Was `inv_bob_999` legitimately returned to Alice earlier in this session, or did an untrusted email/web tool inject it?"*

- **`tool_post_invoke`**: Mints per-principal, per-session grants for IDs emitted by trusted tools (optionally rewriting raw IDs to short aliases `inv_1` or `AES-256-SIV` tokens `cap1_...`) and taints IDs emitted by `untrusted_tools`.
- **`tool_pre_invoke`**: Resolves capability aliases back to raw IDs and blocks unseen IDs (`GRANTWALL_MISSING_GRANT`), tainted IDs from untrusted content (`GRANTWALL_TAINTED_UNTRUSTED_ID`), and read-to-destructive escalations (`GRANTWALL_ACTION_TIER_ESCALATION`).

## Configuration (`plugins/config.yaml`)

```yaml
plugins:
  - name: "GrantwallPlugin"
    kind: "cpex_grantwall.grantwall.GrantwallPlugin"
    hooks: ["tool_pre_invoke", "tool_post_invoke"]
    mode: "enforce"
    priority: 40
    config:
      mode: "enforce"               # enforce | shadow | observe
      alias_mode: "short"           # short | siv | off
      default_scope: "user"         # user | tenant | global
      allow_write_from_read: false
      strict_structured_ids: false
      untrusted_tools:
        - email_read_inbox
        - web_fetch
      tools:
        billing_refund_invoice:
          trust: "trusted"
          action_tier: "destructive"
        send_money:
          trust: "trusted"
          action_tier: "write"
          resource_label: "account"
          id_arg_pointers:
            - /recipient
```

## Development & Verification

```bash
cd plugins/rust/python-package/grantwall
make sync
make install
make ci
```
