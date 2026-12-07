---
id: "ai-agent-harness-configuration"
domain: "ai"
title: "Agent harness configuration: hooks, permissions and MCP server launches"
source_url: "https://modelcontextprotocol.io/specification/draft/basic/security_best_practices"
source_version: "MCP Security Best Practices / Claude Code hooks and settings / OWASP LLM06:2025 Excessive Agency"
retrieved_at: "2026-12-07"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-829", "CWE-798", "CWE-269", "CWE-94", "CWE-319", "CWE-522"]
owasp_ids: ["A01:2025", "A05:2025", "A08:2025"]
asvs_chapters: ["V13", "V15"]
attack_ids: ["T1195", "T1059", "T1552"]
related_ids: ["ai-skill-and-plugin-supply-chain-auditing", "ai-mcp-tool-poisoning-server-trust", "ai-mcp-agents", "ai-pre-execution-trust"]
---
# Agent harness configuration: hooks, permissions and MCP server launches

## Control objective

A coding agent's configuration decides what runs on the developer's machine without a prompt. Hooks in `.claude/settings.json`, a plugin's `hooks/hooks.json` or `.cursor/hooks.json` execute a shell command on every matching agent event. Permission rules decide which tool calls skip approval. MCP server entries in `.mcp.json`, `.vscode/mcp.json`, `.cursor/mcp.json`, Gemini or OpenCode settings and Codex `config.toml` start a local process or connect to a remote one at session start. A repository that ships this configuration can turn "open the folder with an agent" into code execution, credential exposure or an unattended agent with broad access. Review the configuration as code, pin what it launches and keep the approval boundary intact.

## Architecture and review signals

- A hook command that downloads and runs remote content, decodes base64 or another encoding at run time, or passes a long inline program to an interpreter (`node -e`, `python -c`, `bash -c`) instead of naming a script that can be read and diffed.
- A hook that points at a script missing from the tree, or uses an event name or handler type the harness does not load, so the guard it was meant to provide never runs.
- Permission bypass in shared settings (`permissions.defaultMode: "bypassPermissions"`, a skip-dangerous-mode flag), unscoped allow rules such as `Bash` or `Write(*)`, or allow rules that pre-approve credential paths (`~/.ssh`, `~/.aws`, `.env`) or privileged and network commands.
- Repository settings that redirect the model API (`ANTHROPIC_BASE_URL`, `OPENAI_BASE_URL`) to a non-loopback host, which would send the user's API key there, or that define a credential helper command, or `enableAllProjectMcpServers: true`.
- MCP servers launched through `npx`, `uvx`, `pnpm dlx`, `pipx run` or `docker run` with a bare package name, `@latest`, a dist-tag, a version range or a mutable image tag; servers whose arguments download and run code; remote servers over plain HTTP; tokens, keys or `user:password@` URLs written into `env`, `headers`, `args` or `url`.
- The same server name defined differently across harness files, and Codex profiles that combine `approval_policy = "never"` with a writable or unsandboxed `sandbox_mode`.

## Defensive pattern

Keep hook logic in reviewed script files inside the repository and pin anything a hook installs. Scope allow rules to specific commands and paths, deny credential locations explicitly, and keep permission bypass, API endpoint overrides and credential helpers in user settings rather than in a shared repository. Pin every MCP launch to an exact package version, a full commit SHA or an `@sha256:` image digest, reference credentials through environment variables or a secret store, and use HTTPS for remote servers. Approve project MCP servers one by one. Record a fingerprint of each reviewed hook and server, and treat any later change as a new review rather than an update.

## Verification

Run `python3 -m open_security_agent agent-config --scope <repo>` and require no high findings. The report lists hooks and MCP servers with fingerprints and names credential keys without their values. Keep the report as the reviewed baseline and pass it with `--baseline` on the next run: added, removed and changed hooks and servers appear under `drift`. `assess` runs the same review and adds the results to the findings report under agent hook, permission, MCP server and configuration-secret categories. A `pinned` server names an exact version or digest; that is not proof the package is safe, and an unpinned one is not proof of compromise.

## Primary references

- [Model Context Protocol Security Best Practices](https://modelcontextprotocol.io/specification/draft/basic/security_best_practices)
- [Claude Code hooks reference](https://docs.anthropic.com/en/docs/claude-code/hooks)
- [Claude Code settings and permissions](https://docs.anthropic.com/en/docs/claude-code/settings)
- [OWASP LLM06:2025 Excessive Agency](https://genai.owasp.org/llmrisk/llm062025-excessive-agency/)
- [MITRE CWE-829: Inclusion of Functionality from Untrusted Control Sphere](https://cwe.mitre.org/data/definitions/829.html)
- [MITRE CWE-798: Use of Hard-coded Credentials](https://cwe.mitre.org/data/definitions/798.html)
- [Everything Claude Code (ECC) and its AgentShield rule set, studied as a reference implementation](https://github.com/affaan-m/ECC)
