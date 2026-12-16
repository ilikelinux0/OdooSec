# SOC Agent — What's Done and What's Next

Module: `security_soc_dashboard` 17.0.1.2.0 · Branch: `feature/soc-agent-chat` · Updated: 2026-12-12

Design spec: `docs/superpowers/specs/2026-12-11-soc-agent-chat-design.md`

---

## 1. What's done

### Chat panel (dashboard)
- Collapsible panel docked on the right of **Security > Dashboard**, for SOC Analysts and Managers.
- Survives the dashboard's 10-second auto-refresh (mounted by a `FormController` subclass, `js_class="soc_dashboard_form"`).
- **Live progress:** each model round is its own request (`send_message` → `agent_step` until done), so lookups appear as they happen; a reload mid-answer resumes.
- Answers rendered with a safe Markdown subset (`soc_agent_markdown.js`): everything is HTML-escaped first, and links and images are never produced.
- "New conversation" button; the latest conversation reloads on open.

### Agent brain
- Google Gemini via REST `generateContent` with function calling (`models/soc_agent_llm.py`); default model `gemini-3.5-flash`.
- Up to 6 tool rounds per question, then one forced text-only round (`functionCallingConfig: NONE`), so it always answers with what it found.
- Raw model parts (thought signatures) are replayed within a turn; earlier turns are sent as plain text (last 20 messages).
- The system prompt treats all tool output as untrusted data and asks the model to flag injection attempts. **Verified live:** the planted user-agent injection was detected, quoted, and not obeyed.

### Read tools (run as the chatting user, no sudo)
`get_dashboard_summary`, `search_alerts`, `get_alert`, `investigate_ip`, `investigate_user`,
`search_login_events`, `search_audit_logs`, `list_active_bans`, `build_timeline`, `check_login_baseline`.
Attacker-controlled strings are truncated to 300 chars.
- `build_timeline(login, days)`: the account's logins, bans on its IPs or naming its login (exact match), its
  sensitive changes and alerts, merged oldest first (max 100 entries).
- `check_login_baseline(login | login_event_id, days)`: compares one login with the account's earlier allowed
  logins (default 30 days) and lists deviations: new IP, new country, unusual hour (UTC), new device, script client.

### "Ask the agent" buttons
- On the alert, login event and Fail2ban ban forms (SOC Analysts and Managers). The button opens the dashboard
  with a question typed into a new conversation; the analyst reviews it and presses send (no quota used on a stray click).
- The question is built from record ids and a validated IP only, never from attacker-controlled text, because it
  is sent as the analyst's own words.

### Actions: propose, then a human approves
- `propose_block_ip`, `propose_alert_state` (acknowledge/close), `propose_revoke_remote_access`, `propose_sync_and_correlate`.
- Each one creates a `soc.agent.proposal`. **Only a SOC Manager can Approve/Reject**, either inline in the chat or in **Security > Agent Proposals**.
- The approval card's summary is built server-side from validated parameters, never from model text. The model's rationale is shown separately, labelled "unverified".
- Approval runs the module's existing methods as the approving manager, so every existing permission and anti-lockout check applies. Failures are recorded on the proposal (`failed` + error).
- Proposals expire after 24 h. Managers get a To-Do activity per proposal.
- **No loosening actions:** the agent cannot propose unban, grant access, or settings changes.

### Data, permissions, audit
- Models: `soc.agent.conversation`, `soc.agent.message` (server-written only), `soc.agent.proposal`.
- Record rules: users see their own conversations and proposals; managers can read everything for audit.
- Settings (**Security > Settings**, managers only): enable flag, Gemini API key (password field), model name, plus a lab-use warning.

### Quality
- 50 automated tests (approvals, permissions, expiry, failures, injection-in-rationale, loop limits, LLM errors, thought-signature replay, analyst dashboard access, timeline, baseline, Ask-the-agent prefill), plus Node tests for the Markdown renderer.
- Lab seed script `scripts/seed_lab_data.py`: fake attacks, logins, a deletion burst, and a planted prompt-injection user agent. It produces 7 alerts.
- Fixed along the way: the dashboard crashed for analyst-only users (`ir.model` access).

### Known limitations
- The free Gemini tier may use prompts for product improvement, so this is for the lab only. Free-tier models also hit "high demand" (503) and rate limits.
- A manager can approve their own proposals (deliberate for a one-admin lab).
- The panel lives only on the dashboard; there is no conversation history list.
- In the Docker lab, "block IP" fails by design (no Fail2ban, no sudo helper).
- Some correlation rules also fire on blocked or failed logins ("unknown logged in from banned address").

---

## 2. What's next

Effort: **S** ≈ under a day · **M** ≈ 1–3 days · **L** ≈ a week. "Approval" means the action goes through `soc.agent.proposal`.

### A. Quick wins (recommended next)

| # | Feature | What it does | How, in this codebase | Effort |
|---|---|---|---|---|
| A1 | ✅ **"Ask the agent" buttons** | One click from an alert, login event or ban opens the panel with a prefilled question ("Investigate alert #33"). | Button on `soc.alert` / `soc.login.event` forms and lists (there's already `login_event_investigate_list.js`); the panel listens on the bus/env for a prefill event. | S |
| A2 | ✅ **User timeline tool** | `build_timeline(login)`: logins, bans on those IPs, sensitive changes and alerts merged chronologically. The best single tool for "what did this account do?". | New `_tool_build_timeline` in `soc_agent_tools.py`, reusing the existing serializers. | S |
| A3 | ✅ **"Is this unusual?" baseline tool** | Usual login hours, countries, IPs and devices for a user vs. the event in question. | Aggregate `soc.login.event` over 30 days; return the baseline plus deviations. | S |
| A4 | **Two-person rule** | Setting: the approver must differ from the requester. | Check in `soc.agent.proposal._check_decidable`; a setting in `res_config_settings.py`. | S |
| A5 | **Reject with a reason, fed back to the agent** | The manager types why; the next turn the agent sees "rejected: false positive, IP is our VPN". | `reject_reason` field; inject decided proposals into `_turn_contents`. | S |
| A6 | **More containment actions (approval)** | Force a password reset; archive a user; bulk-block several IPs in one proposal. | New action types in `ACTION_TYPES` with `_validate_params` / `_execute` / summary (`res.users.action_reset_password`, `active=False`). | S each |
| A7 | **Conversation history** | List past conversations in the panel; reopen; managers can browse everyone's (audit). | `soc.agent.conversation` list action plus a small dropdown in the panel header. | S |

### B. Agentic features (the interesting ones)

| # | Feature | What it does | How | Effort |
|---|---|---|---|---|
| B1 | **Auto-triage new alerts** | After each correlation run, the agent investigates every new high or critical alert with read tools only and writes an `agent_summary` plus a suggested severity onto the alert. Any proposal still waits for approval. | Hook after `soc.alert._cron_correlate`; a headless run of `_run_round` with a system user; rate-limit aware (queue, max N per run). | M |
| B2 | **Shift / daily security brief** | A scheduled summary posted to SOC Managers: what happened, what's still open, what the agent recommends. | `ir.cron` → agent with `get_dashboard_summary` + `search_alerts` → `mail.message` to managers or a Discuss channel. | M |
| B3 | **Natural-language filters** | "Show deletions by jsmith yesterday" → opens the real filtered list view. Read-only, so no approval needed. | Tool returns a whitelisted `ir.actions.act_window` (model + domain built server-side from validated args); the panel executes it with the action service. | M |
| B4 | **Incident report generator** | Turns a conversation plus its evidence (alerts, bans, logins, audit lines, approved actions) into a printable incident report. | `soc.incident` model + QWeb PDF; the agent fills the narrative, the evidence tables come from records, not model text. | M |
| B5 | **Rule-tuning advisor** | Reads alert history (how many closed as false positives, per rule) and proposes threshold changes. | Needs a close reason on `soc.alert`; new proposal type `update_threshold`, limited to correlation numbers (never networks or keys). | M |
| B6 | **Playbooks** | Named multi-step responses ("Compromised account": revoke remote access → force reset → block source IPs → close alerts) proposed as one bundle; the manager approves the whole set or individual steps. | `soc.agent.playbook` + proposal "bundle" with child proposals; execute in order, stop on failure. | L |
| B7 | **Threat-intel enrichment** | ASN, Tor exit list and abuse reputation for an IP. | Optional external lookups (e.g. AbuseIPDB) behind a setting. This sends IPs to a third party, so it's off by default. | M |

### C. Platform and production readiness

| # | Feature | Why | How | Effort |
|---|---|---|---|---|
| C1 | **Provider choice: local model / other APIs** | Production data shouldn't go to a free tier. A local model (Ollama) keeps everything on-site. | `soc.agent.llm` already isolates the provider: add a provider setting and an OpenAI-compatible client (covers Ollama, vLLM, and others) and/or Claude. | M |
| C2 | **Evaluation suite** | Re-run scripted scenarios (seed data + questions + expected findings and **expected non-actions**) whenever the prompt or model changes. Catches regressions such as "now obeys the injection". | `scripts/agent_eval.py` using the seed script; checks tool calls, proposals created, and keywords in answers. | M |
| C3 | **Usage and cost limits** | Requests and tokens per user per day; refuse politely past the limit. Protects the free-tier quota. | Read `usageMetadata` from Gemini responses; store on messages; check in `agent_step`. | S |
| C4 | **Stronger injection defences** | Defence in depth beyond the prompt. | Wrap tool output in explicit data delimiters; require proposals to cite evidence ids (alert, ban, login) and verify those ids exist and relate to the target. | S |
| C5 | **Panel on every screen** | Ask the agent from any Odoo page, not only the dashboard. | Systray item opening the same `SocAgentChat` component in a side drawer. | M |
| C6 | **Streaming answers** | Text appears as it's written. | `streamGenerateContent` + bus notifications or long-polling; lower priority now that steps show live. | M |
| C7 | **Retry on 503 / fallback model** | Free-tier "high demand" errors break demos. | One automatic retry with backoff, then an optional fallback model setting. | S |

### Deliberately not planned
- **Auto-executing actions without approval**, even "low-risk" ones. If ever added, only for acknowledging alerts, behind a setting that is off by default.
- **Agent-initiated loosening** (unban, grant remote access, edit networks or keys) without a two-person rule (A4) in place first.

---

## 3. Suggested order

1. ~~**A1 + A2 + A3**: better investigations with almost no risk.~~ Done.
2. **A4 + A5 + C7**: safer approvals and a more reliable demo.
3. **B1 auto-triage**: the headline "agentic" feature.
4. **C1 local model + C2 eval suite**: the path from lab to production.
5. **B6 playbooks + B4 incident reports**: full response workflow.
