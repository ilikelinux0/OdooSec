/** @odoo-module **/

import { Component, markup, onMounted, onWillStart, useEffect, useRef, useState } from "@odoo/owl";
import { useService } from "@web/core/utils/hooks";
import { renderMarkdown } from "./soc_agent_markdown";

const OPEN_KEY = "soc_agent_chat_open";
// Prefill keys already used in this browser tab, so going back to the dashboard through the
// breadcrumbs doesn't type the same question again.
const usedPrefills = new Set();
const SUGGESTIONS = [
    "Summarize today's security activity",
    "Triage the open alerts",
    "Which IP addresses should I worry about?",
];

/**
 * Chat panel docked beside the SOC dashboard. User text is rendered with t-esc; agent
 * answers go through renderMarkdown(), which escapes everything before adding a small
 * set of formatting tags: answers can quote attacker-controlled log data.
 */
export class SocAgentChat extends Component {
    static template = "security_soc_dashboard.SocAgentChat";
    static props = {
        // From an "Ask the agent" button: typed into the input of a new conversation, not sent.
        prefill: { type: String, optional: true },
        prefillKey: { type: String, optional: true },
    };

    setup() {
        this.orm = useService("orm");
        this.notification = useService("notification");
        this.suggestions = SUGGESTIONS;
        this.listRef = useRef("list");
        this.inputRef = useRef("input");
        this.state = useState({
            open: window.localStorage.getItem(OPEN_KEY) !== "0",
            loading: true,
            busy: false,
            input: "",
            messages: [],
            conversationId: false,
            enabled: false,
            hasKey: false,
            isManager: false,
        });
        onWillStart(() => this.load());
        onMounted(() => {
            if (this.prefilled) {
                this.inputRef.el?.focus();
            }
        });
        useEffect(
            () => {
                const list = this.listRef.el;
                if (list) {
                    list.scrollTop = list.scrollHeight;
                }
            },
            () => [this.state.messages.length, this.state.busy, this.state.open]
        );
    }

    applyPayload(payload) {
        Object.assign(this.state, {
            enabled: payload.enabled,
            hasKey: payload.has_key,
            isManager: payload.is_manager,
            conversationId: payload.conversation_id,
            messages: payload.messages,
        });
    }

    async load() {
        let payload;
        try {
            payload = await this.orm.call("soc.agent.conversation", "get_panel_state", []);
            this.applyPayload(payload);
            this.applyPrefill(payload);
        } finally {
            this.state.loading = false;
        }
        if (payload && !payload.done && payload.conversation_id) {
            // The page was reloaded in the middle of an answer: carry on.
            this.runSteps();
        }
    }

    applyPrefill(payload) {
        const { prefill, prefillKey } = this.props;
        if (!prefill || !prefillKey || usedPrefills.has(prefillKey)) {
            return;
        }
        usedPrefills.add(prefillKey);
        this.prefilled = true;
        this.state.open = true;
        window.localStorage.setItem(OPEN_KEY, "1");
        this.state.input = prefill;
        if (payload.done) {
            // Start a fresh conversation; an unfinished answer is left to finish first.
            this.state.conversationId = false;
            this.state.messages = [];
        }
    }

    renderMd(text) {
        return markup(renderMarkdown(text));
    }

    async runSteps() {
        this.state.busy = true;
        try {
            for (let i = 0; i < 20; i++) {
                const step = await this.orm.call("soc.agent.conversation", "agent_step", [
                    this.state.conversationId,
                ]);
                this.state.messages.push(...step.messages);
                if (step.done) {
                    break;
                }
            }
        } finally {
            this.state.busy = false;
        }
    }

    toggle() {
        this.state.open = !this.state.open;
        window.localStorage.setItem(OPEN_KEY, this.state.open ? "1" : "0");
    }

    async newChat() {
        if (this.state.busy) {
            return;
        }
        this.applyPayload(await this.orm.call("soc.agent.conversation", "new_conversation", []));
        this.inputRef.el?.focus();
    }

    useSuggestion(text) {
        this.state.input = text;
        this.send();
    }

    onKeydown(ev) {
        if (ev.key === "Enter" && !ev.shiftKey) {
            ev.preventDefault();
            this.send();
        }
    }

    async send() {
        const text = this.state.input.trim();
        if (!text || this.state.busy) {
            return;
        }
        this.state.busy = true;
        this.state.input = "";
        let result;
        try {
            result = await this.orm.call("soc.agent.conversation", "send_message", [
                this.state.conversationId,
                text,
            ]);
        } catch (error) {
            this.state.input = text;
            this.state.busy = false;
            throw error;
        }
        this.state.conversationId = result.conversation_id;
        this.state.messages.push(...result.messages);
        if (result.done) {
            this.state.busy = false;
        } else {
            await this.runSteps();
        }
    }

    async decide(message, decision) {
        const proposal = message.proposal;
        proposal.deciding = true;
        try {
            const updated = await this.orm.call("soc.agent.proposal", "panel_decide", [proposal.id, decision]);
            message.proposal = updated;
            this.notification.add(
                updated.state === "executed"
                    ? updated.result || "Done."
                    : updated.state === "failed"
                    ? updated.result
                    : "Proposal rejected.",
                { type: updated.state === "failed" ? "danger" : updated.state === "executed" ? "success" : "info" }
            );
        } finally {
            proposal.deciding = false;
        }
    }

    toolLabel(message) {
        return message.tool_args ? `${message.tool_name}(${message.tool_args})` : `${message.tool_name}()`;
    }

    proposalBadge(proposal) {
        return {
            pending: ["Waiting for approval", "text-bg-warning"],
            executed: ["Executed", "text-bg-success"],
            rejected: ["Rejected", "text-bg-secondary"],
            failed: ["Failed", "text-bg-danger"],
            expired: ["Expired", "text-bg-secondary"],
        }[proposal.state] || [proposal.state, "text-bg-light"];
    }
}
