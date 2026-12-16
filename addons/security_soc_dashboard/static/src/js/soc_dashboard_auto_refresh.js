/** @odoo-module **/

const REFRESH_INTERVAL_MS = 10000; // 10 seconds

setInterval(() => {
    if (document.hidden) {
        return;
    }
    const dashboard = document.querySelector(".o_soc_dashboard");
    if (!dashboard) {
        return;
    }
    // Pause auto-refresh while a modal popup, dropdown menu, or Owl popover is open
    if (document.querySelector(".modal.show, .o-dropdown--menu, .dropdown-menu.show, .o_popover")) {
        return;
    }
    // Pause while the user is selecting text (e.g. copying an IP address)
    const selection = window.getSelection ? window.getSelection() : null;
    if (selection && selection.toString().trim()) {
        return;
    }
    // Pause while someone is typing to the SOC Agent or waiting for its answer
    if (document.querySelector(".o_soc_agent_chat.o_busy, .o_soc_agent_chat textarea:focus")) {
        return;
    }
    const refreshBtn = dashboard.querySelector('button[name="action_refresh"]');
    if (refreshBtn && !refreshBtn.disabled) {
        refreshBtn.click();
        refreshBtn.blur();
    }
}, REFRESH_INTERVAL_MS);