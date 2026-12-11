/** @odoo-module **/

import { registry } from "@web/core/registry";
import { formView } from "@web/views/form/form_view";
import { FormController } from "@web/views/form/form_controller";
import { SocAgentChat } from "./soc_agent_chat";

/**
 * The dashboard's form controller. It renders the SOC Agent panel beside the form;
 * because the controller stays mounted when the record reloads, the chat survives
 * the dashboard's auto-refresh.
 */
export class SocDashboardFormController extends FormController {
    static template = "security_soc_dashboard.SocDashboardFormView";
    static components = { ...FormController.components, SocAgentChat };

    get className() {
        return { ...super.className, o_soc_agent_host: true };
    }
}

registry.category("views").add("soc_dashboard_form", {
    ...formView,
    Controller: SocDashboardFormController,
});
