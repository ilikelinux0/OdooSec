/** @odoo-module **/

import { registry } from "@web/core/registry";
import { listView } from "@web/views/list/list_view";
import { ListController } from "@web/views/list/list_controller";

export class SocLoginEventInvestigateListController extends ListController {
    get actionMenuItems() {
        const menuItems = super.actionMenuItems;

        if (menuItems.action) {
            menuItems.action = [];
        }

        return menuItems;
    }
}

registry.category("views").add("soc_login_event_investigate_list", {
    ...listView,
    Controller: SocLoginEventInvestigateListController,
});