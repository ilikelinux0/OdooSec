/** @odoo-module **/

import { registry } from "@web/core/registry";
import { listView } from "@web/views/list/list_view";
import { ListController } from "@web/views/list/list_controller";

export class SocRemoteAccessListController extends ListController {
    get actionMenuItems() {
        const menuItems = super.actionMenuItems;

        if (menuItems.other) {
            menuItems.other = menuItems.other.filter(
                (item) => !["archive", "unarchive", "delete"].includes(item.key)
            );
        }

        if (menuItems.action) {
            menuItems.action = menuItems.action.filter(
                (item) => item.description && item.description.includes("Remote Access")
            );
        }

        return menuItems;
    }
}

registry.category("views").add("soc_remote_access_list", {
    ...listView,
    Controller: SocRemoteAccessListController,
});