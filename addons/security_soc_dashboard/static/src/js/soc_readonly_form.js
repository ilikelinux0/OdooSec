/** @odoo-module **/

import { registry } from "@web/core/registry";
import { FormController } from "@web/views/form/form_controller";
import { formView } from "@web/views/form/form_view";

export class SocReadonlyFormController extends FormController {
    get actionMenuItems() {
        return {
            action: [],
            print: [],
            other: [],
        };
    }
}

registry.category("views").add("soc_readonly_form", {
    ...formView,
    Controller: SocReadonlyFormController,
});