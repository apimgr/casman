(() => {
    'use strict';

    const readJSON = (value, fallback) => {
        try {
            return JSON.parse(value);
        } catch {
            return fallback;
        }
    };

    const matches = (form, rule) => {
        if (!rule || typeof rule.field !== 'string') return false;
        const controller = form.querySelector(`[name="${CSS.escape(rule.field)}"]`);
        if (!controller) return false;
        if (Object.prototype.hasOwnProperty.call(rule, 'equals')) return controller.value === rule.equals;
        return Array.isArray(rule.in) && rule.in.includes(controller.value);
    };

    const initialize = (form) => {
        const update = () => {
            form.querySelectorAll('[data-contact-field-group]').forEach((group) => {
                const rule = readJSON(group.dataset.requiredWhen, null);
                if (!rule) return;
                const visible = matches(form, rule);
                group.hidden = !visible;
                const control = group.querySelector('input, select, textarea');
                if (control) control.required = visible;
                const cue = group.querySelector('[data-contact-required-cue]');
                if (cue) cue.hidden = !visible;
            });

            form.querySelectorAll('[data-max-length-when]').forEach((control) => {
                const base = Number(control.dataset.maxLength);
                const rules = readJSON(control.dataset.maxLengthWhen, []);
                const selected = Array.isArray(rules) && rules.find((rule) => typeof rule.prefix === 'string' && control.value.startsWith(rule.prefix));
                control.maxLength = selected ? Number(selected.max_length) : base;
            });
        };

        form.addEventListener('input', update);
        form.addEventListener('change', update);
        update();
    };

    document.querySelectorAll('form[data-contact-form]').forEach(initialize);
})();
