(function() {
    'use strict';
    const { translate: tr, apiPath } = window.casmanUI;
    function initI18nStaleWarning() {
        const manpage = document.querySelector('[data-js-manpage][data-lang]');
        if (!manpage) return;
        const lang = manpage.getAttribute('data-lang');
        if (!lang || lang.toLowerCase() === 'en') return;
        const banner = document.createElement('aside');
        banner.className = 'i18n-stale-banner';
        banner.setAttribute('role', 'note');
        banner.textContent = tr('translation_stale', { lang: lang });
        manpage.insertBefore(banner, manpage.firstChild);
    }

    function initSeeAlsoPreview() {
        const seeAlso = document.querySelector('[data-js-see-also]');
        if (!seeAlso) return;
        const cache = new Map();
        let tip = null;
        let hideTimer = null;

        function ensureTip() {
            if (tip) return tip;
            tip = document.createElement('div');
            tip.className = 'whatis-tooltip';
            tip.setAttribute('role', 'tooltip');
            tip.hidden = true;
            return tip;
        }

        function showTip(text, target) {
            const t = ensureTip();
            t.id = 'whatis-tooltip';
            t.textContent = text;
            target.appendChild(t);
            target.setAttribute('aria-describedby', t.id);
            t.hidden = false;
        }
        function hideTip() {
            if (tip) {
                const target = tip.parentElement;
                if (target) target.removeAttribute('aria-describedby');
                tip.hidden = true;
                tip.remove();
            }
        }

        function preview(e) {
            const a = e.target.closest('a');
            if (!a || !a.href || (e.type === 'mouseover' && a.contains(e.relatedTarget))) return;
            // SEE ALSO links look like /man/{platform}/{section}/{name} or /man/{section}/{name}
            const parts = a.getAttribute('href').split('/');
            const name = parts[parts.length - 1];
            if (!name) return;
            clearTimeout(hideTimer);
            if (cache.has(name)) {
                showTip(cache.get(name), a);
                return;
            }
            fetch(apiPath('/whatis/' + encodeURIComponent(name)), { headers: { Accept: 'application/json' } })
                .then(r => r.ok ? r.json() : null)
                .then(data => {
                    if (!data || !data.length) return;
                    const first = data[0];
                    const text = tr('whatis_preview', {
                        name: first.name || name,
                        section: first.section || '?',
                        title: first.title || ''
                    });
                    cache.set(name, text);
                    if (a.matches(':hover') || a === document.activeElement) showTip(text, a);
                })
                .catch(() => {});
        }
        function dismiss(e) {
            const a = e.target.closest('a');
            if (!a || (e.type === 'mouseout' && a.contains(e.relatedTarget))) return;
            hideTimer = setTimeout(hideTip, 200);
        }
        seeAlso.addEventListener('mouseover', preview);
        seeAlso.addEventListener('focusin', preview);
        seeAlso.addEventListener('mouseout', dismiss);
        seeAlso.addEventListener('focusout', dismiss);
    }

    initI18nStaleWarning();
    initSeeAlsoPreview();
})();
