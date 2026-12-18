(function() {
    'use strict';
    const { path: appPath } = window.casmanUI;
    if (!document.querySelector('.page-manpage')) return;
    function initSwipe() {
        const manpage = document.querySelector('[data-js-manpage]');
        if (!manpage) return;
        // Don't bother attaching on devices without touch.
        if (!('ontouchstart' in window) && !navigator.maxTouchPoints) return;

        let startX = 0, startY = 0, started = false;
        manpage.addEventListener('touchstart', function(e) {
            if (e.touches.length !== 1) { started = false; return; }
            // Ignore swipes that begin inside a scrollable code block — they
            // belong to the horizontal pre.
            if (e.target.closest('pre')) { started = false; return; }
            const t = e.touches[0];
            startX = t.clientX;
            startY = t.clientY;
            started = true;
        }, { passive: true });

        manpage.addEventListener('touchend', function(e) {
            if (!started) return;
            started = false;
            const t = (e.changedTouches && e.changedTouches[0]) || null;
            if (!t) return;
            const dx = t.clientX - startX;
            const dy = t.clientY - startY;
            // Require dominantly horizontal motion >= 60 px.
            if (Math.abs(dx) < 60 || Math.abs(dx) <= Math.abs(dy)) return;
            jumpHeading(dx > 0 ? -1 : +1);
        }, { passive: true });
    }

    // -------------------------------------------------------------------
    // Compare page diff highlighting (IDEA.md "Compare Features").
    // For each option list across the rendered .compare-card cards,
    // tag the entry with .opt-common / .opt-specific based on which
    // platforms also list it. Platforms missing a given option get a
    // .opt-missing placeholder so the legend reads truthfully.
    // -------------------------------------------------------------------

    function initToC() {
        const manpage = document.querySelector('[data-js-manpage]');
        if (!manpage) return;
        const headings = manpage.querySelectorAll('[data-js-manpage-content] h1, [data-js-manpage-content] h2, [data-js-synopsis] h2');
        if (headings.length < 2) return;
        const sidebar = manpage.querySelector('.toc-sidebar');
        const toggle = sidebar && sidebar.querySelector('.toc-toggle');
        const list = sidebar && sidebar.querySelector('.toc-list');
        if (!sidebar || !toggle || !list) return;

        headings.forEach((h, i) => {
            if (!h.id) {
                h.id = 'sec-' + (h.textContent || ('s' + i)).toLowerCase()
                    .replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || ('sec-' + i);
            }
        });

        toggle.addEventListener('click', function() {
            const open = !list.hidden;
            list.hidden = open;
            toggle.setAttribute('aria-expanded', open ? 'false' : 'true');
        });

        // Highlight currently scrolled-into-view section.
        const links = list.querySelectorAll('a');
        function update() {
            let active = null;
            const top = window.scrollY + 120;
            headings.forEach(h => {
                if (h.offsetTop <= top) active = h.id;
            });
            links.forEach(a => {
                if (a.dataset.jsTocTarget === active) a.setAttribute('aria-current', 'location');
                else a.removeAttribute('aria-current');
            });
        }
        window.addEventListener('scroll', update, { passive: true });
        update();
    }

    // -------------------------------------------------------------------
    // Copy buttons:
    //   * each <pre> gets a "Copy" button that copies its text content
    //   * each h2/h3 in the manpage gets a "🔗" button that copies the
    //     heading-anchored URL (#id) per IDEA.md "Copy link to section"
    //   * the manpage header gets a "Copy page" button that copies the
    //     whole rendered text content
    // -------------------------------------------------------------------

    function initKeyboardShortcuts() {
        let lastG = 0;
        const inInput = el => el && (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA' || el.isContentEditable);

        document.addEventListener('keydown', function(e) {
            // Ctrl+K / Cmd+K: focus search even from inside inputs.
            if (e.key === 'k' && (e.ctrlKey || e.metaKey)) {
                e.preventDefault();
                const si = document.querySelector('[data-js-search]');
                if (si) { si.focus(); si.select(); }
                return;
            }
            if (inInput(e.target)) return;

            switch (e.key) {
                case '/': {
                    e.preventDefault();
                    const si = document.querySelector('[data-js-search]');
                    if (si) si.focus();
                    return;
                }
                case 'h':
                    if (!e.ctrlKey && !e.metaKey && !e.altKey) {
                        window.location.href = appPath('/');
                    }
                    return;
                case 'b':
                    if (!e.ctrlKey && !e.metaKey && !e.altKey) {
                        window.location.href = appPath('/browse');
                    }
                    return;
                case '?':
                    showKeyboardHelp();
                    return;
                case 'Escape':
                    closeModals();
                    return;
                case 'j':
                    e.preventDefault();
                    window.scrollBy({ top: window.innerHeight * 0.1, behavior: 'smooth' });
                    return;
                case 'k':
                    e.preventDefault();
                    window.scrollBy({ top: -window.innerHeight * 0.1, behavior: 'smooth' });
                    return;
                case 'g': {
                    const now = Date.now();
                    if (now - lastG < 400) {
                        e.preventDefault();
                        window.scrollTo({ top: 0, behavior: 'smooth' });
                        lastG = 0;
                    } else {
                        lastG = now;
                    }
                    return;
                }
                case 'G':
                    e.preventDefault();
                    window.scrollTo({ top: document.documentElement.scrollHeight, behavior: 'smooth' });
                    return;
                case '[':
                    e.preventDefault();
                    jumpHeading(-1);
                    return;
                case ']':
                    e.preventDefault();
                    jumpHeading(+1);
                    return;
            }
        });
    }

    function jumpHeading(dir) {
        const headings = Array.from(document.querySelectorAll('[data-js-manpage] h1, [data-js-manpage] h2, [data-js-synopsis] h2, [data-js-manpage-content] h2, [data-js-manpage-content] h3'));
        if (!headings.length) return;
        const top = window.scrollY + 80;
        let target = null;
        if (dir > 0) {
            target = headings.find(h => h.offsetTop > top + 4);
        } else {
            for (let i = headings.length - 1; i >= 0; i--) {
                if (headings[i].offsetTop < top - 4) { target = headings[i]; break; }
            }
        }
        if (target) target.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }

    function showKeyboardHelp() {
        let modal = document.querySelector('[data-js-keyboard-help]');
        if (!modal) {
            const template = document.getElementById('keyboard-help-template');
            if (!template) return;
            modal = template.content.firstElementChild.cloneNode(true);
            document.body.appendChild(modal);
        }
        if (typeof modal.showModal === 'function') modal.showModal();
    }

    function closeModals() {
        document.querySelectorAll('[data-js-keyboard-help]').forEach(modal => {
            if (modal.open) modal.close();
        });
    }
    initSwipe();
    initToC();
    initKeyboardShortcuts();
})();
