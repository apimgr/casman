(function() {
    'use strict';
    const { translate: tr, copyText, copyIcon, copyLabel, copiedLabel } = window.casmanUI;
    const manpage = document.querySelector('[data-js-manpage]');
    if (!manpage) return;

    manpage.querySelectorAll('pre').forEach(pre => {
        if (pre.querySelector('[data-js-copy]')) return;
        const button = document.createElement('button');
        button.type = 'button';
        button.className = 'copy-btn';
        button.dataset.jsCopy = '';
        button.dataset.copiedLabel = copiedLabel;
        button.setAttribute('aria-live', 'polite');
        button.append(copyIcon(), copyLabel());
        button.querySelector('.copy-text').textContent = tr('copy');
        button.setAttribute('aria-label', tr('copy_code'));
        button.addEventListener('click', () => copyText(pre.innerText, button));
        const codeBlock = pre.parentElement && pre.parentElement.classList.contains('code-block') ? pre.parentElement : null;
        if (codeBlock) {
            if (!codeBlock.querySelector('[data-js-copy]')) codeBlock.appendChild(button);
            return;
        }
        const wrapper = document.createElement('div');
        wrapper.className = 'code-block';
        pre.parentNode.insertBefore(wrapper, pre);
        wrapper.append(pre, button);
    });

    manpage.querySelectorAll('[data-js-manpage-content] h2, [data-js-manpage-content] h3').forEach(heading => {
        if (heading.querySelector('[data-js-copy-link]')) return;
        const target = heading.id ? heading : heading.closest('[id]');
        if (!target) return;
        const button = document.createElement('button');
        button.type = 'button';
        button.className = 'copy-link';
        button.dataset.jsCopyLink = '';
        button.dataset.copiedLabel = copiedLabel;
        button.setAttribute('aria-live', 'polite');
        button.append(copyIcon('🔗'), copyLabel());
        button.querySelector('.copy-text').textContent = tr('copy');
        button.setAttribute('aria-label', tr('copy_link_to', { section: heading.textContent || tr('section') }));
        button.addEventListener('click', function(event) {
            event.preventDefault();
            copyText(location.origin + location.pathname + '#' + target.id, button);
        });
        heading.appendChild(button);
    });

    const actions = manpage.querySelector('[data-js-page-actions]');
    if (actions && !actions.querySelector('[data-js-copy-page]')) {
        const button = document.createElement('button');
        button.type = 'button';
        button.className = 'btn btn-sm copy-btn';
        button.dataset.jsCopyPage = '';
        button.dataset.copiedLabel = copiedLabel;
        button.setAttribute('aria-live', 'polite');
        button.append(copyIcon(), copyLabel());
        button.querySelector('.copy-text').textContent = tr('copy_page');
        button.setAttribute('aria-label', tr('copy_page'));
        button.addEventListener('click', () => {
            const content = manpage.querySelector('[data-js-manpage-content]');
            copyText(content ? content.innerText : manpage.innerText, button);
        });
        actions.appendChild(button);
    }
})();
