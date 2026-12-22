(function() {
    'use strict';
    const { translate: tr, path: appPath, setSubmitBusy, prepareSubmitRetry } = window.casmanUI;
    const { getBookmarks, saveBookmarks, bookmarkRecords, bookmarkKey, decodeBookmarkRecords } = window.casmanBookmarks;
    if (!document.querySelector('.page-bookmarks')) return;
    function initBookmarkManager() {
        const manager = document.querySelector('[data-js-bookmark-manager]');
        if (!manager) return;
        const list = manager.querySelector('[data-js-bookmarks-list]');
        const empty = manager.querySelector('[data-js-bookmarks-empty]');
        const exportButton = document.querySelector('[data-js-bookmarks-export]');
        const bundleButton = document.querySelector('[data-js-bookmarks-bundle]');
        const importForm = document.querySelector('[data-js-bookmarks-import]');
        if (importForm) importForm.closest('section').hidden = false;
        const status = document.querySelector('[data-js-bookmarks-status]');
        function render() {
            if (!list) return;
            list.replaceChildren();
            const records = bookmarkRecords(getBookmarks()).sort((a, b) => Date.parse(b.added) - Date.parse(a.added));
            if (empty) empty.hidden = records.length !== 0;
            records.forEach(function(bookmark) {
                const item = document.createElement('li');
                const link = document.createElement('a');
                link.href = appPath('/man/' + encodeURIComponent(bookmark.platform) + '/' + encodeURIComponent(bookmark.section) + '/' + encodeURIComponent(bookmark.name));
                link.textContent = tr('bookmark_page_link', {
                    name: bookmark.name,
                    section: bookmark.section,
                    platform: bookmark.platform
                });
                const remove = document.createElement('button');
                remove.type = 'button';
                remove.className = 'btn btn-sm';
                remove.textContent = '×';
                remove.setAttribute('aria-label', tr('remove_bookmark', { name: bookmark.name }));
                remove.addEventListener('click', function() {
                    const current = getBookmarks();
                    delete current[bookmarkKey(bookmark.platform, bookmark.section, bookmark.name)];
                    saveBookmarks(current);
                    render();
                });
                item.append(link, remove);
                if (bookmark.tags && bookmark.tags.length) {
                    const tags = document.createElement('span');
                    tags.className = 'bookmark-tags-list';
                    tags.textContent = ' ' + bookmark.tags.join(', ');
                    item.appendChild(tags);
                }
                list.appendChild(item);
            });
        }

        render();
        const clear = manager.querySelector('[data-js-bookmarks-clear]');
        const clearPopover = manager.querySelector('[data-js-bookmark-clear-confirm]');
        const clearAction = manager.querySelector('[data-js-bookmark-clear-action]');
        if (clear) {
            clear.hidden = false;
        }
        if (clearPopover && clear) clearPopover.addEventListener('toggle', function() {
            if (!clearPopover.matches(':popover-open')) clear.focus();
        });
        if (clearPopover && clearAction) clearAction.addEventListener('click', function() {
            saveBookmarks({});
            render();
        });
        if (exportButton) {
            exportButton.hidden = false;
            exportButton.addEventListener('click', function() {
                const file = new Blob([JSON.stringify(bookmarkRecords(getBookmarks()), null, 2)], { type: 'application/json' });
                const url = URL.createObjectURL(file);
                const download = document.createElement('a');
                download.href = url;
                download.download = 'casman-bookmarks.json';
                download.hidden = true;
                document.body.appendChild(download);
                download.click();
                download.remove();
                setTimeout(() => URL.revokeObjectURL(url), 0);
            });
        }
        if (bundleButton) {
            bundleButton.hidden = false;
            bundleButton.addEventListener('click', async function() {
                if (status) status.textContent = '';
                bundleButton.disabled = true;
                try {
                    const records = bookmarkRecords(getBookmarks()).sort((a, b) =>
                        a.platform.localeCompare(b.platform) || a.section.localeCompare(b.section) || a.name.localeCompare(b.name));
                    if (!records.length) {
                        if (status) status.textContent = manager.dataset.emptyMessage || '';
                        return;
                    }
                    const pages = new Array(records.length);
                    let nextPage = 0;
                    await Promise.all(Array.from({ length: Math.min(4, records.length) }, async function() {
                        while (nextPage < records.length) {
                            const index = nextPage++;
                            const bookmark = records[index];
                            const path = '/man/' + [bookmark.platform, bookmark.section, bookmark.name]
                                .map(encodeURIComponent).join('/');
                            const url = new URL(appPath(path), location.origin);
                            const response = await fetch(url.href, {
                                headers: { Accept: 'text/html' },
                                credentials: 'omit',
                                cache: 'no-store'
                            });
                            if (!response.ok || response.redirected || !response.headers.get('Content-Type')?.includes('text/html')) {
                                throw new Error(bookmark.name + '(' + bookmark.section + ') ' + tr('bookmarks_bundle_page_not_cached'));
                            }
                            const parsed = new DOMParser().parseFromString(await response.text(), 'text/html');
                            const pageElement = parsed.querySelector('[data-js-manpage]');
                            if (!pageElement) throw new Error(bookmark.name + '(' + bookmark.section + ') ' + tr('bookmarks_bundle_page_unavailable'));
                            pages[index] = { bookmark, lang: parsed.documentElement.lang || 'en', url, element: pageElement };
                        }
                    }));
                    const sections = pages.map(function(page, index) {
                        const id = 'page-' + index;
                        const content = page.element.cloneNode(true);
                        content.querySelectorAll('script,style,iframe,object,embed,form,link,meta,base,button,noscript,svg,video,audio,source,track').forEach(node => node.remove());
                        [content, ...content.querySelectorAll('*')].forEach(function(node) {
                            Array.from(node.attributes).forEach(function(attribute) {
                                if (/^on/i.test(attribute.name) || /^data-js-/i.test(attribute.name) || /^(style|srcset|poster|srcdoc|xlink:href)$/i.test(attribute.name)) {
                                    node.removeAttribute(attribute.name);
                                }
                            });
                            if (node.hasAttribute('href')) {
                                try {
                                    const target = new URL(node.getAttribute('href'), page.url);
                                    if (target.protocol === 'https:' || target.protocol === 'http:') node.setAttribute('href', target.href);
                                    else node.removeAttribute('href');
                                } catch (_) { node.removeAttribute('href'); }
                            }
                            if (node.hasAttribute('src') && !/^data:image\//i.test(node.getAttribute('src'))) node.removeAttribute('src');
                        });
                        const title = page.bookmark.name + '(' + page.bookmark.section + ') · ' + page.bookmark.platform;
                        content.id = id;
                        content.lang = page.lang;
                        return { id, title, content };
                    });
                    const bundle = document.implementation.createHTMLDocument(tr('bookmarks_bundle_document_title'));
                    bundle.documentElement.lang = document.documentElement.lang || 'en';
                    const viewport = bundle.createElement('meta');
                    viewport.name = 'viewport';
                    viewport.content = 'width=device-width,initial-scale=1';
                    bundle.head.appendChild(viewport);
                    const style = bundle.createElement('style');
                    style.textContent = 'body{font:1rem/1.6 system-ui,sans-serif;max-width:70rem;margin:auto;padding:1.5rem}article{border-top:1px solid #888;margin-top:2rem;padding-top:1rem}pre{white-space:pre-wrap;overflow-wrap:anywhere}img{max-width:100%}';
                    bundle.head.appendChild(style);
                    const heading = bundle.createElement('h1');
                    heading.textContent = tr('bookmarks_bundle_document_heading');
                    bundle.body.appendChild(heading);
                    const nav = bundle.createElement('nav');
                    nav.setAttribute('aria-label', tr('bookmarks_bundle_contents'));
                    const contents = bundle.createElement('ol');
                    sections.forEach(section => {
                        const item = bundle.createElement('li');
                        const link = bundle.createElement('a');
                        link.href = '#' + section.id;
                        link.textContent = section.title;
                        item.appendChild(link);
                        contents.appendChild(item);
                    });
                    nav.appendChild(contents);
                    bundle.body.appendChild(nav);
                    sections.forEach(section => {
                        const article = bundle.createElement('article');
                        article.appendChild(bundle.importNode(section.content, true));
                        bundle.body.appendChild(article);
                    });
                    const file = new Blob([new XMLSerializer().serializeToString(bundle)], { type: 'text/html;charset=utf-8' });
                    const url = URL.createObjectURL(file);
                    const download = document.createElement('a');
                    download.href = url;
                    download.download = 'casman-bookmarked-pages.html';
                    download.hidden = true;
                    document.body.appendChild(download);
                    download.click();
                    download.remove();
                    setTimeout(() => URL.revokeObjectURL(url), 0);
                    if (status) status.textContent = manager.dataset.bundleReady || '';
                } catch (error) {
                    if (status) status.textContent = manager.dataset.bundleError || '';
                } finally {
                    bundleButton.disabled = false;
                }
            });
        }
        if (importForm) importForm.addEventListener('submit', async function(event) {
            event.preventDefault();
            if (status) status.textContent = '';
            try {
                const response = await fetch(importForm.action, { method: 'POST', body: new FormData(importForm), credentials: 'same-origin' });
                if (!response.ok) throw new Error();
                const imported = decodeBookmarkRecords(await response.json());
                const merged = getBookmarks();
                imported.forEach(function(bookmark) {
                    merged[bookmarkKey(bookmark.platform, bookmark.section, bookmark.name)] = bookmark;
                });
                saveBookmarks(merged);
                render();
                if (status) status.textContent = manager.dataset.importedMessage || '';
                importForm.reset();
                setSubmitBusy(importForm, false);
            } catch (error) {
                if (status) status.textContent = error instanceof SyntaxError
                    ? manager.dataset.importInvalid || ''
                    : manager.dataset.importError || '';
                prepareSubmitRetry(importForm);
            }
        });
        document.addEventListener('casman:bookmarks-changed', render);
    }

    // -------------------------------------------------------------------
    // Table-of-Contents sidebar built from the rendered manpage's H2
    // headings. Sticky on desktop; collapsible on narrow screens.
    // -------------------------------------------------------------------
    initBookmarkManager();
})();
