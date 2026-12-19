(function() {
    'use strict';
    const { translate: tr } = window.casmanUI;

    function initBookmarkTags() {
        const star = document.querySelector('[data-js-bookmark]');
        if (!star) return;
        const wrap = document.createElement('div');
        wrap.className = 'bookmark-tags';
        wrap.hidden = true;
        const inp = document.createElement('input');
        inp.type = 'text';
        inp.placeholder = tr('tags_placeholder');
        inp.setAttribute('aria-label', tr('bookmark_tags_label'));
        const save = document.createElement('button');
        save.type = 'button';
        save.textContent = tr('save_tags');
        save.className = 'btn btn-sm';
        wrap.appendChild(inp);
        wrap.appendChild(save);
        star.parentElement.appendChild(wrap);

        function key() {
            return star.dataset.platform + '/' + star.dataset.section + '/' + star.dataset.name;
        }
        function render() {
            const map = getBookmarks();
            const b = map[key()];
            if (b) {
                wrap.hidden = false;
                inp.value = (b.tags || []).join(', ');
            } else {
                wrap.hidden = true;
            }
        }
        render();
        star.addEventListener('click', () => setTimeout(render, 0));
        save.addEventListener('click', function() {
            const map = getBookmarks();
            const k = key();
            if (!map[k]) return;
            map[k].tags = inp.value.split(',').map(s => s.trim()).filter(Boolean);
            saveBookmarks(map);
            save.textContent = tr('saved');
            setTimeout(() => { save.textContent = tr('save_tags'); }, 1200);
        });
    }

    function initBookmarks() {
        const bookmarkBtn = document.querySelector('[data-js-bookmark]');
        if (!bookmarkBtn) return;

        bookmarkBtn.addEventListener('click', function() {
            const name = this.dataset.name;
            const section = this.dataset.section;
            const platform = this.dataset.platform;

            toggleBookmark(name, section, platform, this);
        });
        bookmarkBtn.hidden = false;
    }

    function toggleBookmark(name, section, platform, btn) {
        const bookmarks = getBookmarks();
        const key = bookmarkKey(platform, section, name);

        if (bookmarks[key]) {
            delete bookmarks[key];
            btn.querySelector('.bookmark-icon').textContent = '☆';
            btn.querySelector('.bookmark-label').textContent = tr('bookmark');
            btn.setAttribute('aria-pressed', 'false');
        } else {
            bookmarks[key] = { name, section, platform, added: new Date().toISOString(), tags: [] };
            btn.querySelector('.bookmark-icon').textContent = '★';
            btn.querySelector('.bookmark-label').textContent = tr('bookmarked');
            btn.setAttribute('aria-pressed', 'true');
        }

        saveBookmarks(bookmarks);
    }

    function getBookmarks() {
        try {
            const records = decodeBookmarkRecords(JSON.parse(localStorage.getItem('casman_bookmarks') || '[]'));
            const bookmarks = {};
            records.forEach(bookmark => {
                bookmarks[bookmarkKey(bookmark.platform, bookmark.section, bookmark.name)] = bookmark;
            });
            return bookmarks;
        } catch {
            return {};
        }
    }

    function decodeBookmarkRecords(value) {
        const records = Array.isArray(value) ? value : (value && typeof value === 'object' ? Object.values(value) : []);
        return records.filter(bookmark => bookmark && typeof bookmark === 'object'
            && typeof bookmark.name === 'string'
            && typeof bookmark.section === 'string'
            && typeof bookmark.platform === 'string').map(bookmark => {
            let added = bookmark.added;
            if (typeof added === 'number') {
                const timestamp = new Date(added);
                added = Number.isNaN(timestamp.getTime()) ? '' : timestamp.toISOString();
            }
            if (typeof added !== 'string' || Number.isNaN(Date.parse(added))) added = new Date().toISOString();
            return {
                name: bookmark.name,
                section: bookmark.section,
                platform: bookmark.platform,
                added: new Date(added).toISOString(),
                tags: Array.isArray(bookmark.tags) ? bookmark.tags.filter(tag => typeof tag === 'string') : []
            };
        });
    }

    function bookmarkRecords(bookmarks) {
        return decodeBookmarkRecords(bookmarks);
    }

    function bookmarkKey(platform, section, name) {
        return `${platform}/${section}/${name}`;
    }

    function saveBookmarks(bookmarks) {
        localStorage.setItem('casman_bookmarks', JSON.stringify(bookmarkRecords(bookmarks)));
        document.dispatchEvent(new Event('casman:bookmarks-changed'));
    }

    function isBookmarked(name, section, platform) {
        const bookmarks = getBookmarks();
        return !!bookmarks[`${platform}/${section}/${name}`];
    }

    function initHistory() {
        // Track page view if on man page
        const manpageEl = document.querySelector('[data-js-manpage]');
        if (manpageEl) {
            const name = manpageEl.dataset.name;
            const section = manpageEl.dataset.section;
            const platform = manpageEl.dataset.platform;
            const title = document.querySelector('[data-js-manpage] h1')?.textContent || name;

            if (name && section && platform && isHistoryEnabled()) {
                addToHistory(name, section, platform, title);
            }
        }
    }

    function addToHistory(name, section, platform, title) {
        const history = getHistory();
        const key = `${platform}/${section}/${name}`;

        // Remove if already exists (to move to front)
        const filtered = history.filter(h => h.key !== key);

        // Add to front
        filtered.unshift({
            key,
            name,
            section,
            platform,
            title,
            viewed: Date.now()
        });

        // Keep only last 50
        const maxHistory = getHistoryMax();
        const trimmed = filtered.slice(0, maxHistory);

        localStorage.setItem('casman_history', JSON.stringify(trimmed));
    }

    function getHistory() {
        try {
            return JSON.parse(localStorage.getItem('casman_history') || '[]');
        } catch {
            return [];
        }
    }

    function clearHistory() {
        localStorage.setItem('casman_history', '[]');
    }

    function isHistoryEnabled() {
        return localStorage.getItem('casman_history_enabled') !== 'false';
    }

    function setHistoryEnabled(enabled) {
        localStorage.setItem('casman_history_enabled', enabled ? 'true' : 'false');
    }

    function getHistoryMax() {
        const max = parseInt(localStorage.getItem('casman_history_max') || '50', 10);
        return isNaN(max) ? 50 : max;
    }

    function setHistoryMax(max) {
        localStorage.setItem('casman_history_max', String(Math.max(1, Math.min(200, max))));
    }
    window.casmanBookmarks = {
        getBookmarks, isBookmarked, toggleBookmark, saveBookmarks, bookmarkRecords,
        bookmarkKey, decodeBookmarkRecords, getHistory, clearHistory,
        isHistoryEnabled, setHistoryEnabled, getHistoryMax, setHistoryMax
    };
    initBookmarks();
    initBookmarkTags();
    initHistory();
})();
