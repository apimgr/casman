(function() {
    'use strict';

    const appConfig = document.querySelector('script[src*="/static/js/app.js"]');
    const appBasePath = appConfig ? appConfig.dataset.baseurl || '/' : '/';
    const appAPIBase = appConfig ? appConfig.dataset.apiBase || '/api/v1' : '/api/v1';
    let messages = {};
    try {
        messages = JSON.parse(appConfig && appConfig.dataset.messages || '{}');
    } catch (_) {
        messages = {};
    }
    function tr(key, values) {
        let message = messages[key] || messages.translation_unavailable || '';
        Object.keys(values || {}).forEach(name => {
            message = message.split('{' + name + '}').join(String(values[name]));
        });
        return message;
    }
    function appPath(value) {
        const prefix = appBasePath;
        if (prefix === '/' || !value.startsWith('/') || value.startsWith('//')) return value;
        const base = prefix.replace(/\/+$/, '');
        if (value === base || value.startsWith(base + '/')) return value;
        return base + value;
    }

    function apiPath(value) {
        return appPath(appAPIBase + value);
    }

    function getRecentSearches() {
        try {
            const raw = JSON.parse(localStorage.getItem('casman_recent_searches') || '[]');
            return Array.isArray(raw) ? raw.slice(0, 10) : [];
        } catch(_) { return []; }
    }
    function addRecentSearch(q) {
        const list = getRecentSearches().filter(x => x !== q);
        list.unshift(q);
        try { localStorage.setItem('casman_recent_searches', JSON.stringify(list.slice(0, 10))); } catch(_) {}
    }

    // Search functionality. Per IDEA.md "Search Box" + "Autocomplete
    // Dropdown": focus shows recent searches (localStorage) and popular
    // pages through the configured API; typing fetches autocomplete; the dropdown
    // supports arrow-key navigation + Enter to select; an explicit
    // "Search all for X" row routes to /search?q=...; the form submit
    // records the query into the recent-searches LRU.
    function initSearch() {
        const searchInput = document.querySelector('[data-js-search]');
        if (!searchInput) return;
        const form = searchInput.closest('form');

        let autocompleteTimeout;
        let popularCache = null;

        searchInput.addEventListener('input', function() {
            clearTimeout(autocompleteTimeout);
            const query = this.value.trim();
            if (query.length === 0) {
                showSearchOnFocus(searchInput);
                return;
            }
            if (query.length < 2) {
                hideAutocomplete();
                return;
            }
            autocompleteTimeout = setTimeout(() => fetchAutocomplete(query, searchInput), 150);
        });

        searchInput.addEventListener('focus', function() {
            if (!this.value.trim()) showSearchOnFocus(searchInput);
        });

        searchInput.addEventListener('keydown', function(e) {
            const dropdown = document.querySelector('[data-js-autocomplete-list]');
            if (e.key === 'Escape') { hideAutocomplete(); return; }
            if (!dropdown || dropdown.hidden) return;
            const items = Array.from(dropdown.querySelectorAll('[data-js-autocomplete-item]'));
            if (items.length === 0) return;
            const cur = items.findIndex(i => i.getAttribute('aria-selected') === 'true');

            if (e.key === 'ArrowDown') {
                e.preventDefault();
                const next = (cur < 0 ? 0 : (cur + 1) % items.length);
                items.forEach(i => i.setAttribute('aria-selected', 'false'));
                items[next].setAttribute('aria-selected', 'true');
                items[next].scrollIntoView({ block: 'nearest' });
            } else if (e.key === 'ArrowUp') {
                e.preventDefault();
                const next = (cur <= 0 ? items.length - 1 : cur - 1);
                items.forEach(i => i.setAttribute('aria-selected', 'false'));
                items[next].setAttribute('aria-selected', 'true');
                items[next].scrollIntoView({ block: 'nearest' });
            } else if (e.key === 'Enter' && cur >= 0) {
                e.preventDefault();
                items[cur].click();
            }
        });

        document.addEventListener('click', function(e) {
            if (!e.target.closest('[data-js-search-form]')) {
                hideAutocomplete();
            }
        });

        if (form) {
            form.addEventListener('submit', function() {
                const q = (searchInput.value || '').trim();
                if (q) addRecentSearch(q);
            });
        }

        function showSearchOnFocus(input) {
            const recent = getRecentSearches();
            if (popularCache) {
                renderFocusDropdown(input, recent, popularCache);
            } else {
                fetch(apiPath('/popular'))
                    .then(r => r.ok ? r.json() : [])
                    .then(data => {
                        popularCache = Array.isArray(data) ? data.slice(0, 8) : [];
                        renderFocusDropdown(input, recent, popularCache);
                    })
                    .catch(() => renderFocusDropdown(input, recent, []));
            }
        }
    }

    function renderFocusDropdown(input, recent, popular) {
        if (!recent.length && !popular.length) {
            hideAutocomplete();
            return;
        }
        const items = [];
        if (recent.length) {
            items.push(createAutocompleteHeading(tr('recent_searches')));
            for (const q of recent) {
                const option = createAutocompleteOption(appPath('/search?q=' + encodeURIComponent(q)), q);
                option.dataset.jsRecentQuery = q;
                items.push(option);
            }
        }
        if (popular.length) {
            items.push(createAutocompleteHeading(tr('popular_pages')));
            for (const p of popular) {
                const url = appPath('/man/' + encodeURIComponent(p.platform || '') + '/' + encodeURIComponent(p.section || '') + '/' + encodeURIComponent(p.name || ''));
                items.push(createAutocompleteOption(url, tr('bookmark_page_link', {
                    name: p.name || '', section: p.section || '', platform: p.platform || ''
                })));
            }
        }
        renderAutocompleteList(input, items);
    }

    function fetchAutocomplete(query, input) {
        fetch(apiPath('/autocomplete?q=' + encodeURIComponent(query)))
            .then(response => response.json())
            .then(data => {
                if (data.suggestions && data.suggestions.length > 0) {
                    showAutocomplete(data.suggestions, query, input);
                } else {
                    showSearchAllOnly(query, input);
                }
            })
            .catch(() => showSearchAllOnly(query, input));
    }

    function showSearchAllOnly(query, input) {
        const option = createAutocompleteOption(appPath('/search?q=' + encodeURIComponent(query)), tr('search_all', { query: query }));
        const label = option.querySelector('.autocomplete-name');
        const icon = document.createElement('span');
        icon.className = 'autocomplete-icon';
        icon.setAttribute('aria-hidden', 'true');
        icon.textContent = '🔎';
        option.insertBefore(icon, label);
        option.classList.add('autocomplete-search-all');
        renderAutocompleteList(input || document.querySelector('[data-js-search]'), [option]);
    }

    function createAutocompleteHeading(label) {
        const heading = document.createElement('div');
        heading.className = 'autocomplete-section';
        heading.textContent = label;
        return heading;
    }

    function createAutocompleteOption(href, name, platform) {
        const option = document.createElement('a');
        option.href = href;
        option.className = 'autocomplete-item';
        option.dataset.jsAutocompleteItem = '';
        option.setAttribute('role', 'option');
        option.setAttribute('aria-selected', 'false');
        const label = document.createElement('span');
        label.className = 'autocomplete-name';
        label.textContent = name;
        option.appendChild(label);
        if (platform) {
            const platformLabel = document.createElement('span');
            platformLabel.className = 'autocomplete-platform';
            platformLabel.textContent = platform;
            option.appendChild(platformLabel);
        }
        return option;
    }

    function renderAutocompleteList(input, items) {
        let dropdown = document.querySelector('[data-js-autocomplete-list]');
        if (!dropdown) {
            dropdown = document.createElement('div');
            dropdown.className = 'autocomplete-dropdown';
            dropdown.dataset.jsAutocompleteList = '';
            dropdown.hidden = true;
            dropdown.setAttribute('role', 'listbox');
            const label = input && input.labels && input.labels[0];
            if (label) {
                if (!label.id) label.id = 'autocomplete-search-label';
                dropdown.setAttribute('aria-labelledby', label.id);
            } else if (input && (input.getAttribute('aria-label') || input.placeholder)) {
                dropdown.setAttribute('aria-label', input.getAttribute('aria-label') || input.placeholder);
            }
            const searchBox = (input && input.closest('[data-js-search-form]')) || document.body;
            searchBox.dataset.jsHasAutocomplete = '';
            searchBox.appendChild(dropdown);
        }
        dropdown.replaceChildren(...items);
        dropdown.hidden = false;
    }

    // showAutocomplete renders the suggestions list and appends a
    // "Search all for X" affordance per IDEA.md.
    function showAutocomplete(suggestions, query, input) {
        const items = suggestions.map(s => createAutocompleteOption(appPath(s.url), tr('bookmark_page_link', {
            name: s.name, section: s.section, platform: s.platform
        })));
        if (query) {
            const option = createAutocompleteOption(appPath('/search?q=' + encodeURIComponent(query)), tr('search_all', { query: query }));
            const label = option.querySelector('.autocomplete-name');
            const icon = document.createElement('span');
            icon.className = 'autocomplete-icon';
            icon.setAttribute('aria-hidden', 'true');
            icon.textContent = '🔎';
            option.insertBefore(icon, label);
            option.classList.add('autocomplete-search-all');
            items.push(option);
        }
        renderAutocompleteList(input || document.querySelector('[data-js-search]'), items);
    }

    function hideAutocomplete() {
        const dropdown = document.querySelector('[data-js-autocomplete-list]');
        if (dropdown) {
            dropdown.hidden = true;
        }
    }


    initSearch();
})();
