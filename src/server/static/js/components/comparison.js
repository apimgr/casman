(function() {
    'use strict';

    const grid = document.querySelector('[data-js-compare-grid]');
    if (!grid) return;
    const cards = Array.from(grid.querySelectorAll('[data-js-compare-card]'));
    if (cards.length < 2) return;

    const sets = cards.map(card => {
        const items = Array.from(card.querySelectorAll('[data-js-compare-options] li'));
        const options = new Set(items.map(item => item.dataset.option || item.textContent.trim()));
        const byOption = new Map(items.map(item => [item.dataset.option || item.textContent.trim(), item]));
        return { card, options, byOption };
    });
    const all = new Set(sets.flatMap(set => Array.from(set.options)));

    sets.forEach(({ card, options, byOption }) => {
        options.forEach(option => {
            const item = byOption.get(option);
            if (item) item.dataset.compareState = sets.every(set => set.options.has(option)) ? 'common' : 'specific';
        });
        const list = card.querySelector('[data-js-compare-options]');
        if (!list) return;
        all.forEach(option => {
            if (options.has(option)) return;
            const item = document.createElement('li');
            item.className = 'compare-option';
            item.dataset.compareState = 'missing';
            item.dataset.option = option;
            item.textContent = option;
            list.appendChild(item);
        });
    });
})();
