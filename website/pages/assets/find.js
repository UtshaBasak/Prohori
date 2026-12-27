// SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
// Copyright (c) 2026 Utsha Basak
// The field on the page with every feature: shows those that hold all the words typed.
(() => {
  const field = document.getElementById('find');
  if (!field) return;
  const found = document.getElementById('found');
  const cards = [...document.querySelectorAll('.feature')];
  const lists = [...document.querySelectorAll('ul.features')];
  // The heading, sentence and picture of each group.
  const heads = lists.map((list) => list.previousElementSibling);
  const look = () => {
    const words = field.value.toLowerCase().split(/\s+/).filter(Boolean);
    let shown = 0;
    for (const card of cards) {
      const text = card.textContent.toLowerCase();
      card.hidden = !words.every((word) => text.includes(word));
      if (!card.hidden) shown += 1;
    }
    lists.forEach((list, n) => {
      const empty = !list.querySelector('.feature:not([hidden])');
      list.hidden = empty;
      heads[n].hidden = empty;
      const picture = heads[n].querySelector('.window');
      if (picture) picture.hidden = words.length > 0;
    });
    document.querySelector('.jumps').hidden = words.length > 0;
    found.textContent = !words.length ? '' : shown ? `${shown} found` : 'Nothing with these words. Try another one, or the search at the top.';
  };
  field.addEventListener('input', look);
  field.closest('.find').hidden = false;
  look();
})();
