// SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
// Copyright (c) 2026 Utsha Basak
// Shows a recorded incident of `prohori demo`. Everything becomes text, never HTML.
(() => {
  const place = document.getElementById('explore');
  if (!place) return;

  const make = (tag, text = '', attributes = {}) => {
    const made = document.createElement(tag);
    made.textContent = text;
    for (const [name, value] of Object.entries(attributes)) made.setAttribute(name, value);
    return made;
  };

  const table = (heads, rows) => {
    const made = make('table');
    const head = make('tr');
    head.append(...heads.map((h) => make('th', h, { scope: 'col' })));
    const top = make('thead');
    top.append(head);
    const body = make('tbody');
    for (const cells of rows) {
      const row = make('tr');
      for (const cell of cells) {
        const made = make('td');
        made.append(cell);
        row.append(made);
      }
      body.append(row);
    }
    made.append(top, body);
    const wide = make('div', '', { class: 'md-typeset__scrollwrap', tabindex: '0', role: 'region', 'aria-label': heads.join(', ') });
    wide.append(made);
    return wide;
  };

  const show = (incident, shown) => {
    const time = (text) => text.replace('T', ' ').slice(0, 19);
    const points = incident.score_breakdown.map((b) => [
      b.reason,
      `${b.points > 0 ? '+' : ''}${b.points}`,
    ]);
    const techniques = incident.attack.map((name) => {
      const id = name.replace('.', '/');
      return make('a', name, { href: `https://attack.mitre.org/techniques/${id}/`, rel: 'noreferrer' });
    });
    const links = make('p');
    techniques.forEach((link, index) => links.append(...(index ? [', ', link] : [link])));
    const steps = make('ol');
    steps.append(...incident.recommended_actions.map((a) => make('li', a)));
    shown.replaceChildren(
      make('h2', incident.title),
      make('p', `${incident.severity}, ${incident.score} of 100 points. From ${time(incident.first_seen)} to ${time(incident.last_seen)} (UTC).`),
      make('h3', 'What happened, step by step'),
      table(['When (UTC)', 'What'], incident.timeline.map((t) => [time(t.timestamp), t.description])),
      make('h3', 'Why it has these points'),
      table(['Reason', 'Points'], points),
      make('h3', 'How attackers call it (MITRE ATT&CK)'),
      links,
      make('h3', 'What to do'),
      steps,
    );
  };

  fetch('../data/incidents.json')
    .then((answer) => answer.json())
    .then((incidents) => {
      const choice = make('select', '', { id: 'incident' });
      choice.append(...incidents.map((i, n) => make('option', `${i.severity}: ${i.title}`, { value: String(n) })));
      const shown = make('div', '', { 'aria-live': 'polite' });
      choice.addEventListener('change', () => show(incidents[Number(choice.value)], shown));
      place.replaceChildren(make('label', 'Incident', { for: 'incident' }), choice, shown);
      show(incidents[0], shown);
    })
    .catch(() => place.replaceChildren(make('p', 'The recording cannot be loaded. The reports on the page before show the same.')));
})();
