// SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
// Copyright (c) 2026 Utsha Basak
// The theme lays wide tables into boxes that scroll. This makes the boxes reachable with the keyboard.
(() => {
  const reach = () => {
    for (const box of document.querySelectorAll('.md-typeset__scrollwrap:not([tabindex])')) {
      box.setAttribute('tabindex', '0');
      box.setAttribute('role', 'region');
      box.setAttribute('aria-label', 'Table');
    }
  };
  new MutationObserver(reach).observe(document.body, { childList: true, subtree: true });
  reach();
})();
