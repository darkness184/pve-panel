---
trigger: glob
globs: "web/**/*"
description: "Zero-build Vanilla ES Modules, Schema-Driven UI engine, and XSS safety rules."
---
# Frontend Rules (`web/`)

1. **Pure ES Modules:** Load `<script type="module" src="/js/main.js"></script>`. Import vendor modules from `/vendor/xterm/` and `/vendor/novnc/core/rfb.js`.
2. **DRY via Declarative Primitives:** Reuse `web/js/ui/schema-form.js`, `web/js/ui/data-table.js`, `web/js/ui/modal.js`, and `web/js/lib/pve-propstring.js` across all admin screens instead of repetitive manual DOM forms.
3. **XSS Safety:** Never inject untrusted VM names, notes, or task logs into `innerHTML`. Use `textContent`, DOM builders, or strict HTML escaping.
4. **Operator UX:** Preserve `:8006` muscle memory (Top Bar -> Resizable Resource Tree -> Context Tabs Workspace -> Collapsible Bottom Task Drawer). Always include `digest` on config updates and show `/pending` diffs clearly.
