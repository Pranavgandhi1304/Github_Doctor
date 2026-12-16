# Code Doctor Frontend

Next.js (App Router, TypeScript, Tailwind CSS) UI for Code Doctor featuring the **Sakura** dark and light themes, canvas cherry-blossom particle layer, dynamic button-click accent palette, and all student learning & security reporting workflows.

## Screens
- `/` — Landing & GitHub Sign-In (`read:user` minimum permissions)
- `/auth/callback` — GitHub OAuth callback handler
- `/scan` — Paste GitHub repo URL or pick repos by username + live progress tracker
- `/scans/[id]` — Interactive Report, Severity Filters, Learning Mode (Hint -> Reveal Fix -> Paste & Re-check), Proof of Bug, Leaked Key Guide, and "Not a bug" feedback
- `/history` — Saved & cached scan history
- `/health` — Profile Health Report (sequentially scan up to 5 owned repositories + repeated mistakes & progress over time)

## Running Tests & Build
```bash
npm install
npm test
npm run build
```
