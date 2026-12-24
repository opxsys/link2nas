# Link2NAS - Claude Project Instructions

## Project context

Link2NAS is a self-hosted Flask application for creating download jobs from magnet links, torrent files, direct links, and Prowlarr/qBittorrent-compatible submissions.

The web interface is the React application in `frontend-next/` (React, Vite, TypeScript, Tailwind CSS, shadcn/ui). It is the only interface: Flask serves its build from `/`, and old `/next` URLs redirect there with a 301. There is no legacy UI any more.

See `docs/RELEASE_NOTES.md` for the current version.

## Do not do

- Do not rename existing API endpoints or change the shape of their responses: scripts and external clients rely on them.
- Do not modify provider/destination/job business logic unless explicitly requested.
- Do not introduce Next.js.
- Do not add heavy dependencies unless justified.
- Do not log or expose secrets.
- Do not touch production secrets or real `.env` values.
- Do not test against a running instance (port 5000): use the throwaway runners in `scripts/`.

## UI references

`docs/ui-next/design-spec.md` and the images in `docs/ui-next/mockups/` are historical design documents. Keep their general feel; they are not pixel-perfect requirements.

## UI style

The UI should feel like a clean self-hosted admin product:
- Portainer / Proxmox / Grafana inspired
- sober
- readable
- not flashy
- light theme by default, with dark mode and high contrast
- colorblind-friendly: clear status badges with icons and text, not color only
- collapsible sidebar, desktop-first and responsive enough for mobile

## Development rules

Work in small steps.

Before important modifications:
- explain the plan;
- list files likely to be changed;
- avoid broad refactors.

After each step, explain:
- files changed;
- commands to run;
- how to test;
- risks.

## Code size and file structure rules

Avoid large files.

Preferred limits:
- React page files should stay under ~250 lines when possible.
- Shared components should stay focused and small.
- If a page grows, split it into subcomponents.
- If logic grows, extract hooks or helper modules.
- If API calls grow, create dedicated files under `src/api/`.
- If status/theme/mapping logic grows, extract it under `src/lib/`.

Do not create monolithic files such as:
- one huge `App.tsx`;
- one huge `JobsPage.tsx`;
- one huge `SettingsPage.tsx`;
- one huge `api.ts`;
- one huge `components.tsx`.

Preferred structure:
- `src/pages/<PageName>/index.tsx`
- `src/pages/<PageName>/<SubComponent>.tsx`
- `src/pages/<PageName>/<pageName>.types.ts`
- `src/pages/<PageName>/<pageName>.utils.ts`
- `src/api/<domain>.ts`
- `src/components/common/*`
- `src/components/layout/*`
- `src/components/status/*`

When implementing a complex page, first create a small page container, then move sections into dedicated components.

Before adding more than ~250 lines to a file, stop and split it.
