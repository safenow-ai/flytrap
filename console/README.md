# Flytrap console

The security console served by `flytrap` at `/` on the admin listener. Vite, React 19, TypeScript
(strict), Tailwind v4, shadcn/ui (new-york, zinc), TanStack Query, React Router, Recharts. It
builds into `../web/console/dist`, which the Go binary embeds; that directory is committed so
`go build` works without Node.

```sh
npm install
npm run dev:mock    # no server needed: every API call is answered from fixtures (any token signs in, "bad" fails)
npm run dev         # proxies /api to a running admin listener (FLYTRAP_ADMIN, default http://127.0.0.1:7070)
npm run typecheck && npm run lint && npm test
npm run build       # writes ../web/console/dist (hashed assets + index.html)
```

## Layout

| Path | What |
|---|---|
| `src/api/types.ts` | The `/api/v1` shapes. Mirrors `docs/api.md`; when they disagree, this file is wrong. |
| `src/api/client.ts` | `fetch` wrapper: cookie session, `X-Flytrap-CSRF` on writes, `ApiError`, 401 → sign-in screen |
| `src/api/queries.ts`, `stream.ts` | TanStack Query hooks; the SSE live tail (`/api/v1/stream`) |
| `src/api/mock/` | Fixtures and an in-browser `fetch` stand-in for `dev:mock` and the tests. Never in the production bundle (`__MOCK__` is a build-time constant). |
| `src/pages/` | One file per page, each lazy-loaded |
| `src/components/` | Shell (rail + top bar), shared bits, event drawer, chart; `ui/` is shadcn/ui |
| `src/lib/format.ts` | Formatting, label wording, `cleanText` for attacker-controlled strings |
| `src/index.css` | Theme tokens copied from the SafeNow platform (`src/app/globals.css` in the monorepo) |

## Rules for this code

- Everything a visitor sent (paths, user agents, headers, `detail`, self-reports) is rendered as a
  text node, through `<Untrusted>` or `cleanText`, which also makes bidi overrides and other
  invisible characters visible. No `dangerouslySetInnerHTML`, no `innerHTML` writes, no `eval`:
  ESLint fails on them.
- No requests to other origins at runtime: fonts are bundled (`@fontsource-variable/*`).
- Colour only for meaning (severity, verdict, status). Copy is plain and direct.
