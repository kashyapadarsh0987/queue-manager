# Queue Manager
**Live demo:** https://queue-manager-ne9l.onrender.com

A simple full-stack queue management app.

**Stack:** Node.js · Express · SQLite (better-sqlite3) · JWT auth · Vanilla JS + Chart.js

## Run
```bash
npm install
npm start          # http://localhost:3000
```
Optional env vars: `PORT`, `JWT_SECRET`, `DB_FILE`.
Click **Create an account** on first launch, then log in as a manager.

## Features
| # | Requirement | Where |
|---|-------------|-------|
| 1 | Manager login, create queues | `/api/register`, `/api/login`, `POST /api/queues` |
| 2 | Queue has a name | `queues.name` |
| 3 | Add person -> token created | `POST /api/queues/:id/tokens` (per-queue token number) |
| 4 | List waiting tokens | `GET /api/queues/:id/tokens` |
| 5 | Move up / down | `POST /api/tokens/:id/move` `{direction}` |
| 6 | Serve top token (one click) | `POST /api/queues/:id/serve-next`, then `/complete` |
| 7 | Cancel token | `POST /api/tokens/:id/cancel` |
| 8 | Analytics dashboard | `GET /api/queues/:id/analytics` |

## Design notes
- Each token has a `position`; moving swaps positions with the adjacent waiting token inside a transaction.
- Wait time = `started_at - created_at`; service time = `ended_at - started_at`.
- Queue length trend comes from a `queue_events` snapshot taken on every add / serve / cancel.
- Every query is scoped to the logged-in manager, so one manager cannot touch another's queues.
- Passwords are hashed with bcrypt; all user text is HTML-escaped on render.

## Project layout
```
server.js        API + DB schema
public/index.html  UI (login, queues, dashboard)
```