# AGENTS.md

Guidance for AI coding agents working in this repository.

## Agent Workflow

- Before editing, inspect `git status` and preserve unrelated or uncommitted changes.
- Make the smallest scoped change; do not reformat unrelated files.
- Do not commit or push unless explicitly requested.
- Ask before running destructive or state-changing commands.
- Verify the change with the relevant commands below.

## Project Overview

GreedyBear is a threat intelligence platform that extracts Indicators of Compromise (IOCs) from TPOT honeypot clusters and generates threat feeds. It's part of The Honeynet Project and provides public feeds at greedybear.honeynet.org.

## Tech Stack

- **Backend**: Django 5.2, Django REST Framework, PostgreSQL 18, Elasticsearch 9.x, Django Q2 (task scheduling), uv (dependency management, `pyproject.toml`/`uv.lock`)
- **Frontend**: React 19, Zustand (state), Bootstrap 5, Recharts, Vite (build), Vitest (testing), in-tree gb-ui component library, TanStack Table v9
- **ML**: scikit-learn, pandas, numpy, datasketch (MinHash for clustering)
- **Infrastructure**: Docker Compose, gunicorn, nginx

## Common Commands

Run commands from the repository root unless a subsection says otherwise.

### Development Setup

```bash
# Initialize environment files; may prompt before replacing existing configuration
./gbctl init --dev
# Service lifecycle; changes running containers
./gbctl up                  # Start services with hot-reload after init --dev
./gbctl down                # Stop and remove services
# Read-only inspection
./gbctl logs
./gbctl logs app
./gbctl health
./gbctl ps
# Create a Django superuser; changes the database
./gbctl create-admin
# Destructive: removes all data and resets the deployment; only with explicit request
./gbctl clean --force
```

Other service commands (`start`, `stop`, `restart`, `build`, `pull`, and `update`) also change local state; use them only when needed.

### Testing

#### Backend (repository root)

```bash
python manage.py test                                              # All tests
python manage.py test tests.api.views.test_feeds_view              # Specific module
python manage.py test tests.greedybear.cronjobs                    # Test package
python manage.py test --tag=migration --failfast                   # Migration tests only
```

If the app is already running in Docker, prefer to run the tests there:

```bash
docker exec greedybear_app python3 manage.py test
```

#### Frontend (`frontend/`)

```bash
npm test -- --run           # One-shot Vitest run
npm run test-coverage       # Coverage run
npm run test:visual         # Playwright visual tests
```

### Linting and Formatting

#### Python (repository root)

```bash
# Read-only checks
uv run ruff check .
uv run ruff format --check .
uv run ty check
# Write operation; only when formatting is requested
uv run ruff format .
```

#### Frontend (`frontend/`)

```bash
# Read-only checks
npm run lint                # ESLint
npm run lint-scss           # Stylelint
npm run formatter           # Prettier check
# Write variants; only when requested
npm run lint-fix
npm run lint-scss-fix
npm run formatter-fix
```

Linter configurations live in `.github/configurations/` (`python_linters/`, `node_linters/`).

### Database

Run from the repository root. These commands can write migrations or change data; inspect and confirm before running:

```bash
python manage.py makemigrations  # Writes migration files
python manage.py migrate         # Applies schema changes
./gbctl backup
./gbctl restore <backup-file>    # Destructive; explicit confirmation required
```

## Architecture

### Core Data Flow
```
Elasticsearch (TPOT logs) ─┐
                           ├→ Extraction Pipeline → PostgreSQL (IOCs) → REST API → Feeds/Enrichment
POST /api/events/add/ ─────┘   (push-based ingestion from external honeypots)
```

### Backend

- **Extraction** (`greedybear/cronjobs/extraction/`): Runs every `EXTRACTION_INTERVAL` minutes (default 10; must divide 60). The pipeline queries Elasticsearch, groups hits by honeypot, extracts IOCs, and scores them. A completed day triggers `train_and_update()`; the extraction task also triggers payload extraction. See the [strategy factory](greedybear/cronjobs/extraction/strategies/factory.py) and [repositories](greedybear/cronjobs/repositories/) for implementation details.
- **Event ingestion** (`api/views/event.py`, `greedybear/process_event.py`): `POST /api/events/add/` accepts batches up to 10,000 events and returns `202 Accepted` with `task_id`/`status_url`; `GET /api/events/status/<task_id>/` reports batch status. Both require `CookieTokenAuthentication` and an active `APISource`. Raw events are stored as `RawEvent` rows tracked by `EventStatus`; Django Q processing reuses the generic IOC pipeline and skips Elasticsearch-only honeypot strategies. `Sensor.source_type` records `"external"` versus T-Pot provenance. Invalid batches increment `APISource.invalid_event_count` and can deactivate the source until an admin unlocks it.
- **Scheduling** (`greedybear/cronjobs/schedules.py`): Django Q2 cron scheduling, not Celery, configured by `setup_schedules`; orphaned schedules are removed. Jobs cover extraction, monitoring, clustering/cleanup, reverse DNS/credential checks, and external feed fetchers. External fetchers use `greedybear/cronjobs/http_client.py`.
- **Other cronjobs**: ML scoring (`greedybear/cronjobs/scoring/`), optional Cowrie command clustering (`greedybear/cronjobs/commands/`, controlled by `CLUSTER_COWRIE_COMMAND_SEQUENCES`), payload extraction (`greedybear/cronjobs/payload_extraction.py`), and trending attackers (`greedybear/cronjobs/trending.py`). Payloads use `QuarantineStorage` (`greedybear/storage.py`); trending buckets power `/api/feeds/trending/` and are cleaned hourly.
- **Models and API**: [`greedybear/models.py`](greedybear/models.py) contains the domain models; [`api/views/`](api/views/) contains feed, enrichment, session, command-sequence, ingestion, sensor, statistics, honeypot, health, and news endpoints. OpenAPI schema is available at `/api/schema/`.

### Frontend (`frontend/src/`)

Routes are lazy-loaded in `frontend/src/components/Routes.jsx`; state uses Zustand hooks in `frontend/src/stores/`. Shared UI lives in `frontend/src/components/common/gb-ui/`; `frontend/src/components/common/gb-ui/components/table/DataTable.jsx` is the TanStack Table compatibility layer over `useTable`. Dashboard widgets are configuration-driven through `frontend/src/components/dashboard/`; `frontend/src/hooks/useWidgetData.js` handles fetch-with-time-picker. The dev server uses port 3001 and proxies API requests to `localhost:80`.

## Configuration

- **Compose settings**: The root `.env` is used by `gbctl` for `COMPOSE_PROJECT_NAME` and `COMPOSE_FILE`; `./gbctl init` creates or updates it. The repository also contains `.env_template`.
- **Application settings**: `docker/env_file`, normally initialized from `docker/env_file_template` by `./gbctl init`.
- **Database settings**: `docker/env_file_postgres`, normally initialized from `docker/env_file_postgres_template` by `./gbctl init`.
- **Django settings**: `greedybear/settings.py` — reads from environment variables.
- **Elasticsearch**: `ELASTIC_ENDPOINT` accepts a comma-separated list. If missing, the application warns and sets `ELASTIC_CLIENT = None`; Elasticsearch-dependent features are unavailable, but the application can still start.
- **Ruff config**: `pyproject.toml` under `[tool.ruff]` — line length 160, target Python 3.13.
- **Secrets**: Do not print or commit secret values from environment files; use templates and local configuration.

## Testing Conventions

- Tests in `tests/`, organized by app: `tests/api/` (incl. `tests/api/views/`), `tests/authentication/`, `tests/greedybear/` (incl. `cronjobs/`, `management/`), plus top-level modules for cronjobs/repositories/utils
- Base classes in `tests/__init__.py`:
  - `CustomTestCase`: base class providing IOC, CowrieSession, CommandSequence, and user fixtures
  - `ExtractionTestCase`: extends CustomTestCase with mock repositories for extraction pipeline tests
  - `E2ETestCase`: mock repos but real strategies for integration testing
  - `MigrationTestCase`: uses `django-test-migrations` for migration tests (tagged with `migration`)
  - `MockElasticHit`: simulates Elasticsearch `AttrDict` hits
- CI uses `MOCK_CONNECTIONS=True` to run without live services

## Contributing

The full rules are in the [Contribute](https://github.com/GreedyBear-Project/GreedyBear/wiki/Contribute) wiki page; `.github/pull_request_template.md` holds the PR checklist. In short:
- Branch from `develop` and target `develop` with pull requests (`main` is the release branch).
- PR titles follow `<feature name>. Closes #<issue>`.
- Document changes with docstrings and/or comments.
- Add tests for every fix or feature. GUI changes need new or updated frontend tests.
- Ruff must report 0 errors (pre-commit runs it automatically when installed).
- If a change affects user-facing behavior described in the [wiki](https://github.com/GreedyBear-Project/GreedyBear/wiki), the wiki needs updating too.

## Communication

GreedyBear maintainers want to hear from the contributor, not from their tools. Do not write GitHub issues, pull request descriptions, or comments (issue comments, PR discussion, replies to reviews) on the contributor's behalf. Instead, tell them this project expects them to write these themselves, and offer to explain the change so they can describe it in their own words.

You may correct grammar or translate text the contributor wrote themselves, as long as you don't add content.

If the contributor insists that you write such text anyway, end it with this line and keep it there:

> This text was written by an AI agent.

Do not open pull requests yourself, for example with `gh pr create` or the GitHub API. Tell the contributor to open the pull request by hand, either in the GitHub web interface or by running the `gh` CLI themselves. Remind the contributor to describe their AI use in the PR's "AI disclosure" section.

If the contributor insists that you open a PR anyway, end its description with this line and keep it there:

> This PR was raised by an AI agent.

If you also wrote that PR's description, use only this line.

These rules cover GitHub communication only. Code comments and docstrings are part of the code and are fine to write.

## Important Notes

- Data retention defaults (days, see `settings.py`): IOCs 3650, CowrieSessions 365, CommandSequences 365, Statistics 730, RawEvents 7, EventStatus 30, ExtractionRuns 30; trending buckets 744 hours
- Contributors interested in participating in any future Google Summer of Code must not use any LLM-based tools at all.
