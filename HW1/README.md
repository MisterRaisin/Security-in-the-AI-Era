# HW1: Security analysis of Saleor

The application under test is [Saleor](https://github.com/saleor/saleor). It is included as a git submodule in `saleor/`, pinned to commit `441357f16bac9cf38005b9447508a7cdfb80cc72` (tag `3.23.50`). The local stack is defined in `HW1/docker-compose.local.yml`, outside the submodule.

All paths in this README are relative to the `HW1/` folder.

## Why a submodule, and why the dashboard is not one

- **`saleor/` is required.** Docker builds the `api` and `worker` images from `saleor/Dockerfile` and mounts `./saleor` as the running code. The reports cite file and line numbers in it, and `Phase2/_build/build_prompts.sh` copies source from it into the prompts. The backend is built from source at the pinned commit (`saleor/Dockerfile`) so it matches the reviewed code exactly and the mounted `./saleor` tree.
- **The dashboard is not a submodule.** It is a separate React app that only calls the API, and it is used only as the browser renderer for confirming stored XSS. Its code is not analyzed, so Compose pulls the pinned image `ghcr.io/saleor/saleor-dashboard:3.23.46`.

## Clone

Clone the repository together with the submodule:

```bash
git clone --recurse-submodules https://github.com/MisterRaisin/Security-in-the-AI-Era.git
cd Security-in-the-AI-Era/HW1
```

If you already cloned without submodules:

```bash
git submodule update --init
```

Check that `saleor/` is at the pinned commit:

```bash
git submodule status   # 441357f16bac9cf38005b9447508a7cdfb80cc72 HW1/saleor (3.23.50)
```

## Run locally

Requirements: Docker with Docker Compose v2. Run every command from the `HW1/` folder.

The stack has five services: `api` (Saleor GraphQL), `worker` (Celery), `db` (Postgres 15), `redis` (Redis 7) and `dashboard` (`ghcr.io/saleor/saleor-dashboard:3.23.46`). They start and stop together.

### First run

```bash
# 1. Build the API and worker images from ./saleor
docker compose -f docker-compose.local.yml build

# 2. Create the database schema
docker compose -f docker-compose.local.yml run --rm api python3 manage.py migrate

# 3. Load sample data and create the admin user (admin@example.com / admin)
docker compose -f docker-compose.local.yml run --rm api python3 manage.py populatedb --createsuperuser

# 4. Start everything
docker compose -f docker-compose.local.yml up -d
```

### Endpoints

| Service | URL |
|---|---|
| GraphQL API | http://localhost:8000/graphql/ |
| Dashboard | http://localhost:9000/dashboard/ (log in with `admin@example.com` / `admin`) |

Check that the API is up:

```bash
curl -X POST http://localhost:8000/graphql/ \
  -H "Content-Type: application/json" \
  -d '{"query": "{ products(first: 3, channel: \"default-channel\") { edges { node { id name } } } }"}'
```

### Start and stop

```bash
docker compose -f docker-compose.local.yml up -d   # start all services
docker compose -f docker-compose.local.yml down    # stop all services, keep the data
docker compose -f docker-compose.local.yml down -v # stop and delete the database
```

The database is stored in the Docker volume `saleor_saleor-db`. The compose project name is fixed to `saleor`, so the same volume is reused across runs. Uploaded and generated media is stored in `saleor/media/`, which Saleor's `.gitignore` excludes.

## Layout

| Path | Contents |
|---|---|
| `Assignment1.pdf` | The assignment |
| `Application_Selection.md` | Choice of application and attacker models (`.html` version alongside) |
| `Application_Selection_original.md` | Snapshot of the original proposal, before TA feedback |
| `Phase1/` … `Phase5/` | Report and evidence for each phase |
| `saleor/` | Saleor submodule (application under test) |
| `docker-compose.local.yml` | Local stack: API, worker, Postgres, Redis, dashboard |
