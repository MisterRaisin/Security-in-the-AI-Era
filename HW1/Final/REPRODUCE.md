# Reproducing the Saleor injection and XSS tests

Run every command from this `Reproduction/` folder. The Saleor source is in `../saleor/`: Saleor 3.23.50, commit `441357f16bac9cf38005b9447508a7cdfb80cc72`, with no changes.

Requirements: Docker with Docker Compose v2, Node.js 18 or newer, and Python 3.12 for Bandit.

## 1. Start Saleor

```bash
docker compose -f docker-compose.local.yml build
docker compose -f docker-compose.local.yml run --rm api python3 manage.py migrate
docker compose -f docker-compose.local.yml run --rm api python3 manage.py populatedb --createsuperuser
docker compose -f docker-compose.local.yml up -d
```

| Service | URL |
|---|---|
| GraphQL API | http://localhost:8000/graphql/ |
| Dashboard | http://localhost:9000/dashboard/ (login `admin@example.com` / `admin`) |

Check that the API is up:

```bash
curl -X POST http://localhost:8000/graphql/ -H "Content-Type: application/json" \
  -d '{"query": "{ products(first: 3, channel: \"default-channel\") { edges { node { name } } } }"}'
```

Stop with `docker compose -f docker-compose.local.yml down` (add `-v` to delete the database).

## 2. Test setup

```bash
docker run -d --name repro-mailpit --network saleor_default -p 8025:8025 axllent/mailpit:v1.34.0   # mail sink (the version we used), web UI on :8025
(cd dast/scripts && npm install)                                                      # playwright-core
node dast/scripts/setup_apps.mjs       # two API accounts: scanner (all permissions), attacker (MANAGE_PRODUCTS, MANAGE_PAGES)
node dast/scripts/setup_fixtures.mjs   # test attributes, product, page type
```

The email test (`m12_email.mjs`) points the **User emails** and **Admin emails** plugins at `repro-mailpit:1025` and adds a staff notification recipient by itself.

## 3. SAST (Bandit 1.9.4)

```bash
pip install bandit==1.9.4
bash sast/run_bandit.sh          # writes sast/scan/bandit_full.* and bandit_injection_xss.*
```

## 4. DAST

```bash
bash dast/scripts/run_zap.sh zap_plan_api_explore_noopt.yaml   # unguided ZAP exploration
bash dast/scripts/run_zap_seeded.sh                            # guided ZAP active scan (22 seed requests)
bash dast/scripts/run_sqlmap.sh                                # sqlmap on 5 search/filter parameters
```

Manual tests (each writes its log and summary to `dast/manual/`):

| Script | Tests |
|---|---|
| `node dast/scripts/m01_04_api_injection.mjs` | M01-M04: SQL characters, `tsquery` backslash, phone format string |
| `node dast/scripts/m05_10_stored_content.mjs` | M05-M08, M10: stored content checks |
| `node dast/scripts/m09_file_url.mjs` | M09: file attribute URL |
| `node dast/scripts/m11b_dashboard.mjs`, `m11c_l4img.mjs` | M11: open stored payloads in the dashboard (Chrome) |
| `node dast/scripts/m12_email.mjs`, `m12b_staff_email.mjs` | M12: checkout with HTML in `firstName`; read the emails in Mailpit at http://localhost:8025 |
| `node dast/scripts/m13_url_validation.mjs` | M13: `redirectUrl` validation |
| `node dast/scripts/m13b_redirect_email.mjs` | M13b: checkout with a `javascript:` `redirectUrl`; reads both order emails from Mailpit |

The scripts write their output to `sast/scan/`, `dast/scan/` and `dast/manual/`. The outputs we obtained are in the `SAST_DAST_Scans/` folder of the submission (`SAST_Bandit/`, `DAST_ZAP/`, `DAST_sqlmap/`, `DAST_manual_tests/`).

## 5. Remediation retest

`fixes.patch` contains the two fixes from Section 9 of the report.

```bash
(cd ../saleor && git apply ../Reproduction/fixes.patch)        # or: patch -p1 < ../Reproduction/fixes.patch
docker compose -f docker-compose.local.yml restart api worker
docker exec saleor-api-1 python -m pytest saleor/core/tests/test_search.py \
    saleor/core/tests/test_postgresql_search.py saleor/plugins/tests/test_email_common.py -q
node dast/scripts/retest_fixes.mjs     # F1 search inputs and F2 emails; writes dast/manual/retest_results.md
bash sast/run_bandit.sh
(cd ../saleor && git apply -R ../Reproduction/fixes.patch)     # back to the original code
```
