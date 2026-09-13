# KeyBank

Cortex XSIAM content for KeyBank.

## XSIAM dashboards

| Dashboard | Built from | Widgets |
|---|---|---|
| `EntraServiceAccounts` | [`reports/entra_service_accounts.yaml`](../../reports/entra_service_accounts.yaml) | 8 |

Dashboards here are **generated, not hand-edited**. The queries live in the
report definition under `reports/`, which is also what `run_report.py` renders to
HTML — one source of truth, so the console dashboard and the report cannot drift
apart. To change a dashboard, edit the YAML and rebuild:

```bash
python scripts/build_xsiam_dashboard.py reports/entra_service_accounts.yaml --force
make validate
demisto-sdk upload -i Packs/KeyBank
```

Editing the JSON directly works right up until someone regenerates it.

## Scripts

| Script | Runs on | What it does |
|---|---|---|
| [`GetParentCaseContext`](Scripts/GetParentCaseContext/README.md) | an issue | Copies context from the issue's parent case into the issue's own context. |
| [`PushToDev`](Scripts/PushToDev/README.md) | an issue or a case | Replicates it onto the Dev tenant through a Core REST API instance. Scope is argument-driven: issues, cases, their context, their war room. |

`PushToDev` is not the XSOAR export ported across. XSIAM has no "create issue"
route — an issue is an alert — so a Dev copy is a replica with a new id, and the
script makes you choose which fidelity to give up. Run it with `probe=true` once
against a newly configured instance before trusting any of its routes.

## Deploying

There is no content API on `public_api` — the routes for dashboards, modeling
rules, parsing rules and packs all answer with the gateway's waitress 500.
Content reaches the tenant through the console or `demisto-sdk upload`.
