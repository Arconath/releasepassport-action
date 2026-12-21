# ReleasePassport Vision QA Action

Run deterministic AI browser tests on every deploy in fresh isolated Chromium viewports (desktop 1440x900, tablet 768x1024, mobile 393x852) and post commit-scoped check results back to GitHub.

**No silent test rewrites:** AI adapts to layout changes while navigating, but deterministic code grades every locked assertion. A broken price, missing checkout button or console error always fails.

## Quick start (OIDC, no static API secret)

Generate a pinned workflow from your ReleasePassport project's **CI setup** tab, or configure a workflow triggered after deployment:

```yaml
name: ReleasePassport QA
on:
  workflow_run:
    workflows: ["Deploy Preview"]
    types: [completed]

jobs:
  qa:
    if: ${{ github.event.workflow_run.conclusion == 'success' }}
    runs-on: ubuntu-latest
    permissions:
      contents: read
      id-token: write
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.workflow_run.head_sha }}
          persist-credentials: false
      - uses: Arconath/releasepassport-action@<pinned-commit-sha>
        id: qa
        with:
          project-id: ${{ vars.RELEASEPASSPORT_PROJECT_ID }}
          deployment-sha: ${{ github.event.workflow_run.head_sha }}
```

## Inputs

| Input | Required | Description |
| --- | --- | --- |
| `project-id` | Yes | ReleasePassport project UUID. |
| `deployment-id` | One of ID/SHA | Successful GitHub deployment ID. |
| `deployment-sha` | One of ID/SHA | Upstream deployment commit SHA. |
| `preview-url` | No | Optional public HTTPS URL to cross-check against the deployment origin. |
| `mission-ids` | No | Comma-separated approved test UUIDs (max 10 missions, up to 30 viewport runs). Defaults to all active tests. |
| `auth-setup-script` | No | Optional committed `.mjs` Playwright login helper exporting `default async function({ page, baseURL })`. |
| `auth-env` | No | Explicit `RP_TEST_*` env var names passed to `auth-setup-script`. |
| `wait-timeout-seconds` | No | Wait timeout from `1` to `900` seconds (default `900`). |

## Outputs

| Output | Description |
| --- | --- |
| `status` | `passed`, `failed`, `inconclusive`, or `error` (always populated, even when the job fails). |
| `run-ids` | Comma-separated admitted QA run IDs. |

## Security model

- Exchanges the GitHub job OIDC JWT for a short-lived deployment-scoped session (no stored API key).
- Supports up to 10 approved missions across desktop, tablet and mobile (up to 30 admitted runs per dispatch).
- Fails closed on failed, inconclusive, cancelled, timed-out or provider-error runs.
- Learn more at [releasepassport.com/docs](https://releasepassport.com/docs).
