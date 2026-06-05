# Spunk

Scaffold for a Splunk-powered self-healing agent. The current MVP path is:

```text
Splunk alert -> FastAPI webhook -> Splunk SID results or evidence search
  -> GitHub context -> Splunk AI Toolkit ai command -> guarded validation SPL
  -> guarded GitHub patch PR -> Splunk writeback
```

The source-control layer supports a placeholder mode and a GitHub-backed mode.
When GitHub is enabled, the workflow uses the failing file path from Splunk
fields such as `file_path`, `path`, `source_file`, `config_file`, or
`failing_file`, fetches that file and recent commits from GitHub, asks Splunk
AI Toolkit for a structured remediation response, creates a branch, pushes a
safe patch when one passes guardrails, and opens a PR. If a safe patch cannot
be created, it opens an investigation PR instead.

When the Splunk webhook includes `sid`, the workflow first loads the exact saved
search job results through Splunk instead of rebuilding evidence from a broad
search. If that job is unavailable, the workflow falls back to a scoped evidence
search.

## Splunk Prerequisites

- Splunk Enterprise or Splunk Cloud reachable through the Splunk management API.
- `splunk-sdk` credentials with permission to run the target searches.
- Splunk AI Toolkit installed and configured with an LLM connection.
- The AI Toolkit `ai` command enabled for the user that runs this agent.
- A Splunk saved search or detector configured to send a webhook to this app.

Splunk documents the AI Toolkit `ai` command as an SPL command that sends search
pipeline data to the configured LLM and returns the response into the search
pipeline:

https://help.splunk.com/en/splunk-enterprise/apply-machine-learning/use-ai-toolkit/5.7.0/ai-toolkit-commands-macros-and-visualizations/about-the-ai-command

## GitHub Prerequisites

The GitHub integration is used for the Incident-to-PR part of the project. For
a fine-grained token, grant the target repository:

- Contents: Read and write
- Pull requests: Read and write
- Metadata: Read

Set `GITHUB_PULL_REQUEST_DRAFT=true` if you want all generated PRs to require
manual review before merge.

## Configuration

Create a `.env` file or export these values:

```bash
SPLUNK_HOST=localhost
SPLUNK_PORT=8089
SPLUNK_SCHEME=https
SPLUNK_TOKEN=...
# or use SPLUNK_USERNAME and SPLUNK_PASSWORD

SPLUNK_DEFAULT_INDEX=main
SPLUNK_DEFAULT_EARLIEST_TIME=-30m
SPLUNK_DEFAULT_LATEST_TIME=now
SPLUNK_WRITEBACK_INDEX=main
SPLUNK_WRITEBACK_SOURCE=spunk:self_healing
SPLUNK_WRITEBACK_SOURCETYPE=_json

# Optional. Omit these if the AI Toolkit has a default provider/model.
SPLUNK_AI_PROVIDER=OpenAI
SPLUNK_AI_MODEL=gpt-4o-mini

# Optional. Keep placeholder mode unless you want real GitHub PRs.
SOURCE_CONTROL_PROVIDER=github
GITHUB_REPOSITORY=owner/repo
# SOURCE_CONTROL_REPOSITORY=owner/repo is accepted as a compatibility alias.
GITHUB_TOKEN=...
GITHUB_DEFAULT_BRANCH=main
GITHUB_BRANCH_PREFIX=self-healing
GITHUB_INVESTIGATION_DIR=.self-healing
GITHUB_RECENT_COMMIT_COUNT=5
GITHUB_MAX_FILE_BYTES=200000
GITHUB_PULL_REQUEST_DRAFT=true

# Optional remediation guardrails.
REMEDIATION_ENABLE_PATCH_PR=true
REMEDIATION_MIN_CONFIDENCE=0.7
REMEDIATION_MAX_PATCH_BYTES=200000
REMEDIATION_SOURCE_CONTEXT_MAX_CHARS=12000
REMEDIATION_ALLOW_FULL_FILE_REWRITE=false
REMEDIATION_ALLOWED_FILE_EXTENSIONS=.cfg,.ini,.json,.md,.py,.toml,.txt,.yaml,.yml
# Optional comma-separated repository-relative prefixes. Empty means any path.
REMEDIATION_ALLOWED_PATH_PREFIXES=src,config
REMEDIATION_PATCH_COMMIT_MESSAGE=Apply self-healing remediation

# Optional. If set, requests to the FastAPI webhook must include this value in
# the X-Webhook-Secret header.
API_WEBHOOK_SECRET=...
```

Pydantic validates the environment-backed settings as they are initialized.
Splunk credentials are required for every run. GitHub credentials are optional
in placeholder mode, but are required when `SOURCE_CONTROL_PROVIDER=github`.

## Remediation Guardrails

The workflow only creates a direct patch when all of these are true:

- Splunk evidence or AI output identifies a repository-relative target file.
- GitHub file content is available and not truncated.
- AI Toolkit returns structured JSON with `confidence >= REMEDIATION_MIN_CONFIDENCE`.
- AI Toolkit returns `recommended_patch.strategy="replace_text"`.
- The patch `find` value matches exactly once in the target file.
- The target path matches `REMEDIATION_ALLOWED_PATH_PREFIXES`, if configured.
- The file extension is in `REMEDIATION_ALLOWED_FILE_EXTENSIONS`.

Otherwise, the GitHub client opens an investigation PR with the Splunk evidence,
AI analysis, safety notes, validation SPL, and recent source-control context.

The AI validation SPL is executed only when it passes a read-only command check.
The prompt contract asks the AI Toolkit to return validation SPL that emits rows
only when incident symptoms still persist. That makes validation status
interpretable: zero rows is `passed`; one or more rows is `failed`; disallowed
SPL is `blocked`; Splunk execution errors are `error`.

## Try The Scaffold

Run a tiny AI Toolkit smoke test:

```bash
uv run python main.py ai-smoke
```

Run the incident-to-change workflow from manual context:

```bash
uv run python main.py investigate --service checkout-api --file-path src/app.py --index main
```

Run the workflow from a Splunk alert webhook payload saved to disk:

```bash
uv run python main.py webhook --payload payload.json
```

With `SOURCE_CONTROL_PROVIDER=github`, that command is also the live end-to-end
smoke path for the configured Splunk and GitHub environment. Use a test
repository or `GITHUB_PULL_REQUEST_DRAFT=true` for demo runs because a successful
smoke can open a real PR.

Run the FastAPI webhook receiver:

```bash
uv run uvicorn server:app --reload
```

The current API has one workflow endpoint:

```text
POST /webhooks/splunk
```

The endpoint accepts the Splunk alert webhook JSON payload, runs the incident
workflow, writes the investigation result back into Splunk as JSON, and returns
the workflow result to the caller.

The Splunk writeback event includes top-level fields for `change_request_url`,
`change_request_status`, `confidence`, `validation_spl`, `validation_status`,
`validation_result_count`, `validation_error`, and `safety_notes`, plus the full
workflow result. If writeback fails after the workflow completes, the endpoint
still returns `status=processed` with `writeback=failed` to avoid retrying a
webhook that already opened a GitHub PR.

GitHub PR creation is idempotent for repeated webhook deliveries with the same
Splunk incident identity and stable fields. The workflow derives a stable
correlation ID, uses it in the branch name, and returns an existing open PR
instead of opening duplicates.

## Module Map

- `core/tools/splunk_client.py`: Splunk SDK connection and JSON search results.
- `core/tools/splunk_ai_toolkit.py`: builds searches that use `| ai prompt=...`.
- `core/tools/source_control/`: source-control protocol plus placeholder and GitHub clients.
- `core/remediation.py`: AI response parsing and guarded patch generation.
- `core/workflows/incident_to_change.py`: Splunk incident to proposed change flow.
- `config.py`: all environment-backed settings.

## License

MIT
