from __future__ import annotations

import base64
from datetime import datetime, timezone
import json
from typing import Any
from urllib.error import HTTPError
from urllib.parse import quote, urlencode
from urllib.request import Request, urlopen

from config import GitHubSettings, settings
from core.models import (
    RemediationProposal,
    SourceChangeRequest,
    SourceFileChange,
    SourceFileContext,
)
from utils import (
    normalize_github_repository,
    normalize_repository_file_path,
    slugify_branch_component,
    truncate_text,
)


class GitHubApiError(RuntimeError):
    def __init__(
        self,
        *,
        status_code: int,
        message: str,
        response_body: str | None = None,
    ) -> None:
        super().__init__(f"GitHub API request failed ({status_code}): {message}")
        self.status_code = status_code
        self.message = message
        self.response_body = response_body


class GitHubSourceControlClient:
    def __init__(self, github_settings: GitHubSettings | None = None) -> None:
        self.settings = github_settings or settings.github
        self.repository = self._normalize_repository()
        self.api_base_url = self.settings.api_base_url.rstrip("/")
        self._base_branch: str | None = None

    def get_file_context(self, file_path: str | None) -> SourceFileContext | None:
        normalized_path = normalize_repository_file_path(file_path)
        if normalized_path is None:
            return None

        branch = self.resolve_base_branch()
        try:
            response = self._request(
                "GET",
                f"/repos/{self.repository}/contents/{quote(normalized_path, safe='/')}",
                query={"ref": branch},
            )
        except GitHubApiError as exc:
            if exc.status_code == 404:
                return SourceFileContext(
                    path=normalized_path,
                    branch=branch,
                    status="not_found",
                    error=str(exc),
                )
            raise

        if not isinstance(response, dict) or response.get("type") != "file":
            return SourceFileContext(
                path=normalized_path,
                branch=branch,
                status="not_file",
                error="GitHub returned a directory or unsupported content object.",
            )

        size = int(response.get("size") or 0)
        content = None
        truncated = size > self.settings.max_file_bytes
        encoded_content = response.get("content")

        if not truncated and isinstance(encoded_content, str):
            normalized_content = encoded_content.replace("\n", "")
            content = base64.b64decode(normalized_content).decode(
                "utf-8",
                errors="replace",
            )

        return SourceFileContext(
            path=normalized_path,
            branch=branch,
            sha=response.get("sha"),
            url=response.get("html_url"),
            size=size,
            content=content,
            truncated=truncated,
        )

    def get_recent_changes(
        self,
        service: str | None,
        *,
        file_path: str | None = None,
    ) -> list[dict[str, str]]:
        normalized_path = normalize_repository_file_path(file_path)
        if normalized_path is None:
            return [
                {
                    "service": service or "unknown",
                    "summary": "No failing file path was available for GitHub lookup.",
                }
            ]

        response = self._request(
            "GET",
            f"/repos/{self.repository}/commits",
            query={
                "path": normalized_path,
                "sha": self.resolve_base_branch(),
                "per_page": str(self.settings.recent_commit_count),
            },
        )

        if not isinstance(response, list):
            return []

        changes: list[dict[str, str]] = []
        for item in response:
            if not isinstance(item, dict):
                continue
            commit = item.get("commit")
            commit_data = commit if isinstance(commit, dict) else {}
            author = commit_data.get("author")
            author_data = author if isinstance(author, dict) else {}
            sha = str(item.get("sha") or "")
            message_lines = str(commit_data.get("message") or "").splitlines()
            changes.append(
                {
                    "service": service or "unknown",
                    "path": normalized_path,
                    "sha": sha[:12],
                    "message": message_lines[0] if message_lines else "",
                    "author": str(author_data.get("name") or ""),
                    "date": str(author_data.get("date") or ""),
                    "url": str(item.get("html_url") or ""),
                }
            )

        return changes

    def open_change_request(
        self,
        proposal: RemediationProposal,
    ) -> SourceChangeRequest:
        target_file_path = normalize_repository_file_path(proposal.target_file_path)
        if target_file_path is None:
            return SourceChangeRequest(
                provider="github",
                title=proposal.title,
                body=proposal.body,
                status="missing_failing_file_path",
            )

        base_branch = self.resolve_base_branch()
        change_suffix = proposal.correlation_id or datetime.now(timezone.utc).strftime(
            "%Y%m%d%H%M%S%f"
        )
        branch_name = self.build_branch_name(target_file_path, change_suffix)
        existing_pull_request = self.get_open_pull_request(branch_name)
        if existing_pull_request is not None:
            return self.build_change_request_from_pull_request(
                proposal=proposal,
                pull_request=existing_pull_request,
                branch_name=branch_name,
                base_branch=base_branch,
                target_file_path=target_file_path,
                files=[],
                status="existing_open",
                metadata={"idempotency": "matched_existing_open_pr"},
            )

        self.create_branch(branch_name, base_branch=base_branch)

        changes = list(proposal.file_changes)
        if not changes:
            changes = [self.build_investigation_file_change(proposal, change_suffix)]

        pushed_files: list[str] = []
        for change in changes:
            response = self.push_file(branch_name, change)
            content = response.get("content") if isinstance(response, dict) else None
            if isinstance(content, dict):
                pushed_files.append(str(content.get("path") or change.path))
            else:
                pushed_files.append(change.path)

        try:
            pull_request = self.create_pull_request(
                branch_name,
                title=proposal.title,
                body=proposal.body,
                base_branch=base_branch,
            )
        except GitHubApiError as exc:
            if exc.status_code != 422:
                raise
            existing_pull_request = self.get_open_pull_request(branch_name)
            if existing_pull_request is None:
                raise
            return self.build_change_request_from_pull_request(
                proposal=proposal,
                pull_request=existing_pull_request,
                branch_name=branch_name,
                base_branch=base_branch,
                target_file_path=target_file_path,
                files=pushed_files,
                status="existing_open",
                metadata={"idempotency": "matched_existing_open_pr_after_conflict"},
            )

        return self.build_change_request_from_pull_request(
            proposal=proposal,
            pull_request=pull_request,
            branch_name=branch_name,
            base_branch=base_branch,
            target_file_path=target_file_path,
            files=pushed_files,
            status="opened",
            metadata={"idempotency": "created_new_pr"},
        )

    def build_branch_name(self, target_file_path: str, change_suffix: str) -> str:
        prefix = slugify_branch_component(self.settings.branch_prefix, max_length=40)
        target_slug = slugify_branch_component(target_file_path, max_length=70)
        return f"{prefix}/{target_slug}-{change_suffix}"

    def build_change_request_from_pull_request(
        self,
        *,
        proposal: RemediationProposal,
        pull_request: dict[str, Any],
        branch_name: str,
        base_branch: str,
        target_file_path: str,
        files: list[str],
        status: str,
        metadata: dict[str, Any] | None = None,
    ) -> SourceChangeRequest:
        change_metadata = {
            "base_branch": base_branch,
            "repository": self.repository,
            "target_file_path": target_file_path,
            "pull_request_number": pull_request.get("number"),
        }
        if metadata:
            change_metadata.update(metadata)

        return SourceChangeRequest(
            provider="github",
            title=proposal.title,
            body=proposal.body,
            status=status,
            url=str(pull_request.get("html_url") or ""),
            branch=branch_name,
            files=files,
            metadata=change_metadata,
        )

    def build_investigation_file_change(
        self,
        proposal: RemediationProposal,
        change_suffix: str,
    ) -> SourceFileChange:
        target_slug = slugify_branch_component(proposal.target_file_path, max_length=70)
        directory = normalize_repository_file_path(self.settings.investigation_dir)
        directory = directory or ".self-healing"
        path = f"{directory}/{change_suffix}-{target_slug}.md"

        return SourceFileChange(
            path=path,
            content=self.build_investigation_content(proposal),
            message=f"Add self-healing investigation for {proposal.target_file_path}",
        )

    def build_investigation_content(self, proposal: RemediationProposal) -> str:
        target_file = proposal.target_file
        source_lines = [
            f"- Path: {proposal.target_file_path or 'unknown'}",
            f"- Status: {target_file.status if target_file else 'missing'}",
        ]
        if target_file and target_file.branch:
            source_lines.append(f"- Branch: {target_file.branch}")
        if target_file and target_file.sha:
            source_lines.append(f"- SHA: {target_file.sha}")
        if target_file and target_file.url:
            source_lines.append(f"- URL: {target_file.url}")

        recent_change_lines = []
        for change in proposal.recent_changes:
            sha = change.get("sha", "")
            message = change.get("message") or change.get("summary") or ""
            url = change.get("url", "")
            recent_change_lines.append(f"- {sha} {message} {url}".strip())
        if not recent_change_lines:
            recent_change_lines.append("- No recent commits returned for this file.")

        safety_lines = [f"- {note}" for note in proposal.safety_notes] or [
            "- No remediation safety notes were emitted."
        ]
        validation_spl = (
            proposal.ai_analysis.validation_spl
            if proposal.ai_analysis and proposal.ai_analysis.validation_spl
            else "No validation SPL returned."
        )
        evidence_sample = json.dumps(proposal.evidence[:5], indent=2, default=str)
        source_excerpt = truncate_text(
            target_file.content if target_file else None,
            max_chars=6000,
        )

        sections = [
            "# Self-Healing Investigation",
            "## Failing File",
            "\n".join(source_lines),
            "## AI Toolkit Analysis",
            proposal.ai_summary or "No AI summary returned.",
            "## Patch Safety",
            "\n".join(safety_lines),
            "## Validation SPL",
            validation_spl,
            "## Recent Changes",
            "\n".join(recent_change_lines),
            "## Splunk Evidence Sample",
            f"```json\n{evidence_sample}\n```",
        ]

        if source_excerpt:
            sections.extend(
                [
                    "## Source File Excerpt",
                    f"```\n{source_excerpt}\n```",
                ]
            )

        sections.extend(["## Workflow Proposal", proposal.body])
        return "\n\n".join(sections) + "\n"

    def create_branch(self, branch_name: str, *, base_branch: str | None = None) -> str:
        resolved_base_branch = base_branch or self.resolve_base_branch()
        base_ref = self._request(
            "GET",
            f"/repos/{self.repository}/git/ref/heads/{quote(resolved_base_branch, safe='/')}",
        )
        if not isinstance(base_ref, dict):
            raise GitHubApiError(
                status_code=502,
                message="GitHub returned an unexpected base ref response.",
            )

        ref_object = base_ref.get("object")
        ref_data = ref_object if isinstance(ref_object, dict) else {}
        base_sha = ref_data.get("sha")
        if not isinstance(base_sha, str) or not base_sha:
            raise GitHubApiError(
                status_code=502,
                message="GitHub base ref response did not include a commit SHA.",
            )

        try:
            self._request(
                "POST",
                f"/repos/{self.repository}/git/refs",
                body={"ref": f"refs/heads/{branch_name}", "sha": base_sha},
            )
        except GitHubApiError as exc:
            if exc.status_code != 422:
                raise
            self._request(
                "GET",
                f"/repos/{self.repository}/git/ref/heads/{quote(branch_name, safe='/')}",
            )
        return branch_name

    def push_file(self, branch_name: str, change: SourceFileChange) -> dict[str, Any]:
        normalized_path = normalize_repository_file_path(change.path)
        if normalized_path is None:
            raise ValueError(f"Invalid GitHub file path: {change.path}")

        body: dict[str, Any] = {
            "message": change.message,
            "content": base64.b64encode(change.content.encode("utf-8")).decode("ascii"),
            "branch": branch_name,
        }
        if change.sha is not None:
            body["sha"] = change.sha
        else:
            existing_sha = self.get_file_sha(normalized_path, branch_name)
            if existing_sha is not None:
                body["sha"] = existing_sha
        if self.settings.commit_author_name and self.settings.commit_author_email:
            body["committer"] = {
                "name": self.settings.commit_author_name,
                "email": self.settings.commit_author_email,
            }

        response = self._request(
            "PUT",
            f"/repos/{self.repository}/contents/{quote(normalized_path, safe='/')}",
            body=body,
        )
        if not isinstance(response, dict):
            return {}
        return response

    def get_file_sha(self, file_path: str, branch_name: str) -> str | None:
        response: Any
        try:
            response = self._request(
                "GET",
                f"/repos/{self.repository}/contents/{quote(file_path, safe='/')}",
                query={"ref": branch_name},
            )
        except GitHubApiError as exc:
            if exc.status_code == 404:
                return None
            raise

        if isinstance(response, dict) and isinstance(response.get("sha"), str):
            return response["sha"]
        return None

    def create_pull_request(
        self,
        branch_name: str,
        *,
        title: str,
        body: str,
        base_branch: str | None = None,
    ) -> dict[str, Any]:
        response = self._request(
            "POST",
            f"/repos/{self.repository}/pulls",
            body={
                "title": title,
                "head": branch_name,
                "base": base_branch or self.resolve_base_branch(),
                "body": body,
                "draft": self.settings.pull_request_draft,
            },
        )
        if not isinstance(response, dict):
            return {}
        return response

    def get_open_pull_request(self, branch_name: str) -> dict[str, Any] | None:
        repository_owner = self.repository.split("/", 1)[0]
        response = self._request(
            "GET",
            f"/repos/{self.repository}/pulls",
            query={
                "state": "open",
                "head": f"{repository_owner}:{branch_name}",
                "per_page": "1",
            },
        )
        if not isinstance(response, list) or not response:
            return None

        pull_request = response[0]
        if not isinstance(pull_request, dict):
            return None
        return pull_request

    def resolve_base_branch(self) -> str:
        if self._base_branch:
            return self._base_branch
        if self.settings.default_branch:
            self._base_branch = self.settings.default_branch
            return self._base_branch

        response = self._request("GET", f"/repos/{self.repository}")
        if isinstance(response, dict) and isinstance(response.get("default_branch"), str):
            self._base_branch = response["default_branch"]
            return self._base_branch

        self._base_branch = "main"
        return self._base_branch

    def _request(
        self,
        method: str,
        path: str,
        *,
        query: dict[str, str] | None = None,
        body: dict[str, Any] | None = None,
    ) -> Any:
        url = f"{self.api_base_url}{path}"
        if query:
            url = f"{url}?{urlencode(query)}"

        request = Request(
            url,
            data=json.dumps(body).encode("utf-8") if body is not None else None,
            method=method,
            headers=self._headers(),
        )

        try:
            with urlopen(request, timeout=self.settings.timeout_seconds) as response:
                raw_body = response.read().decode("utf-8")
        except HTTPError as exc:
            response_body = exc.read().decode("utf-8", errors="replace")
            raise GitHubApiError(
                status_code=exc.code,
                message=self._extract_error_message(response_body),
                response_body=response_body,
            ) from exc

        if not raw_body:
            return {}
        return json.loads(raw_body)

    def _headers(self) -> dict[str, str]:
        token = self.settings.token
        token_value = token.get_secret_value()

        return {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token_value}",
            "Content-Type": "application/json",
            "User-Agent": "spunk-self-healing-agent",
            "X-GitHub-Api-Version": "2022-11-28",
        }

    @staticmethod
    def _extract_error_message(response_body: str) -> str:
        try:
            parsed = json.loads(response_body)
        except json.JSONDecodeError:
            return response_body or "Unknown GitHub API error."
        if isinstance(parsed, dict) and isinstance(parsed.get("message"), str):
            return parsed["message"]
        return response_body or "Unknown GitHub API error."

    def _normalize_repository(self) -> str:
        repository = normalize_github_repository(self.settings.repository)
        if repository is None:
            raise ValueError("Set GITHUB_REPOSITORY to the target owner/repo.")
        return repository


__all__ = ["GitHubApiError", "GitHubSourceControlClient"]
