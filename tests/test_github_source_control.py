from __future__ import annotations

import base64
from typing import Any, Callable
import unittest

from config import GitHubSettings
from core.models import (
    IncidentPayload,
    RemediationProposal,
    SourceFileChange,
    SourceFileContext,
)
from core.tools.source_control.github import GitHubApiError, GitHubSourceControlClient


RequestHandler = Callable[
    ["FakeGitHubSourceControlClient", str, str, dict[str, str] | None, dict[str, Any] | None],
    Any,
]


class FakeGitHubSourceControlClient(GitHubSourceControlClient):
    def __init__(
        self,
        handler: RequestHandler,
        *,
        github_settings: GitHubSettings | None = None,
    ) -> None:
        self.calls: list[dict[str, Any]] = []
        self.handler = handler
        super().__init__(
            github_settings
            or GitHubSettings(
                repository="acme/widget",
                token="test-token",
                default_branch="main",
                investigation_dir=".self-healing",
            )
        )

    def _request(
        self,
        method: str,
        path: str,
        *,
        query: dict[str, str] | None = None,
        body: dict[str, Any] | None = None,
    ) -> Any:
        self.calls.append(
            {
                "method": method,
                "path": path,
                "query": query,
                "body": body,
            }
        )
        return self.handler(self, method, path, query, body)


def build_proposal(
    *,
    target_file_path: str | None = "src/app.py",
    file_changes: list[SourceFileChange] | None = None,
    correlation_id: str | None = "incident123",
) -> RemediationProposal:
    return RemediationProposal(
        title="Investigate checkout alert",
        body="Workflow body",
        incident=IncidentPayload(
            search_name="checkout-errors",
            result={"file_path": target_file_path},
        ),
        evidence=[{"message": "failure", "file_path": target_file_path}],
        ai_summary="AI says the failing handler needs review.",
        correlation_id=correlation_id,
        target_file_path=target_file_path,
        target_file=SourceFileContext(
            path=target_file_path or "unknown",
            branch="main",
            sha="file-sha",
            url="https://github.com/acme/widget/blob/main/src/app.py",
            content="def handler():\n    return 'broken'\n",
        ),
        recent_changes=[
            {
                "sha": "abc123",
                "message": "Touch checkout handler",
                "url": "https://github.com/acme/widget/commit/abc123",
            }
        ],
        file_changes=file_changes or [],
    )


class GitHubSourceControlClientTest(unittest.TestCase):
    def test_normalizes_repository_from_url(self) -> None:
        client = FakeGitHubSourceControlClient(
            lambda *_args: {},
            github_settings=GitHubSettings(
                repository="https://github.com/acme/widget.git",
                token="test-token",
                default_branch="main",
            ),
        )

        self.assertEqual(client.repository, "acme/widget")

    def test_get_file_context_fetches_and_decodes_failing_file(self) -> None:
        encoded = base64.b64encode(b"print('ok')\n").decode("ascii")

        def handler(
            _client: FakeGitHubSourceControlClient,
            method: str,
            path: str,
            query: dict[str, str] | None,
            _body: dict[str, Any] | None,
        ) -> dict[str, Any]:
            self.assertEqual(method, "GET")
            self.assertEqual(path, "/repos/acme/widget/contents/src/app.py")
            self.assertEqual(query, {"ref": "main"})
            return {
                "type": "file",
                "sha": "abc123",
                "html_url": "https://github.com/acme/widget/blob/main/src/app.py",
                "size": 12,
                "content": encoded,
            }

        client = FakeGitHubSourceControlClient(handler)
        context = client.get_file_context("src/app.py:42")

        self.assertIsNotNone(context)
        assert context is not None
        self.assertEqual(context.path, "src/app.py")
        self.assertEqual(context.branch, "main")
        self.assertEqual(context.sha, "abc123")
        self.assertEqual(context.content, "print('ok')\n")
        self.assertFalse(context.truncated)

    def test_get_file_context_returns_not_found_for_missing_file(self) -> None:
        def handler(
            _client: FakeGitHubSourceControlClient,
            _method: str,
            _path: str,
            _query: dict[str, str] | None,
            _body: dict[str, Any] | None,
        ) -> Any:
            raise GitHubApiError(status_code=404, message="Not Found")

        client = FakeGitHubSourceControlClient(handler)
        context = client.get_file_context("src/missing.py")

        self.assertIsNotNone(context)
        assert context is not None
        self.assertEqual(context.status, "not_found")
        self.assertEqual(context.path, "src/missing.py")
        self.assertIn("Not Found", context.error or "")

    def test_get_recent_changes_fetches_commits_for_failing_file(self) -> None:
        def handler(
            _client: FakeGitHubSourceControlClient,
            method: str,
            path: str,
            query: dict[str, str] | None,
            _body: dict[str, Any] | None,
        ) -> list[dict[str, Any]]:
            self.assertEqual(method, "GET")
            self.assertEqual(path, "/repos/acme/widget/commits")
            self.assertEqual(
                query,
                {
                    "path": "src/app.py",
                    "sha": "main",
                    "per_page": "5",
                },
            )
            return [
                {
                    "sha": "abcdef1234567890",
                    "html_url": "https://github.com/acme/widget/commit/abcdef",
                    "commit": {
                        "message": "Fix checkout\n\nDetailed body",
                        "author": {
                            "name": "A Developer",
                            "date": "2026-05-30T12:00:00Z",
                        },
                    },
                }
            ]

        client = FakeGitHubSourceControlClient(handler)
        changes = client.get_recent_changes("checkout", file_path="src/app.py")

        self.assertEqual(
            changes,
            [
                {
                    "service": "checkout",
                    "path": "src/app.py",
                    "sha": "abcdef123456",
                    "message": "Fix checkout",
                    "author": "A Developer",
                    "date": "2026-05-30T12:00:00Z",
                    "url": "https://github.com/acme/widget/commit/abcdef",
                }
            ],
        )

    def test_open_change_request_pushes_custom_file_change_and_creates_pr(self) -> None:
        file_change = SourceFileChange(
            path="src/app.py",
            content="def handler():\n    return 'fixed'\n",
            message="Fix checkout handler",
            sha="existing-file-sha",
        )
        proposal = build_proposal(file_changes=[file_change])

        def handler(
            _client: FakeGitHubSourceControlClient,
            method: str,
            path: str,
            query: dict[str, str] | None,
            body: dict[str, Any] | None,
        ) -> dict[str, Any]:
            if method == "GET" and path == "/repos/acme/widget/pulls":
                self.assertEqual(
                    query,
                    {
                        "state": "open",
                        "head": "acme:self-healing/src-app.py-incident123",
                        "per_page": "1",
                    },
                )
                return []
            if method == "GET" and path == "/repos/acme/widget/git/ref/heads/main":
                return {"object": {"sha": "base-commit-sha"}}
            if method == "POST" and path == "/repos/acme/widget/git/refs":
                assert body is not None
                self.assertEqual(body["sha"], "base-commit-sha")
                self.assertTrue(body["ref"].startswith("refs/heads/self-healing/"))
                return {"ref": body["ref"]}
            if method == "PUT" and path == "/repos/acme/widget/contents/src/app.py":
                assert body is not None
                self.assertEqual(body["message"], "Fix checkout handler")
                self.assertEqual(body["sha"], "existing-file-sha")
                self.assertEqual(
                    base64.b64decode(body["content"]).decode("utf-8"),
                    file_change.content,
                )
                return {"content": {"path": "src/app.py"}}
            if method == "POST" and path == "/repos/acme/widget/pulls":
                assert body is not None
                self.assertEqual(body["title"], proposal.title)
                self.assertEqual(body["base"], "main")
                self.assertTrue(body["head"].startswith("self-healing/src-app.py-"))
                return {
                    "html_url": "https://github.com/acme/widget/pull/7",
                    "number": 7,
                }
            self.fail(f"Unexpected GitHub request: {method} {path}")

        client = FakeGitHubSourceControlClient(handler)
        change_request = client.open_change_request(proposal)

        self.assertEqual(change_request.status, "opened")
        self.assertEqual(change_request.url, "https://github.com/acme/widget/pull/7")
        self.assertEqual(change_request.files, ["src/app.py"])
        self.assertEqual(change_request.metadata["pull_request_number"], 7)
        self.assertEqual(change_request.metadata["target_file_path"], "src/app.py")
        self.assertEqual(
            [call["method"] for call in client.calls],
            ["GET", "GET", "POST", "PUT", "POST"],
        )

    def test_open_change_request_reuses_existing_open_pr_for_same_incident(
        self,
    ) -> None:
        file_change = SourceFileChange(
            path="src/app.py",
            content="def handler():\n    return 'fixed'\n",
            message="Fix checkout handler",
            sha="existing-file-sha",
        )
        proposal = build_proposal(
            correlation_id="dedupe123",
            file_changes=[file_change],
        )

        def handler(
            _client: FakeGitHubSourceControlClient,
            method: str,
            path: str,
            query: dict[str, str] | None,
            _body: dict[str, Any] | None,
        ) -> list[dict[str, Any]]:
            self.assertEqual(method, "GET")
            self.assertEqual(path, "/repos/acme/widget/pulls")
            self.assertEqual(
                query,
                {
                    "state": "open",
                    "head": "acme:self-healing/src-app.py-dedupe123",
                    "per_page": "1",
                },
            )
            return [
                {
                    "html_url": "https://github.com/acme/widget/pull/7",
                    "number": 7,
                }
            ]

        client = FakeGitHubSourceControlClient(handler)
        change_request = client.open_change_request(proposal)

        self.assertEqual(change_request.status, "existing_open")
        self.assertEqual(change_request.url, "https://github.com/acme/widget/pull/7")
        self.assertEqual(change_request.branch, "self-healing/src-app.py-dedupe123")
        self.assertEqual(change_request.files, [])
        self.assertEqual(change_request.metadata["pull_request_number"], 7)
        self.assertEqual(
            change_request.metadata["idempotency"],
            "matched_existing_open_pr",
        )
        self.assertEqual(len(client.calls), 1)

    def test_open_change_request_continues_when_branch_already_exists(self) -> None:
        file_change = SourceFileChange(
            path="src/app.py",
            content="def handler():\n    return 'fixed'\n",
            message="Fix checkout handler",
            sha="existing-file-sha",
        )
        proposal = build_proposal(file_changes=[file_change])

        def handler(
            _client: FakeGitHubSourceControlClient,
            method: str,
            path: str,
            _query: dict[str, str] | None,
            body: dict[str, Any] | None,
        ) -> dict[str, Any] | list[dict[str, Any]]:
            if method == "GET" and path == "/repos/acme/widget/pulls":
                return []
            if method == "GET" and path == "/repos/acme/widget/git/ref/heads/main":
                return {"object": {"sha": "base-commit-sha"}}
            if method == "POST" and path == "/repos/acme/widget/git/refs":
                raise GitHubApiError(status_code=422, message="Reference already exists")
            if method == "GET" and path == (
                "/repos/acme/widget/git/ref/heads/self-healing/src-app.py-incident123"
            ):
                return {"object": {"sha": "existing-branch-sha"}}
            if method == "PUT" and path == "/repos/acme/widget/contents/src/app.py":
                return {"content": {"path": "src/app.py"}}
            if method == "POST" and path == "/repos/acme/widget/pulls":
                assert body is not None
                self.assertEqual(body["head"], "self-healing/src-app.py-incident123")
                return {
                    "html_url": "https://github.com/acme/widget/pull/9",
                    "number": 9,
                }
            self.fail(f"Unexpected GitHub request: {method} {path}")

        client = FakeGitHubSourceControlClient(handler)
        change_request = client.open_change_request(proposal)

        self.assertEqual(change_request.status, "opened")
        self.assertEqual(change_request.url, "https://github.com/acme/widget/pull/9")
        self.assertEqual(
            [call["method"] for call in client.calls],
            ["GET", "GET", "POST", "GET", "PUT", "POST"],
        )

    def test_open_change_request_creates_investigation_note_when_no_patch_exists(
        self,
    ) -> None:
        proposal = build_proposal()
        pushed_content = ""

        def handler(
            _client: FakeGitHubSourceControlClient,
            method: str,
            path: str,
            query: dict[str, str] | None,
            body: dict[str, Any] | None,
        ) -> dict[str, Any]:
            nonlocal pushed_content
            if method == "GET" and path == "/repos/acme/widget/pulls":
                self.assertEqual(
                    query,
                    {
                        "state": "open",
                        "head": "acme:self-healing/src-app.py-incident123",
                        "per_page": "1",
                    },
                )
                return []
            if method == "GET" and path == "/repos/acme/widget/git/ref/heads/main":
                return {"object": {"sha": "base-commit-sha"}}
            if method == "POST" and path == "/repos/acme/widget/git/refs":
                return {"ref": body["ref"] if body else ""}
            if method == "GET" and path.startswith(
                "/repos/acme/widget/contents/.self-healing/"
            ):
                self.assertIsNotNone(query)
                raise GitHubApiError(status_code=404, message="Not Found")
            if method == "PUT" and path.startswith(
                "/repos/acme/widget/contents/.self-healing/"
            ):
                assert body is not None
                pushed_content = base64.b64decode(body["content"]).decode("utf-8")
                self.assertNotIn("sha", body)
                return {"content": {"path": path.rsplit("/contents/", 1)[1]}}
            if method == "POST" and path == "/repos/acme/widget/pulls":
                return {
                    "html_url": "https://github.com/acme/widget/pull/8",
                    "number": 8,
                }
            self.fail(f"Unexpected GitHub request: {method} {path}")

        client = FakeGitHubSourceControlClient(handler)
        change_request = client.open_change_request(proposal)

        self.assertEqual(change_request.status, "opened")
        self.assertEqual(change_request.metadata["pull_request_number"], 8)
        self.assertEqual(len(change_request.files), 1)
        self.assertTrue(change_request.files[0].startswith(".self-healing/"))
        self.assertIn("# Self-Healing Investigation", pushed_content)
        self.assertIn("AI says the failing handler needs review.", pushed_content)
        self.assertIn("def handler()", pushed_content)

    def test_open_change_request_does_not_call_github_without_failing_file(
        self,
    ) -> None:
        client = FakeGitHubSourceControlClient(
            lambda *_args: self.fail("GitHub should not be called")
        )

        change_request = client.open_change_request(
            build_proposal(target_file_path=None)
        )

        self.assertEqual(change_request.status, "missing_failing_file_path")
        self.assertEqual(client.calls, [])

    def test_resolve_base_branch_fetches_and_caches_default_branch(self) -> None:
        def handler(
            _client: FakeGitHubSourceControlClient,
            method: str,
            path: str,
            _query: dict[str, str] | None,
            _body: dict[str, Any] | None,
        ) -> dict[str, str]:
            self.assertEqual(method, "GET")
            self.assertEqual(path, "/repos/acme/widget")
            return {"default_branch": "trunk"}

        client = FakeGitHubSourceControlClient(
            handler,
            github_settings=GitHubSettings(repository="acme/widget", token="test-token"),
        )

        self.assertEqual(client.resolve_base_branch(), "trunk")
        self.assertEqual(client.resolve_base_branch(), "trunk")
        self.assertEqual(len(client.calls), 1)


if __name__ == "__main__":
    unittest.main()
