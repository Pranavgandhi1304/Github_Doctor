"""GitHub OAuth and REST API client (strictly scoped, PKCE-enabled, no redirects)."""

from urllib.parse import urlencode
import httpx
from fastapi import HTTPException, status

GITHUB_API_HEADERS = {
    "Accept": "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28",
}

REAUTH_DETAIL = "Your GitHub sign-in has expired or been revoked. Please sign in again."
RATE_LIMIT_DETAIL = "GitHub rate limit reached. Please wait a few minutes and try again."
DOWNTIME_DETAIL = "GitHub is currently unreachable or experiencing issues. Please try again shortly."
PRIVATE_REPO_DETAIL = (
    "Private repositories are not supported yet. Please select a public repository."
)


def _raise_for_github_error(resp: httpx.Response, *, not_found_detail: str = "GitHub resource not found") -> None:
    if resp.status_code == 401:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=REAUTH_DETAIL)
    if resp.status_code == 403 and resp.headers.get("X-RateLimit-Remaining") == "0":
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail=RATE_LIMIT_DETAIL)
    if resp.status_code == 429:
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail=RATE_LIMIT_DETAIL)
    if resp.status_code == 404:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=not_found_detail)
    if resp.status_code >= 500:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=DOWNTIME_DETAIL)
    raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail="GitHub API request failed.")


class GitHubClient:
    def __init__(
        self,
        api_base: str = "https://api.github.com",
        oauth_base: str = "https://github.com",
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.api_base = api_base.rstrip("/")
        self.oauth_base = oauth_base.rstrip("/")
        self._transport = transport

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(timeout=15.0, follow_redirects=False, transport=self._transport)

    def build_authorize_url(
        self,
        client_id: str,
        redirect_uri: str,
        scopes: str,
        state: str,
        code_challenge: str | None = None,
        code_challenge_method: str = "S256",
    ) -> str:
        params: dict[str, str] = {
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "scope": scopes,
            "state": state,
            "allow_signup": "true",
        }
        if code_challenge:
            params["code_challenge"] = code_challenge
            params["code_challenge_method"] = code_challenge_method
        return f"{self.oauth_base}/login/oauth/authorize?{urlencode(params)}"

    async def exchange_code(
        self,
        client_id: str,
        client_secret: str,
        code: str,
        redirect_uri: str,
        code_verifier: str | None = None,
    ) -> dict:
        form: dict[str, str] = {
            "client_id": client_id,
            "client_secret": client_secret,
            "code": code,
            "redirect_uri": redirect_uri,
        }
        if code_verifier:
            form["code_verifier"] = code_verifier

        try:
            async with self._client() as client:
                resp = await client.post(
                    f"{self.oauth_base}/login/oauth/access_token",
                    headers={"Accept": "application/json"},
                    data=form,
                )
        except httpx.RequestError as exc:
            raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=DOWNTIME_DETAIL) from exc

        if resp.status_code == 429:
            raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail=RATE_LIMIT_DETAIL)
        if resp.status_code != 200:
            raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=DOWNTIME_DETAIL)
        try:
            data = resp.json()
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=DOWNTIME_DETAIL) from exc

        if "access_token" not in data:
            error_code = str(data.get("error", "")).lower()
            if error_code == "access_denied":
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="GitHub sign-in was cancelled or denied. Click 'Sign in with GitHub' to try again.",
                )
            if error_code == "bad_verification_code":
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="GitHub authorization code is invalid or expired. Please try signing in again.",
                )
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=data.get("error_description") or "GitHub OAuth returned no access token.",
            )
        return data

    async def get_authenticated_user(self, access_token: str) -> dict:
        try:
            async with self._client() as client:
                resp = await client.get(
                    f"{self.api_base}/user",
                    headers={**GITHUB_API_HEADERS, "Authorization": f"Bearer {access_token}"},
                )
        except httpx.RequestError as exc:
            raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=DOWNTIME_DETAIL) from exc

        if resp.status_code != 200:
            _raise_for_github_error(resp)
        return resp.json()

    async def list_user_repos(self, username: str, access_token: str | None = None, per_page: int = 30) -> list[dict]:
        headers = dict(GITHUB_API_HEADERS)
        if access_token:
            headers["Authorization"] = f"Bearer {access_token}"
        try:
            async with self._client() as client:
                resp = await client.get(
                    f"{self.api_base}/users/{username}/repos",
                    params={"sort": "updated", "per_page": per_page, "type": "owner"},
                    headers=headers,
                )
        except httpx.RequestError as exc:
            raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=DOWNTIME_DETAIL) from exc

        if resp.status_code != 200:
            _raise_for_github_error(resp, not_found_detail="GitHub user not found.")
        return [r for r in resp.json() if not r.get("private", False)]

    async def list_owned_repos(self, access_token: str, per_page: int = 30) -> list[dict]:
        try:
            async with self._client() as client:
                resp = await client.get(
                    f"{self.api_base}/user/repos",
                    params={
                        "affiliation": "owner",
                        "visibility": "public",
                        "sort": "updated",
                        "per_page": per_page,
                    },
                    headers={**GITHUB_API_HEADERS, "Authorization": f"Bearer {access_token}"},
                )
        except httpx.RequestError as exc:
            raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=DOWNTIME_DETAIL) from exc

        if resp.status_code != 200:
            _raise_for_github_error(resp)
        return [r for r in resp.json() if not r.get("private", False)]

    async def get_repo_details_and_permissions(
        self, owner: str, repo: str, access_token: str | None = None
    ) -> dict:
        headers = dict(GITHUB_API_HEADERS)
        if access_token:
            headers["Authorization"] = f"Bearer {access_token}"
        try:
            async with self._client() as client:
                resp = await client.get(f"{self.api_base}/repos/{owner}/{repo}", headers=headers)
                if resp.status_code != 200:
                    _raise_for_github_error(
                        resp,
                        not_found_detail=(
                            "Repository not found or inaccessible. "
                            "Private repositories are not supported yet."
                        ),
                    )
                repo_data = resp.json()
                if bool(repo_data.get("private", False)):
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail=PRIVATE_REPO_DETAIL,
                    )

                default_branch = repo_data.get("default_branch", "main")
                commit_sha = None
                commit_resp = await client.get(
                    f"{self.api_base}/repos/{owner}/{repo}/commits/{default_branch}",
                    headers={**headers, "Accept": "application/vnd.github.sha"},
                )
                if commit_resp.status_code == 200:
                    commit_sha = commit_resp.text.strip()
        except httpx.RequestError as exc:
            raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=DOWNTIME_DETAIL) from exc

        permissions = repo_data.get("permissions") or {}
        has_security_access = bool(permissions.get("admin") or permissions.get("push"))
        return {
            "full_name": repo_data.get("full_name", f"{owner}/{repo}"),
            "html_url": repo_data.get("html_url", f"https://github.com/{owner}/{repo}"),
            "default_branch": default_branch,
            "commit_sha": commit_sha,
            "size_kb": int(repo_data.get("size", 0)),
            "private": bool(repo_data.get("private", False)),
            "has_security_access": has_security_access,
            "language": repo_data.get("language"),
        }
