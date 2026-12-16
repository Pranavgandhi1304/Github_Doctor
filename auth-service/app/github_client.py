"""GitHub OAuth and REST API client (strictly scoped, no redirects)."""

from urllib.parse import urlencode
import httpx
from fastapi import HTTPException, status


class GitHubClient:
    def __init__(self, api_base: str = "https://api.github.com", oauth_base: str = "https://github.com") -> None:
        self.api_base = api_base.rstrip("/")
        self.oauth_base = oauth_base.rstrip("/")

    def build_authorize_url(self, client_id: str, redirect_uri: str, scopes: str, state: str) -> str:
        params = urlencode({
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "scope": scopes,
            "state": state,
            "allow_signup": "true",
        })
        return f"{self.oauth_base}/login/oauth/authorize?{params}"

    async def exchange_code(
        self,
        client_id: str,
        client_secret: str,
        code: str,
        redirect_uri: str,
    ) -> dict:
        async with httpx.AsyncClient(timeout=15.0, follow_redirects=False) as client:
            resp = await client.post(
                f"{self.oauth_base}/login/oauth/access_token",
                headers={"Accept": "application/json"},
                data={
                    "client_id": client_id,
                    "client_secret": client_secret,
                    "code": code,
                    "redirect_uri": redirect_uri,
                },
            )
        if resp.status_code != 200:
            raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail="GitHub OAuth exchange failed")
        data = resp.json()
        if "access_token" not in data:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=data.get("error_description") or "GitHub OAuth returned no access token",
            )
        return data

    async def get_authenticated_user(self, access_token: str) -> dict:
        async with httpx.AsyncClient(timeout=15.0, follow_redirects=False) as client:
            resp = await client.get(
                f"{self.api_base}/user",
                headers={
                    "Authorization": f"Bearer {access_token}",
                    "Accept": "application/vnd.github+json",
                    "X-GitHub-Api-Version": "2022-11-28",
                },
            )
        if resp.status_code != 200:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Failed to fetch GitHub user profile")
        return resp.json()

    async def list_user_repos(self, username: str, access_token: str | None = None, per_page: int = 30) -> list[dict]:
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if access_token:
            headers["Authorization"] = f"Bearer {access_token}"
        async with httpx.AsyncClient(timeout=15.0, follow_redirects=False) as client:
            resp = await client.get(
                f"{self.api_base}/users/{username}/repos",
                params={"sort": "updated", "per_page": per_page, "type": "owner"},
                headers=headers,
            )
        if resp.status_code == 404:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="GitHub user not found")
        if resp.status_code != 200:
            raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail="Failed to list GitHub repositories")
        return resp.json()

    async def list_owned_repos(self, access_token: str, per_page: int = 30) -> list[dict]:
        async with httpx.AsyncClient(timeout=15.0, follow_redirects=False) as client:
            resp = await client.get(
                f"{self.api_base}/user/repos",
                params={"affiliation": "owner", "sort": "updated", "per_page": per_page},
                headers={
                    "Authorization": f"Bearer {access_token}",
                    "Accept": "application/vnd.github+json",
                    "X-GitHub-Api-Version": "2022-11-28",
                },
            )
        if resp.status_code != 200:
            raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail="Failed to list owned repositories")
        return resp.json()

    async def get_repo_details_and_permissions(
        self, owner: str, repo: str, access_token: str | None = None
    ) -> dict:
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if access_token:
            headers["Authorization"] = f"Bearer {access_token}"
        async with httpx.AsyncClient(timeout=15.0, follow_redirects=False) as client:
            resp = await client.get(f"{self.api_base}/repos/{owner}/{repo}", headers=headers)
            if resp.status_code == 404:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Repository not found or inaccessible")
            if resp.status_code != 200:
                raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail="GitHub repository lookup failed")
            repo_data = resp.json()

            default_branch = repo_data.get("default_branch", "main")
            commit_sha = None
            commit_resp = await client.get(
                f"{self.api_base}/repos/{owner}/{repo}/commits/{default_branch}",
                headers={**headers, "Accept": "application/vnd.github.sha"},
            )
            if commit_resp.status_code == 200:
                commit_sha = commit_resp.text.strip()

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
