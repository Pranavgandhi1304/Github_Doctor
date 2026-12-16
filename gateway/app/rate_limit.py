"""Atomic rolling-window quota enforcement and IP rate limiting using Redis Lua scripts."""

import asyncio
from datetime import datetime, timezone
import time
from typing import Any


_RESERVE_LUA = """
local key = KEYS[1]
local now_ms = tonumber(ARGV[1])
local window_ms = tonumber(ARGV[2])
local max_count = tonumber(ARGV[3])
local member = ARGV[4]

redis.call('ZREMRANGEBYSCORE', key, '-inf', now_ms - window_ms)
local current = redis.call('ZCARD', key)
if current >= max_count then
    local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
    local oldest_score = oldest[2] or tostring(now_ms)
    return {0, current, oldest_score}
end
redis.call('ZADD', key, now_ms, member)
redis.call('PEXPIRE', key, window_ms + 60000)
local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
local oldest_score = oldest[2] or tostring(now_ms)
return {1, current + 1, oldest_score}
"""


class InMemoryRollingWindowStore:
    """Thread/async-safe atomic rolling-window store used when REDIS_URL=memory://."""

    def __init__(self) -> None:
        self._zsets: dict[str, dict[str, int]] = {}
        self._counters: dict[str, tuple[int, float]] = {}
        self._lock = asyncio.Lock()

    async def reserve(self, key: str, now_ms: int, window_ms: int, max_count: int, member: str) -> tuple[bool, int, int]:
        async with self._lock:
            zset = self._zsets.setdefault(key, {})
            cutoff = now_ms - window_ms
            expired = [m for m, sc in zset.items() if sc <= cutoff]
            for m in expired:
                del zset[m]
            current = len(zset)
            if current >= max_count:
                oldest = min(zset.values()) if zset else now_ms
                return False, current, oldest
            zset[member] = now_ms
            oldest = min(zset.values()) if zset else now_ms
            return True, len(zset), oldest

    async def release(self, key: str, member: str) -> None:
        async with self._lock:
            zset = self._zsets.get(key)
            if zset:
                zset.pop(member, None)

    async def inspect(self, key: str, now_ms: int, window_ms: int) -> tuple[int, int | None]:
        async with self._lock:
            zset = self._zsets.setdefault(key, {})
            cutoff = now_ms - window_ms
            expired = [m for m, sc in zset.items() if sc <= cutoff]
            for m in expired:
                del zset[m]
            if not zset:
                return 0, None
            return len(zset), min(zset.values())

    async def increment_ip(self, key: str, window_seconds: int) -> int:
        async with self._lock:
            now = time.time()
            count, exp = self._counters.get(key, (0, now + window_seconds))
            if now > exp:
                count = 0
                exp = now + window_seconds
            count += 1
            self._counters[key] = (count, exp)
            return count

    async def aclose(self) -> None:
        return None


class QuotaManager:
    """Enforces atomic rolling 5-hour scan and re-check quotas per GitHub user ID."""

    def __init__(
        self,
        redis_client: Any | None,
        scan_limit: int = 5,
        scan_window_seconds: int = 18000,
        recheck_limit: int = 20,
        recheck_window_seconds: int = 18000,
    ) -> None:
        self._redis = redis_client
        self._memory = InMemoryRollingWindowStore() if redis_client is None else None
        self.scan_limit = scan_limit
        self.scan_window_ms = scan_window_seconds * 1000
        self.recheck_limit = recheck_limit
        self.recheck_window_ms = recheck_window_seconds * 1000

    @staticmethod
    def _now_ms(now_ms_override: int | None = None) -> int:
        return now_ms_override if now_ms_override is not None else int(time.time() * 1000)

    def _format_status(self, used: int, limit: int, oldest_ms: int | None, window_ms: int, now_ms: int) -> dict:
        remaining = max(0, limit - used)
        next_slot_at = None
        retry_after_seconds = 0
        if used > 0 and oldest_ms is not None:
            free_ms = oldest_ms + window_ms
            retry_after_seconds = max(0, int((free_ms - now_ms) / 1000))
            next_slot_at = datetime.fromtimestamp(free_ms / 1000.0, tz=timezone.utc).isoformat()
        return {
            "remaining": remaining,
            "limit": limit,
            "used": used,
            "next_slot_at": next_slot_at,
            "retry_after_seconds": retry_after_seconds,
        }

    async def _reserve_key(
        self, key: str, limit: int, window_ms: int, member: str, now_ms: int
    ) -> tuple[bool, dict]:
        if self._memory is not None:
            ok, used, oldest = await self._memory.reserve(key, now_ms, window_ms, limit, member)
            return ok, self._format_status(used, limit, oldest, window_ms, now_ms)

        res = await self._redis.eval(_RESERVE_LUA, 1, key, now_ms, window_ms, limit, member)
        allowed = int(res[0]) == 1
        used = int(res[1])
        oldest_ms = int(float(res[2])) if res[2] else now_ms
        return allowed, self._format_status(used, limit, oldest_ms, window_ms, now_ms)

    async def reserve_scan_slot(
        self, github_user_id: int, scan_id: str, now_ms_override: int | None = None
    ) -> tuple[bool, dict]:
        now_ms = self._now_ms(now_ms_override)
        return await self._reserve_key(
            f"scan_quota:{github_user_id}",
            self.scan_limit,
            self.scan_window_ms,
            scan_id,
            now_ms,
        )

    async def release_scan_slot(self, github_user_id: int, scan_id: str) -> None:
        key = f"scan_quota:{github_user_id}"
        if self._memory is not None:
            await self._memory.release(key, scan_id)
        else:
            await self._redis.zrem(key, scan_id)

    async def reserve_recheck_slot(
        self, github_user_id: int, attempt_id: str, now_ms_override: int | None = None
    ) -> tuple[bool, dict]:
        now_ms = self._now_ms(now_ms_override)
        return await self._reserve_key(
            f"recheck_quota:{github_user_id}",
            self.recheck_limit,
            self.recheck_window_ms,
            attempt_id,
            now_ms,
        )

    async def get_quota_summary(self, github_user_id: int, now_ms_override: int | None = None) -> dict:
        now_ms = self._now_ms(now_ms_override)
        scan_key = f"scan_quota:{github_user_id}"
        recheck_key = f"recheck_quota:{github_user_id}"

        if self._memory is not None:
            s_used, s_oldest = await self._memory.inspect(scan_key, now_ms, self.scan_window_ms)
            r_used, r_oldest = await self._memory.inspect(recheck_key, now_ms, self.recheck_window_ms)
        else:
            await self._redis.zremrangebyscore(scan_key, "-inf", now_ms - self.scan_window_ms)
            s_used = await self._redis.zcard(scan_key)
            s_oldest_raw = await self._redis.zrange(scan_key, 0, 0, withscores=True)
            s_oldest = int(s_oldest_raw[0][1]) if s_oldest_raw else None

            await self._redis.zremrangebyscore(recheck_key, "-inf", now_ms - self.recheck_window_ms)
            r_used = await self._redis.zcard(recheck_key)
            r_oldest_raw = await self._redis.zrange(recheck_key, 0, 0, withscores=True)
            r_oldest = int(r_oldest_raw[0][1]) if r_oldest_raw else None

        scan_info = self._format_status(s_used, self.scan_limit, s_oldest, self.scan_window_ms, now_ms)
        recheck_info = self._format_status(r_used, self.recheck_limit, r_oldest, self.recheck_window_ms, now_ms)
        return {"scans": scan_info, "rechecks": recheck_info}

    async def check_ip_rate_limit(self, client_ip: str, max_per_minute: int = 120) -> bool:
        key = f"ip_rate:{client_ip}"
        if self._memory is not None:
            count = await self._memory.increment_ip(key, 60)
        else:
            count = await self._redis.incr(key)
            if count == 1:
                await self._redis.expire(key, 60)
        return count <= max_per_minute

    async def aclose(self) -> None:
        if self._memory is not None:
            await self._memory.aclose()
        elif self._redis is not None:
            await self._redis.aclose()
