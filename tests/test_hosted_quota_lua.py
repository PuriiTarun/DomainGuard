"""Run the exact shipped Lua in Lua 5.1 with an isolated Redis command shim."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from threading import Lock

from lupa.lua51 import LuaRuntime
import pytest

SOURCE = (Path(__file__).parents[1] / "domain_guard/static/hosted-backend/quota.mjs").read_text()
MAX_STATE_BYTES = int(SOURCE.split("export const MAX_STATE_BYTES = ", 1)[1].split(";", 1)[0])
SCRIPT = SOURCE.split("export const RESERVE = `", 1)[1].split("`;", 1)[0].replace(
    "${MAX_STATE_BYTES}", str(MAX_STATE_BYTES)
)
UTC = timezone.utc
TAG = "a" * 32


class Quota:
    def __init__(self, state="v1:0:0:0:0:0"):
        self.lua = LuaRuntime()
        self.lua.execute("""
            state = nil
            function redis_call(command, key, value, condition)
                if command == 'GET' and key == 'quota' then return state end
                if command == 'TIME' then return {tostring(now), '0'} end
                if command == 'SET' and key == 'quota' and condition == 'XX' and state ~= nil then
                    state = value
                    return 'OK'
                end
                error('unexpected Redis operation')
            end
            redis = {call = redis_call}
        """)
        self.globals = self.lua.globals()
        self.globals.state = state
        self.reserve = self.lua.eval("function(KEYS,ARGV) " + SCRIPT + " end")
        self.lock = Lock()

    def admit(self, day, slot=0, network=None, tag=TAG, *, skew=0):
        now = int(day.timestamp()) + slot * 35
        y, m = day.year, day.month
        first = int(datetime(y, m, 1, tzinfo=UTC).timestamp())
        end = int(datetime(y + (m == 12), m % 12 + 1, 1, tzinfo=UTC).timestamp())
        start = int(day.timestamp())
        identity = ["preview", "-", "-"] if network is None else ["public", f"{network:032x}", tag]
        args = list(map(str, [start + skew, start + 86400, first, end])) + identity
        with self.lock:
            self.globals.now = now
            return self.reserve(self.lua.table_from(["quota"]), self.lua.table_from(args))


def test_concurrent_reservations_and_global_cooldown():
    quota = Quota()
    day = datetime(2026, 12, 17, tzinfo=UTC)
    with ThreadPoolExecutor(max_workers=8) as callers:
        assert sum(callers.map(lambda _: quota.admit(day), range(16))) == 1
    assert quota.admit(day, 1) == 1


def test_exact_daily_monthly_and_reserved_preview_allowances():
    quota = Quota()
    for index in range(1, 11):
        day = datetime(2026, 12, index, tzinfo=UTC)
        assert [quota.admit(day, slot, slot) for slot in range(8)] == [1] * 8
        assert quota.admit(day, 8, 99) == 0
        assert [quota.admit(day, slot) for slot in (8, 9, 10)] == [1, 1, 0]
    assert quota.admit(datetime(2026, 12, 11, tzinfo=UTC)) == 0
    assert quota.admit(datetime(2027, 1, 1, tzinfo=UTC), network=1) == 1


def test_network_daily_monthly_and_public_monthly_caps():
    quota = Quota()
    for index in range(1, 6):
        day = datetime(2026, 12, index, tzinfo=UTC)
        assert [quota.admit(day, slot, 1) for slot in range(3)] == [1, 1, 0]
    assert quota.admit(datetime(2026, 12, 6, tzinfo=UTC), network=1) == 0
    other = Quota()
    for index in range(1, 11):
        day = datetime(2026, 12, index, tzinfo=UTC)
        assert all(other.admit(day, slot, slot) for slot in range(8))
    day = datetime(2026, 12, 11, tzinfo=UTC)
    assert other.admit(day, network=9) == 0
    assert other.admit(day) == 1


def test_migration_retains_counts_and_cooldown_and_blocks_legacy_public_month():
    day = datetime(2026, 12, 1, tzinfo=UTC)
    start = int(day.timestamp())
    quota = Quota(f"v1:{start}:9:{start}:99:{start + 35}")
    assert quota.admit(day) == 0
    assert quota.admit(day, 1, 0) == 0
    assert quota.admit(day, 1) == 1
    assert quota.globals.state.startswith(f"v2:{start}:10:{start}:100:")
    assert quota.admit(day, 2) == 0
    assert quota.admit(datetime(2027, 1, 1, tzinfo=UTC), network=0) == 1


def test_rotation_cannot_reset_buckets_and_month_boundary_preserves_cooldown():
    quota = Quota()
    day = datetime(2026, 12, 31, tzinfo=UTC)
    assert quota.admit(day, 2468, 1) == 1  # 20 seconds before midnight
    tomorrow = datetime(2027, 1, 1, tzinfo=UTC)
    assert quota.admit(tomorrow, 0, 1, "b" * 32) == 0
    assert quota.admit(tomorrow, 1, 1, "b" * 32) == 1
    state = quota.globals.state
    assert quota.admit(tomorrow, 2, 2, "c" * 32) == 0
    assert quota.globals.state == state
    assert quota.admit(tomorrow, 2) == 1
    assert quota.admit(tomorrow, 3, 1, "b" * 32) == 1
    assert quota.admit(tomorrow, 4, 1, "b" * 32) == 0


@pytest.mark.parametrize("state", [None, "", "x"*8193, "v1:0:0:0:100:0", "v1:00:0:0:0:0",
                                 "v2:0:0:0:0:0:0:0:0:-:;", "v3:0:0:0:0:0"])
def test_invalid_state_fails_closed_without_writing(state):
    quota = Quota(state)
    assert quota.admit(datetime(2026, 12, 17, tzinfo=UTC)) == 0
    assert quota.globals.state == state


def test_clock_disagreement_and_state_corruption_denied():
    quota = Quota()
    day = datetime(2026, 12, 17, tzinfo=UTC)
    assert quota.admit(day, skew=-86400) == 0
    assert quota.admit(day, network=1) == 1
    state = quota.globals.state
    for broken in (state + ";", state.split(",")[0], state + state.split(":")[-1]):
        quota.globals.state = broken
        assert quota.admit(day, 1) == 0
        assert quota.globals.state == broken
