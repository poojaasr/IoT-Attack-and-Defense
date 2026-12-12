"""Replay protection: duplicates, out-of-order counters, invalid types, state safety."""
from __future__ import annotations

import json

import pytest

from security.replay_protection import (
    PersistentReplayProtector, ReplayError, ReplayProtector, ReplayStateError,
)


def _reason(protector, device, counter, method="check") -> str:
    with pytest.raises(ReplayError) as info:
        getattr(protector, method)(device, counter)
    return info.value.code


def test_increasing_counters_are_accepted():
    protector = ReplayProtector()
    for counter in (1, 2, 3, 10, 11):
        assert protector.check("d1", counter) == counter
        protector.commit("d1", counter)
    assert protector.last_counter("d1") == 11


def test_duplicate_counter_is_rejected():
    protector = ReplayProtector()
    protector.commit("d1", 5)
    assert _reason(protector, "d1", 5) == "replay.duplicate_counter"


def test_out_of_order_counter_is_rejected():
    protector = ReplayProtector()
    protector.commit("d1", 5)
    assert _reason(protector, "d1", 4) == "replay.counter_out_of_order"
    assert _reason(protector, "d1", 1) == "replay.counter_out_of_order"


@pytest.mark.parametrize("value", ["1", 1.0, 2.5, None, [1], {"a": 1}, b"1"])
def test_invalid_counter_type_is_rejected(value):
    assert _reason(ReplayProtector(), "d1", value) == "replay.invalid_counter_type"


@pytest.mark.parametrize("value", [True, False])
def test_boolean_counter_is_rejected(value):
    assert _reason(ReplayProtector(), "d1", value) == "replay.invalid_counter_type"


@pytest.mark.parametrize("value", [0, -1, 2**63])
def test_out_of_range_counter_is_rejected(value):
    assert _reason(ReplayProtector(), "d1", value) == "replay.invalid_counter_value"


def test_check_never_changes_state():
    protector = ReplayProtector()
    protector.check("d1", 7)
    assert protector.last_counter("d1") is None


def test_rejected_messages_never_advance_the_counter():
    protector = ReplayProtector()
    protector.commit("d1", 5)
    for bad in (5, 4, "9", True, 0, 2**70):
        with pytest.raises(ReplayError):
            protector.check("d1", bad)
        with pytest.raises(ReplayError):
            protector.commit("d1", bad)
    assert protector.last_counter("d1") == 5


def test_stale_commit_cannot_move_the_counter_backwards():
    protector = ReplayProtector()
    protector.commit("d1", 10)
    assert _reason(protector, "d1", 3, method="commit") == "replay.counter_out_of_order"
    assert protector.last_counter("d1") == 10


def test_devices_are_tracked_independently():
    protector = ReplayProtector()
    protector.commit("d1", 50)
    assert protector.check("d2", 1) == 1


def test_persistent_counters_survive_a_restart(tmp_path):
    state = tmp_path / "state.json"
    first = PersistentReplayProtector(state)
    first.commit("d1", 8)
    second = PersistentReplayProtector(state)  # simulates a gateway restart
    assert second.last_counter("d1") == 8
    assert _reason(second, "d1", 8) == "replay.duplicate_counter"


def test_in_memory_protector_forgets_after_restart():
    """Documented limitation: a new in-memory protector accepts an old counter again."""
    ReplayProtector().commit("d1", 8)
    assert ReplayProtector().check("d1", 8) == 8


@pytest.mark.parametrize("content", ["not json", "[]", '{"counters": {"d1": "x"}}', '{"counters": {"d1": true}}'])
def test_corrupt_state_file_fails_closed(tmp_path, content):
    state = tmp_path / "state.json"
    state.write_text(content, encoding="utf-8")
    with pytest.raises(ReplayStateError):
        PersistentReplayProtector(state)


def test_state_file_contains_only_counters(tmp_path):
    state = tmp_path / "state.json"
    PersistentReplayProtector(state).commit("d1", 3)
    assert json.loads(state.read_text(encoding="utf-8")) == {"version": 1, "counters": {"d1": 3}}


def test_failed_save_still_blocks_replay_in_memory(tmp_path):
    blocker = tmp_path / "blocker"
    blocker.write_text("a file, so the state directory cannot be created", encoding="utf-8")
    protector = PersistentReplayProtector(blocker / "state.json")
    with pytest.raises(ReplayStateError):
        protector.commit("d1", 4)
    assert _reason(protector, "d1", 4) == "replay.duplicate_counter"
