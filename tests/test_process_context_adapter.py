"""Tests fuer hunting/process_context_adapter.py.

Prueft die Umwandlung von ProcessContext-Objekten in CollectedArtifact-Objekte.
"""

from __future__ import annotations

import unittest

from collectors.base_collector import CollectedArtifact
from collectors.process_enrichment import ProcessContext
from hunting.process_context_adapter import (
    _format_process_value,
    process_context_to_artifacts,
)


def _make_context(
    pid: int = 1234,
    name: str = "test.exe",
    exe_path: str = r"C:\test.exe",
    is_signed: bool = False,
    signer: str = "",
    parent_name: str = "explorer.exe",
    command_line: str = "test.exe --flag",
    user: str = "Admin",
    connection_info: str = "ESTABLISHED 1.2.3.4:50000 -> 8.8.8.8:443",
) -> ProcessContext:
    return ProcessContext(
        pid=pid, name=name, exe_path=exe_path, sha256="deadbeef",
        is_signed=is_signed, signer=signer, command_line=command_line,
        parent_pid=10, parent_name=parent_name, parent_exe_path="",
        user=user, start_time="2026-05-25T12:00:00",
        is_system_path=False, is_user_path=False,
        connection_info=connection_info,
    )


class TestFormatProcessValue(unittest.TestCase):

    def test_contains_all_fields(self):
        ctx = _make_context(name="evil.exe", is_signed=False, signer="",
                            parent_name="cmd.exe", user="Admin")
        value = _format_process_value(ctx)
        self.assertIn("pid:1234", value)
        self.assertIn("signed:False", value)
        self.assertIn("parent:cmd.exe", value)
        self.assertIn("user:Admin", value)
        self.assertIn("path:", value)
        self.assertIn("connection:", value)

    def test_signed_process_shows_true(self):
        ctx = _make_context(is_signed=True, signer="Google LLC")
        value = _format_process_value(ctx)
        self.assertIn("signed:True", value)
        self.assertIn("signer:Google LLC", value)

    def test_pipe_separated(self):
        ctx = _make_context()
        value = _format_process_value(ctx)
        parts = value.split("|")
        self.assertGreaterEqual(len(parts), 9)


class TestProcessContextToArtifacts(unittest.TestCase):

    def test_empty_list_returns_empty(self):
        self.assertEqual(process_context_to_artifacts([]), [])

    def test_signed_process_creates_one_artifact(self):
        ctx = _make_context(is_signed=True, signer="Microsoft")
        result = process_context_to_artifacts([ctx])
        # Signierter Prozess: nur process_context, kein unsigned_network_process
        types = [a.artifact_type for a in result]
        self.assertEqual(types, ["process_context"])

    def test_unsigned_process_creates_two_artifacts(self):
        ctx = _make_context(is_signed=False)
        result = process_context_to_artifacts([ctx])
        types = [a.artifact_type for a in result]
        self.assertIn("process_context", types)
        self.assertIn("unsigned_network_process", types)
        self.assertEqual(len(result), 2)

    def test_artifact_source_is_process(self):
        ctx = _make_context()
        result = process_context_to_artifacts([ctx])
        for artifact in result:
            self.assertEqual(artifact.source, "process")

    def test_artifact_name_is_process_name(self):
        ctx = _make_context(name="chrome.exe")
        result = process_context_to_artifacts([ctx])
        self.assertEqual(result[0].name, "chrome.exe")

    def test_artifact_raw_ref_is_exe_path(self):
        ctx = _make_context(exe_path=r"C:\Program Files\test.exe")
        result = process_context_to_artifacts([ctx])
        self.assertEqual(result[0].raw_ref, r"C:\Program Files\test.exe")

    def test_artifact_raw_ref_none_when_no_path(self):
        ctx = _make_context(exe_path="")
        result = process_context_to_artifacts([ctx])
        self.assertIsNone(result[0].raw_ref)

    def test_artifact_value_is_parseable(self):
        ctx = _make_context(pid=42, is_signed=False, parent_name="cmd.exe")
        result = process_context_to_artifacts([ctx])
        value = result[0].value
        self.assertIn("pid:42", value)
        self.assertIn("signed:False", value)
        self.assertIn("parent:cmd.exe", value)

    def test_multiple_contexts(self):
        ctxs = [
            _make_context(pid=1, name="a.exe", is_signed=True, signer="X"),
            _make_context(pid=2, name="b.exe", is_signed=False),
            _make_context(pid=3, name="c.exe", is_signed=False),
        ]
        result = process_context_to_artifacts(ctxs)
        # a.exe: 1 artifact, b.exe: 2, c.exe: 2 = 5 total
        self.assertEqual(len(result), 5)

    def test_fallback_name_when_empty(self):
        ctx = _make_context(pid=99, name="")
        result = process_context_to_artifacts([ctx])
        self.assertEqual(result[0].name, "pid:99")

    def test_all_artifacts_are_collected_artifact(self):
        ctx = _make_context()
        result = process_context_to_artifacts([ctx])
        for artifact in result:
            self.assertIsInstance(artifact, CollectedArtifact)

    def test_timestamp_is_set(self):
        ctx = _make_context()
        result = process_context_to_artifacts([ctx])
        for artifact in result:
            self.assertTrue(len(artifact.timestamp) > 0)


if __name__ == "__main__":
    unittest.main()
