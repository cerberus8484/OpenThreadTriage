"""Tests fuer collectors/process_enrichment.py.

Alle externen Abhaengigkeiten (psutil, subprocess, hashlib.sha256 File-I/O)
werden per Mock ersetzt — kein echtes System noetig.
"""

from __future__ import annotations

import unittest
from dataclasses import asdict
from unittest.mock import MagicMock, mock_open, patch

from collectors.process_enrichment import (
    ProcessContext,
    _check_signature,
    _classify_path,
    _format_connection_info,
    _hash_file,
    enrich_network_processes,
)


class TestProcessContext(unittest.TestCase):
    """ProcessContext ist frozen und enthaelt alle erwarteten Felder."""

    def test_frozen(self):
        ctx = ProcessContext(
            pid=1, name="test", exe_path="", sha256="", is_signed=False,
            signer="", command_line="", parent_pid=0, parent_name="",
            parent_exe_path="", user="", start_time="", is_system_path=False,
            is_user_path=False, connection_info="",
        )
        with self.assertRaises(AttributeError):
            ctx.pid = 99  # type: ignore[misc]

    def test_all_fields_present(self):
        ctx = ProcessContext(
            pid=42, name="chrome.exe", exe_path="C:\\chrome.exe",
            sha256="abc123", is_signed=True, signer="Google LLC",
            command_line="chrome.exe --no-sandbox", parent_pid=10,
            parent_name="explorer.exe", parent_exe_path="C:\\explorer.exe",
            user="Admin", start_time="2026-05-25T12:00:00",
            is_system_path=True, is_user_path=False,
            connection_info="ESTABLISHED 1.2.3.4:443 -> 5.6.7.8:443",
        )
        d = asdict(ctx)
        self.assertEqual(d["pid"], 42)
        self.assertEqual(d["name"], "chrome.exe")
        self.assertEqual(d["signer"], "Google LLC")


class TestHashFile(unittest.TestCase):

    def test_empty_path_returns_empty(self):
        self.assertEqual(_hash_file(""), "")

    @patch("builtins.open", side_effect=PermissionError("no access"))
    def test_permission_error_returns_empty(self, _):
        self.assertEqual(_hash_file("C:\\secret.exe"), "")

    @patch("builtins.open", side_effect=FileNotFoundError)
    def test_file_not_found_returns_empty(self, _):
        self.assertEqual(_hash_file("C:\\missing.exe"), "")

    @patch("builtins.open", mock_open(read_data=b"test_content"))
    def test_valid_file_returns_hash(self):
        import hashlib
        expected = hashlib.sha256(b"test_content").hexdigest()
        result = _hash_file("C:\\test.exe")
        self.assertEqual(result, expected)


class TestCheckSignature(unittest.TestCase):

    def test_empty_path_returns_false(self):
        is_signed, signer = _check_signature("")
        self.assertFalse(is_signed)
        self.assertEqual(signer, "")

    @patch("collectors.process_enrichment.subprocess.run")
    def test_valid_signature(self, mock_run):
        mock_run.return_value = MagicMock(
            returncode=0,
            stdout="Valid|CN=Microsoft Corporation, O=Microsoft\n",
        )
        is_signed, signer = _check_signature("C:\\test.exe")
        self.assertTrue(is_signed)
        self.assertEqual(signer, "Microsoft Corporation")

    @patch("collectors.process_enrichment.subprocess.run")
    def test_invalid_signature(self, mock_run):
        mock_run.return_value = MagicMock(
            returncode=0,
            stdout="NotSigned|\n",
        )
        is_signed, signer = _check_signature("C:\\test.exe")
        self.assertFalse(is_signed)

    @patch("collectors.process_enrichment.subprocess.run",
           side_effect=OSError("pwsh not found"))
    def test_os_error_returns_false(self, _):
        is_signed, signer = _check_signature("C:\\test.exe")
        self.assertFalse(is_signed)
        self.assertEqual(signer, "")

    @patch("collectors.process_enrichment.subprocess.run")
    def test_no_pipe_in_output(self, mock_run):
        mock_run.return_value = MagicMock(returncode=0, stdout="garbage")
        is_signed, signer = _check_signature("C:\\test.exe")
        self.assertFalse(is_signed)

    @patch("collectors.process_enrichment.subprocess.run")
    def test_nonzero_returncode(self, mock_run):
        mock_run.return_value = MagicMock(returncode=1, stdout="")
        is_signed, signer = _check_signature("C:\\test.exe")
        self.assertFalse(is_signed)


class TestClassifyPath(unittest.TestCase):

    def test_empty_path(self):
        is_sys, is_usr = _classify_path("")
        self.assertFalse(is_sys)
        self.assertFalse(is_usr)

    def test_system_path_program_files(self):
        is_sys, is_usr = _classify_path(r"C:\Program Files\Chrome\chrome.exe")
        self.assertTrue(is_sys)
        self.assertFalse(is_usr)

    def test_system_path_windows(self):
        is_sys, is_usr = _classify_path(r"C:\Windows\System32\svchost.exe")
        self.assertTrue(is_sys)
        self.assertFalse(is_usr)

    def test_user_path_appdata(self):
        is_sys, is_usr = _classify_path(
            r"C:\Users\Admin\AppData\Local\Discord\discord.exe"
        )
        self.assertFalse(is_sys)
        self.assertTrue(is_usr)

    def test_user_path_downloads(self):
        is_sys, is_usr = _classify_path(r"C:\Users\Admin\Downloads\setup.exe")
        self.assertFalse(is_sys)
        self.assertTrue(is_usr)

    def test_user_path_temp(self):
        is_sys, is_usr = _classify_path(r"C:\Users\Admin\AppData\Local\Temp\evil.exe")
        self.assertFalse(is_sys)
        self.assertTrue(is_usr)

    def test_other_path(self):
        is_sys, is_usr = _classify_path(r"D:\Games\game.exe")
        self.assertFalse(is_sys)
        self.assertFalse(is_usr)


class TestFormatConnectionInfo(unittest.TestCase):

    def test_established_connection(self):
        conn = {
            "status": "ESTABLISHED",
            "local_addr": "192.168.1.20:51522",
            "remote_ip": "142.250.185.110",
            "remote_port": 443,
        }
        result = _format_connection_info(conn)
        self.assertEqual(result, "ESTABLISHED 192.168.1.20:51522 -> 142.250.185.110:443")

    def test_listen_connection(self):
        conn = {
            "status": "LISTEN",
            "local_addr": "0.0.0.0:3389",
            "remote_ip": "",
            "remote_port": 0,
        }
        result = _format_connection_info(conn)
        self.assertEqual(result, "LISTEN 0.0.0.0:3389")

    def test_empty_dict(self):
        result = _format_connection_info({})
        self.assertEqual(result, " ")


class TestEnrichNetworkProcesses(unittest.TestCase):

    def test_empty_list_returns_empty(self):
        self.assertEqual(enrich_network_processes([]), [])

    @patch("collectors.process_enrichment._check_signature", return_value=(False, ""))
    @patch("collectors.process_enrichment._hash_file", return_value="deadbeef")
    def test_single_connection_creates_context(self, mock_hash, mock_sig):
        mock_proc = MagicMock()
        mock_proc.name.return_value = "evil.exe"
        mock_proc.exe.return_value = r"C:\Users\Admin\Downloads\evil.exe"
        mock_proc.cmdline.return_value = ["evil.exe", "--flag"]
        mock_proc.username.return_value = "Admin"
        mock_proc.create_time.return_value = 1748188800.0  # fixed timestamp
        mock_parent = MagicMock()
        mock_parent.pid = 10
        mock_parent.name.return_value = "cmd.exe"
        mock_parent.exe.return_value = r"C:\Windows\System32\cmd.exe"
        mock_proc.parent.return_value = mock_parent

        mock_psutil = MagicMock()
        mock_psutil.Process.return_value = mock_proc
        mock_psutil.NoSuchProcess = type("NoSuchProcess", (Exception,), {})
        mock_psutil.AccessDenied = type("AccessDenied", (Exception,), {})

        with patch.dict("sys.modules", {"psutil": mock_psutil}):
            conn = {
                "pid": 1234,
                "process": "evil.exe",
                "proc_exe": r"C:\Users\Admin\Downloads\evil.exe",
                "status": "ESTABLISHED",
                "local_addr": "192.168.1.20:51522",
                "remote_ip": "142.250.185.110",
                "remote_port": 443,
            }
            result = enrich_network_processes([conn])

        self.assertEqual(len(result), 1)
        ctx = result[0]
        self.assertEqual(ctx.pid, 1234)
        self.assertEqual(ctx.name, "evil.exe")
        self.assertEqual(ctx.sha256, "deadbeef")
        self.assertFalse(ctx.is_signed)
        self.assertEqual(ctx.parent_name, "cmd.exe")
        self.assertTrue(ctx.is_user_path)
        self.assertFalse(ctx.is_system_path)
        self.assertIn("ESTABLISHED", ctx.connection_info)

    @patch("collectors.process_enrichment._check_signature", return_value=(False, ""))
    @patch("collectors.process_enrichment._hash_file", return_value="")
    def test_duplicate_pid_deduplicated(self, mock_hash, mock_sig):
        mock_proc = MagicMock()
        mock_proc.name.return_value = "chrome.exe"
        mock_proc.exe.return_value = r"C:\Program Files\Google\Chrome\chrome.exe"
        mock_proc.cmdline.return_value = ["chrome.exe"]
        mock_proc.username.return_value = "Admin"
        mock_proc.create_time.return_value = 1748188800.0
        mock_proc.parent.return_value = None

        mock_psutil = MagicMock()
        mock_psutil.Process.return_value = mock_proc
        mock_psutil.NoSuchProcess = type("NoSuchProcess", (Exception,), {})
        mock_psutil.AccessDenied = type("AccessDenied", (Exception,), {})

        with patch.dict("sys.modules", {"psutil": mock_psutil}):
            conns = [
                {"pid": 100, "process": "chrome.exe", "proc_exe": "", "status": "ESTABLISHED",
                 "local_addr": "1:2", "remote_ip": "1.2.3.4", "remote_port": 443},
                {"pid": 100, "process": "chrome.exe", "proc_exe": "", "status": "ESTABLISHED",
                 "local_addr": "1:3", "remote_ip": "5.6.7.8", "remote_port": 443},
            ]
            result = enrich_network_processes(conns)

        self.assertEqual(len(result), 1)

    def test_pid_zero_skipped(self):
        conns = [{"pid": 0, "process": "", "proc_exe": "", "status": "LISTEN",
                  "local_addr": "", "remote_ip": "", "remote_port": 0}]
        self.assertEqual(enrich_network_processes(conns), [])

    def test_pid_none_skipped(self):
        conns = [{"process": "test", "proc_exe": "", "status": "LISTEN",
                  "local_addr": "", "remote_ip": "", "remote_port": 0}]
        self.assertEqual(enrich_network_processes(conns), [])

    @patch("collectors.process_enrichment._check_signature", return_value=(True, "Google"))
    @patch("collectors.process_enrichment._hash_file", return_value="abc")
    def test_signed_process_detected(self, mock_hash, mock_sig):
        mock_proc = MagicMock()
        mock_proc.name.return_value = "chrome.exe"
        mock_proc.exe.return_value = r"C:\Program Files\chrome.exe"
        mock_proc.cmdline.return_value = []
        mock_proc.username.return_value = ""
        mock_proc.create_time.return_value = 1748188800.0
        mock_proc.parent.return_value = None

        mock_psutil = MagicMock()
        mock_psutil.Process.return_value = mock_proc
        mock_psutil.NoSuchProcess = type("NoSuchProcess", (Exception,), {})
        mock_psutil.AccessDenied = type("AccessDenied", (Exception,), {})

        with patch.dict("sys.modules", {"psutil": mock_psutil}):
            conns = [{"pid": 50, "process": "chrome.exe", "proc_exe": "",
                      "status": "ESTABLISHED", "local_addr": "1:2",
                      "remote_ip": "1.2.3.4", "remote_port": 443}]
            result = enrich_network_processes(conns)

        self.assertEqual(len(result), 1)
        self.assertTrue(result[0].is_signed)
        self.assertEqual(result[0].signer, "Google")

    @patch("collectors.process_enrichment._check_signature", return_value=(False, ""))
    @patch("collectors.process_enrichment._hash_file", return_value="")
    def test_access_denied_uses_fallback(self, mock_hash, mock_sig):
        """Wenn psutil AccessDenied wirft, Fallback auf conn-Dict."""
        NoSuchProcess = type("NoSuchProcess", (Exception,), {})
        AccessDenied = type("AccessDenied", (Exception,), {})

        mock_psutil = MagicMock()
        mock_psutil.Process.side_effect = AccessDenied("access denied")
        mock_psutil.NoSuchProcess = NoSuchProcess
        mock_psutil.AccessDenied = AccessDenied

        with patch.dict("sys.modules", {"psutil": mock_psutil}):
            conns = [{"pid": 99, "process": "mystery.exe",
                      "proc_exe": r"C:\mystery.exe",
                      "status": "ESTABLISHED", "local_addr": "1:2",
                      "remote_ip": "1.2.3.4", "remote_port": 443}]
            result = enrich_network_processes(conns)

        self.assertEqual(len(result), 1)
        self.assertEqual(result[0].name, "mystery.exe")
        self.assertEqual(result[0].exe_path, r"C:\mystery.exe")


if __name__ == "__main__":
    unittest.main()
