#!/usr/bin/env python3
"""Tests fuer triage_launcher.py — Web-GUI-Integration (Commit 17).

Testet:
- MENU_ITEMS enthaelt Web-GUI-Eintrag [7]
- WEB_APP_PY zeigt auf existierende Datei
- WEB_GUI_URL ist korrekte lokale URL
- start_web_gui() behandelt fehlende web_app.py graceful
- start_web_gui() startet Prozess und oeffnet Browser
"""

import sys
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).parent.parent))

import triage_launcher as launcher


class TestLauncherConstants(unittest.TestCase):
    """Konstanten und Menuestruktur."""

    def test_web_app_py_constant_points_to_web_app(self):
        """WEB_APP_PY muss auf web_app.py zeigen."""
        self.assertEqual(launcher.WEB_APP_PY.name, "web_app.py")

    def test_web_app_py_file_exists(self):
        """web_app.py muss tatsaechlich existieren."""
        self.assertTrue(
            launcher.WEB_APP_PY.exists(),
            f"web_app.py nicht gefunden: {launcher.WEB_APP_PY}",
        )

    def test_web_gui_url_is_localhost(self):
        """WEB_GUI_URL muss auf localhost:5000 zeigen."""
        self.assertIn("127.0.0.1", launcher.WEB_GUI_URL)
        self.assertIn("5000", launcher.WEB_GUI_URL)

    def test_menu_contains_web_gui_entry(self):
        """MENU_ITEMS muss einen Eintrag mit Key '7' enthalten."""
        keys = [item[0] for item in launcher.MENU_ITEMS]
        self.assertIn("7", keys, "Kein [7] Web-GUI Eintrag in MENU_ITEMS")

    def test_web_gui_menu_entry_has_description(self):
        """Web-GUI Eintrag muss einen nicht-leeren Titel und Beschreibung haben."""
        entry = next((i for i in launcher.MENU_ITEMS if i[0] == "7"), None)
        self.assertIsNotNone(entry, "Kein [7]-Eintrag gefunden")
        title, desc = entry[1], entry[2]
        self.assertTrue(title, "Titel des [7]-Eintrags darf nicht leer sein")
        self.assertTrue(desc,  "Beschreibung des [7]-Eintrags darf nicht leer sein")

    def test_menu_still_has_zero_exit(self):
        """[0] Beenden muss weiterhin vorhanden sein."""
        keys = [item[0] for item in launcher.MENU_ITEMS]
        self.assertIn("0", keys)


class TestStartWebGui(unittest.TestCase):
    """start_web_gui() — Verhalten mit und ohne web_app.py."""

    def test_start_web_gui_aborts_if_web_app_missing(self):
        """Wenn WEB_APP_PY nicht existiert → Fehlermeldung, kein Crash."""
        with patch.object(launcher, "WEB_APP_PY", Path("/nonexistent/web_app.py")), \
             patch("builtins.input", return_value=""), \
             patch("builtins.print"):
            # Darf nicht crashen
            try:
                launcher.start_web_gui()
            except Exception as exc:  # noqa: BLE001
                self.fail(f"start_web_gui() hat Exception geworfen: {exc}")

    def test_start_web_gui_launches_subprocess(self):
        """start_web_gui() startet web_app.py als Subprocess."""
        mock_proc = MagicMock()
        mock_proc.wait.return_value = 0

        with patch("subprocess.Popen", return_value=mock_proc) as mock_popen, \
             patch("webbrowser.open"), \
             patch("time.sleep"), \
             patch("builtins.input", return_value=""), \
             patch("builtins.print"):
            launcher.start_web_gui()

        mock_popen.assert_called_once()
        call_args = mock_popen.call_args[0][0]
        self.assertIn("web_app.py", " ".join(str(a) for a in call_args))

    def test_start_web_gui_opens_browser(self):
        """start_web_gui() oeffnet den Browser mit der Web-GUI-URL."""
        mock_proc = MagicMock()
        mock_proc.wait.return_value = 0

        with patch("subprocess.Popen", return_value=mock_proc), \
             patch("webbrowser.open") as mock_open, \
             patch("time.sleep"), \
             patch("builtins.input", return_value=""), \
             patch("builtins.print"):
            launcher.start_web_gui()

        mock_open.assert_called_once_with(launcher.WEB_GUI_URL)

    def test_start_web_gui_terminates_on_keyboard_interrupt(self):
        """Strg+C → Prozess wird sauber beendet, kein Crash."""
        mock_proc = MagicMock()
        # Erster wait() → KeyboardInterrupt; wait(timeout=3) im except → Normal
        mock_proc.wait.side_effect = [KeyboardInterrupt, None]

        with patch("subprocess.Popen", return_value=mock_proc), \
             patch("webbrowser.open"), \
             patch("time.sleep"), \
             patch("builtins.input", return_value=""), \
             patch("builtins.print"):
            try:
                launcher.start_web_gui()
            except KeyboardInterrupt:
                self.fail("KeyboardInterrupt wurde nicht behandelt")

        mock_proc.terminate.assert_called_once()


if __name__ == "__main__":
    unittest.main()
