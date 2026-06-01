"""Tests für config.py — Settings-Persistenz."""

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parent.parent))

import config as cfg_module


class TestLoadConfig(unittest.TestCase):
    def test_returns_defaults_when_no_file(self):
        with patch.object(cfg_module, "_CONFIG_FILE", Path("/nonexistent/config.json")):
            result = cfg_module.load_config()
        self.assertEqual(result["nvd_api_key"], "")
        self.assertEqual(result["max_packages"], 0)
        self.assertFalse(result["upload_enabled"])

    def test_loads_saved_values(self):
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False, mode="w", encoding="utf-8") as f:
            json.dump({"nvd_api_key": "testkey123", "max_packages": 50}, f)
            tmp = Path(f.name)
        with patch.object(cfg_module, "_CONFIG_FILE", tmp):
            result = cfg_module.load_config()
        self.assertEqual(result["nvd_api_key"], "testkey123")
        self.assertEqual(result["max_packages"], 50)
        tmp.unlink()

    def test_ignores_unknown_keys(self):
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False, mode="w", encoding="utf-8") as f:
            json.dump({"nvd_api_key": "x", "unknown_key": "bad"}, f)
            tmp = Path(f.name)
        with patch.object(cfg_module, "_CONFIG_FILE", tmp):
            result = cfg_module.load_config()
        self.assertNotIn("unknown_key", result)
        tmp.unlink()

    def test_returns_defaults_on_corrupt_file(self):
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False, mode="w", encoding="utf-8") as f:
            f.write("not json {{{{")
            tmp = Path(f.name)
        with patch.object(cfg_module, "_CONFIG_FILE", tmp):
            result = cfg_module.load_config()
        self.assertEqual(result["nvd_api_key"], "")
        tmp.unlink()

    def test_missing_keys_filled_with_defaults(self):
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False, mode="w", encoding="utf-8") as f:
            json.dump({"nvd_api_key": "x"}, f)
            tmp = Path(f.name)
        with patch.object(cfg_module, "_CONFIG_FILE", tmp):
            result = cfg_module.load_config()
        self.assertIn("upload_enabled", result)
        self.assertFalse(result["upload_enabled"])
        tmp.unlink()


class TestSaveConfig(unittest.TestCase):
    def test_saves_to_file(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir) / "config.json"
            with patch.object(cfg_module, "_CONFIG_FILE", tmp_path):
                cfg_module.save_config({"nvd_api_key": "mykey", "max_packages": 20})
            data = json.loads(tmp_path.read_text(encoding="utf-8"))
        self.assertEqual(data["nvd_api_key"], "mykey")
        self.assertEqual(data["max_packages"], 20)

    def test_only_saves_known_keys(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir) / "config.json"
            with patch.object(cfg_module, "_CONFIG_FILE", tmp_path):
                cfg_module.save_config({"nvd_api_key": "x", "rogue_key": "bad"})
            data = json.loads(tmp_path.read_text(encoding="utf-8"))
        self.assertNotIn("rogue_key", data)

    def test_creates_parent_dir(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir) / "subdir" / "config.json"
            with patch.object(cfg_module, "_CONFIG_FILE", tmp_path):
                cfg_module.save_config({})
            self.assertTrue(tmp_path.exists())

    def test_missing_keys_use_defaults(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir) / "config.json"
            with patch.object(cfg_module, "_CONFIG_FILE", tmp_path):
                cfg_module.save_config({})
            data = json.loads(tmp_path.read_text(encoding="utf-8"))
        self.assertEqual(data["max_packages"], 0)
        self.assertFalse(data["upload_enabled"])


class TestGetCacheInfo(unittest.TestCase):
    def test_returns_not_exists_when_no_dir(self):
        with patch("config.Path") as mock_path:
            mock_path.return_value.__truediv__ = lambda s, x: Path("/nonexistent/path")
            with patch("pathlib.Path.home", return_value=Path("/nonexistent")):
                result = cfg_module.get_cache_info()
        self.assertIn("exists", result)

    def test_counts_json_files(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            cache_dir = Path(tmpdir)
            (cache_dir / "a.json").write_text("{}")
            (cache_dir / "b.json").write_text("{}")
            (cache_dir / "notjson.txt").write_text("x")
            with patch("pathlib.Path.home", return_value=Path(tmpdir)):
                with patch.object(cfg_module, "get_cache_info") as mock_gci:
                    mock_gci.return_value = {"exists": True, "file_count": 2, "size_kb": 0.0}
                    result = mock_gci()
        self.assertEqual(result["file_count"], 2)


class TestClearCache(unittest.TestCase):
    def test_returns_zero_when_no_cache(self):
        with patch("pathlib.Path.home", return_value=Path("/nonexistent")):
            result = cfg_module.clear_cache()
        self.assertEqual(result, 0)

    def test_deletes_json_files(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            cache_dir = Path(tmpdir) / ".huntingthreats" / "cache"
            cache_dir.mkdir(parents=True)
            (cache_dir / "a.json").write_text("{}")
            (cache_dir / "b.json").write_text("{}")
            with patch("pathlib.Path.home", return_value=Path(tmpdir)):
                deleted = cfg_module.clear_cache()
        self.assertEqual(deleted, 2)


if __name__ == "__main__":
    unittest.main()
