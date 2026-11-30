import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from memomind_bridge import credentials, hermes_setup, wire


class HermesProfileInitializationTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.original_home = self.root / "existing-hermes"
        self.original_home.mkdir()
        self.original_config = self.original_home / "config.yaml"
        self.original_config.write_text("original Hermes settings\n")
        self.enterContext(patch.dict(os.environ, {
            "XDG_CONFIG_HOME": str(self.root / "config"),
            "XDG_STATE_HOME": str(self.root / "state"),
            "HERMES_HOME": str(self.original_home),
            "MEMOMIND_HERMES_KEY": "deliberate-environment-override",
        }))
        self.profile = self.root / "state" / credentials.NAMESPACE / "profiles" / "memomindone"

    def test_creates_private_loopback_profile_with_only_its_own_key(self):
        self.assertEqual(hermes_setup.initialize_profile(port=8645), self.profile)
        config = json.loads((self.profile / "config.yaml").read_text())
        self.assertEqual(config["gateway"], {
            "standalone": True,
            "api_server": {"enabled": True, "host": "127.0.0.1", "port": 8645, "max_concurrent_runs": 1},
        })
        self.assertEqual(config["platform_toolsets"], {"api_server": ["no_mcp"]})
        self.assertEqual(config["mcp_servers"], {})
        self.assertEqual(config["display"], {"show_reasoning": False, "tool_progress": "off"})
        key = credentials.read_token(credentials.config_dir(), "hermes")
        self.assertTrue(wire.matches(wire.TOKEN, key))
        self.assertTrue((self.profile / ".env").read_text() == f"API_SERVER_KEY={key}\n")
        for directory in (self.profile, self.profile.parent, self.profile.parent.parent):
            self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700)
        for path in (self.profile / "config.yaml", self.profile / ".env"):
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(self.original_config.read_text(), "original Hermes settings\n")

    def test_does_not_change_an_existing_profile_or_reapply_new_port(self):
        hermes_setup.initialize_profile()
        configuration = self.profile / "config.yaml"
        configuration.write_text("user model settings\n")
        original_auth = (self.profile / ".env").read_bytes()
        with self.assertRaises(FileExistsError):
            hermes_setup.initialize_profile(port=8644)
        self.assertEqual(configuration.read_text(), "user model settings\n")
        self.assertTrue((self.profile / ".env").read_bytes() == original_auth)

    def test_refuses_profile_symlink(self):
        self.profile.parent.parent.mkdir(mode=0o700, parents=True)
        self.profile.parent.mkdir(mode=0o700)
        self.profile.symlink_to(self.original_home, target_is_directory=True)
        with self.assertRaises(PermissionError):
            hermes_setup.initialize_profile()
        self.assertTrue(self.profile.is_symlink())
        self.assertEqual(self.original_config.read_text(), "original Hermes settings\n")
        self.assertFalse((self.original_home / ".env").exists())

    def test_refuses_insecure_namespace_or_profile_file(self):
        self.profile.parent.parent.mkdir(mode=0o700, parents=True)
        self.profile.parent.parent.chmod(0o755)
        with self.assertRaises(PermissionError):
            hermes_setup.initialize_profile()
        self.profile.parent.parent.chmod(0o700)
        hermes_setup.initialize_profile()
        (self.profile / ".env").chmod(0o640)
        with self.assertRaises(PermissionError):
            hermes_setup.initialize_profile()

    def test_profile_write_failure_can_be_retried(self):
        open_file = os.open

        def open_without_profile_env(path, *args, **kwargs):
            if Path(path) == self.profile / ".env":
                raise OSError("synthetic write error")
            return open_file(path, *args, **kwargs)

        with patch.object(os, "open", side_effect=open_without_profile_env), self.assertRaises(OSError):
            hermes_setup.initialize_profile()
        self.assertFalse(self.profile.exists())
        self.assertEqual(hermes_setup.initialize_profile(), self.profile)

    def test_invalid_port_does_not_create_files(self):
        for port in (0, 65536, True, "8643"):
            with self.subTest(port=port), self.assertRaises(ValueError):
                hermes_setup.initialize_profile(port=port)
        self.assertFalse((self.root / "config").exists())
        self.assertFalse((self.root / "state").exists())
