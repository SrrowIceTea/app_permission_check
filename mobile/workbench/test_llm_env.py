import os
import unittest
from unittest.mock import patch

from mobile.ai import llm_client


class WorkbenchConfigTest(unittest.TestCase):
    def test_environment_only_never_reads_files(self):
        env = {"VSCAN_LLM_API_KEY": "test-value", "VSCAN_LLM_MODEL": "custom",
               "VSCAN_LLM_BASE_URL": "https://example.invalid/v1"}
        with patch.dict(os.environ, env, clear=True), patch("pathlib.Path.exists", side_effect=AssertionError):
            cfg = llm_client.load_config(env_only=True)
            self.assertEqual((cfg["api_key"], cfg["base_url"], cfg["model"]),
                             ("test-value", env["VSCAN_LLM_BASE_URL"], "custom"))
            del os.environ["VSCAN_LLM_API_KEY"]
            with self.assertRaisesRegex(llm_client.ConfigError, "VSCAN_LLM_API_KEY"):
                llm_client.load_config(env_only=True)
