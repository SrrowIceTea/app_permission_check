import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from core.static import toolchain

class ToolDiscoveryTest(unittest.TestCase):
    def test_missing_jadx_does_not_hide_java_home(self):
        with TemporaryDirectory() as tmp, patch.dict(os.environ, {"JAVA_HOME":tmp}), patch.object(
                toolchain, "jadx_home", side_effect=toolchain.MissingTool("missing")):
            exe = Path(tmp)/"bin"/"java.exe"
            exe.parent.mkdir()
            exe.touch()
            self.assertEqual(toolchain.java(), str(exe))

    def test_managed_install_without_overrides(self):
        with TemporaryDirectory() as tmp, patch.dict(os.environ, {"LOCALAPPDATA":tmp, "VSCAN_JADX":""}), patch.object(toolchain,"_probe",return_value=None):
            jar = Path(tmp)/"Programs"/"VScanner"/"jadx-1.5.3"/"lib"/"jadx-1.5.3-all.jar"
            jar.parent.mkdir(parents=True)
            jar.touch()
            self.assertEqual(toolchain.jadx_jar(),jar)
