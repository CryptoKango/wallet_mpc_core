"""Exercise version inputs without mutating the checkout or downloading crates."""
import runpy
import tempfile
import unittest
from pathlib import Path


class FingerprintTests(unittest.TestCase):
    def test_workspace_bump_is_stable_but_dependency_lock_is_not(self):
        """A release bump must not trigger another bump. Upstream resolution must."""
        fingerprint = runpy.run_path(str(Path(__file__).parents[1] / "scripts/sdk-version.py"))["fingerprint"]
        with tempfile.TemporaryDirectory() as path:
            root = Path(path)
            manifest = root / "Cargo.toml"
            fingerprint.__globals__.update(ROOT=root, MANIFEST=manifest)
            (root / "rust-toolchain.toml").touch()
            bridge = root / "tools/mpc-phone-demo"
            bridge.mkdir(parents=True)
            (bridge / "Cargo.toml").touch()

            def sample(patch, dependency):
                """Hash a synthetic workspace and linked upstream release."""
                manifest.write_text(f'[workspace.package]\nversion = "0.1.{patch}"\n')
                (root / "Cargo.lock").write_text(
                    f'[[package]]\nname = "mpc-types"\nversion = "0.1.{patch}"\n'
                    f'[[package]]\nname = "mpc-external"\nversion = "{dependency}"\nsource = "registry+test"\n'
                )
                return fingerprint(manifest.read_text())

            original = sample(2, "1.0.0")
            self.assertEqual(original, sample(3, "1.0.0"))
            self.assertNotEqual(original, sample(3, "1.0.1"))


if __name__ == "__main__":
    unittest.main()
