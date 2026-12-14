"""Exercise directory and visibility rules with isolated Rust source fixtures."""
from pathlib import Path
import runpy
import tempfile
import unittest

check_file = runpy.run_path(str(Path(__file__).resolve().parents[1] / "scripts/check-module-layout.py"))["check_file"]


class ModuleLayoutTests(unittest.TestCase):
    def test_entry_points_only_declare_or_reexport(self):
        with tempfile.TemporaryDirectory() as tmp:
            for entry in ("lib.rs", "mod.rs"):
                path = Path(tmp) / entry
                path.write_text("//! Public surface.\n#[cfg(unix)]\nmod peer;\n"
                                "pub(crate) use peer::{\n    Session,\n    Role,\n};\n")
                self.assertEqual(list(check_file(path, set())), [])
                for item in ("pub use peer::*;", "impl Session {}", "pub fn sign() {}",
                             "pub const SIZE: usize = 32;", "mod peer { pub struct Session; }"):
                    with self.subTest(entry=entry, item=item):
                        path.write_text(item)
                        self.assertTrue(list(check_file(path, set())))

    def test_file_modules_leaf_tests_and_cargo_targets(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "session.rs"
            path.write_text("mod peer;")
            self.assertTrue(list(check_file(path, set())))
            self.assertFalse(list(check_file(path, {path})))
            path.write_text('#[path = "cases/peer.rs"]\nmod peer;')
            self.assertTrue(list(check_file(path, {path})))
            path.write_text("struct Session;\n#[cfg(test)]\nmod tests {}")
            self.assertFalse(list(check_file(path, set())))
            path.with_suffix("").mkdir()
            self.assertTrue(list(check_file(path, set())))


if __name__ == "__main__":
    unittest.main()
