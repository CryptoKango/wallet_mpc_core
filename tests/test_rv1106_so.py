"""Offline tests for the RV1106 packager. No hardware or cross compiler required."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import struct
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
spec = importlib.util.spec_from_file_location("rv", ROOT / "scripts/build-rv1106-so.py")
rv = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rv)


def artifact(features=None):
    return json.dumps({"reason": "compiler-artifact", "profile": {"test": False},
                       "target": {"name": "cndt_mpc_host", "crate_types": ["cdylib"]},
                       "filenames": ["/build/" + rv.LIB], "features": features or []})


class BuildTests(unittest.TestCase):
    def test_only_current_cargo_artifact(self):
        self.assertEqual(rv.cargo_library(artifact()), Path("/build") / rv.LIB)
        for data in ("", artifact() + "\n" + artifact(), artifact(["demo-share-view"]),
                     artifact().replace(".so", ".a"), artifact().replace("cdylib", "staticlib")):
            with self.subTest(data=data), self.assertRaises(ValueError):
                rv.cargo_library(data)

    def test_compiler_and_sysroot_rejected_before_build(self):
        with patch.dict(os.environ, {"RV1106_SYSROOT": "/"}), patch.object(rv.shutil, "which", return_value="/gcc"):
            for target in ("aarch64-linux-gnu", "arm-linux-musleabihf", "arm-linux-uclibcgnueabihf"):
                with patch.object(rv, "run", return_value=target), self.assertRaises(ValueError):
                    rv.cross_config(rv.PREFIX, [])

    def test_separate_rust_and_c_sysroots_and_scope_flags(self):
        with tempfile.TemporaryDirectory(prefix="board sdk ") as root, patch.dict(os.environ, {
                "RV1106_SYSROOT": root, "RV1106_LDFLAGS": "-Wl,-z,now",
                "RV1106_CFLAGS": "-mcpu=cortex-a7 -mfloat-abi=hard", "RUSTFLAGS": "host",
                "CFLAGS": "-static", "CC": "host-cc"}), patch.object(
                rv.shutil, "which", side_effect=lambda tool: "/bin/" + tool), patch.object(
                rv, "run", return_value=rv.PREFIX[:-1]):
            _, cflags, _, flags, env = rv.cross_config(rv.PREFIX, ["--sysroot=/rust"])
            croot = "--sysroot=" + str(Path(root).resolve())
            self.assertIn(croot, cflags)
            self.assertNotIn("--sysroot=/rust", cflags)
            self.assertIn("-Clink-arg=" + croot, flags)
            self.assertIn("-Clink-arg=-Wl,-z,now", flags)
            self.assertEqual(flags, env["CARGO_ENCODED_RUSTFLAGS"].split("\x1f"))
            self.assertIn("--sysroot=/rust", flags)
            self.assertTrue({"CC", "CFLAGS", "RUSTFLAGS"}.isdisjoint(env))
            self.assertTrue(env["CC_" + rv.TARGET.replace("-", "_")].endswith(rv.PREFIX + "gcc"))

    def test_package_contents_and_checksums(self):
        with tempfile.TemporaryDirectory() as tmp:
            dist = Path(tmp)
            pkg = dist / "stage" / "test-0.1.3-arm"
            (pkg / "lib").mkdir(parents=True)
            (pkg / "lib" / rv.LIB).write_bytes(b"test")
            rv.publish(pkg, dist)
            archive = dist / (pkg.name + ".tar.gz")
            self.assertEqual((dist / (archive.name + ".sha256")).read_text(),
                             f"{hashlib.sha256(archive.read_bytes()).hexdigest()}  {archive.name}\n")
            with tarfile.open(archive) as tar:
                manifest = tar.extractfile(pkg.name + "/SHA256SUMS").read().decode()
                self.assertEqual(manifest, f"{hashlib.sha256(b'test').hexdigest()}  lib/{rv.LIB}\n")


class ElfTests(unittest.TestCase):
    def setUp(self):
        self.header = bytearray(52)
        self.header[:6] = b"\x7fELF\x01\x01"
        struct.pack_into("<HH", self.header, 16, 3, 40)
        struct.pack_into("<I", self.header, 36, 0x05000400)
        self.info = f"Tag_CPU_arch: v7\n(SONAME) Library soname: [{rv.LIB}]\n(NEEDED) [libc.so.0]"
        self.exports = "FUNC GLOBAL DEFAULT 12 cndt_host_open"
        self.api = "int32_t cndt_host_open(void);"

    def test_valid_gnu_and_llvm_output(self):
        rv.validate_elf(self.header, self.info, self.exports, self.api)
        llvm = self.info.replace("Tag_CPU_arch: v7", "TagName: CPU_arch\nDescription: ARM v7")
        rv.validate_elf(self.header, llvm, self.exports, self.api)

    def test_wrong_architecture_float_abi_and_executable(self):
        for offset, value in ((4, 2), (5, 2), (16, 2), (18, 183), (37, 2)):
            bad = self.header.copy()
            bad[offset] = value
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                rv.validate_elf(bad, self.info, self.exports, self.api)

    def test_incompatible_dependencies_and_loader(self):
        for info in (self.info.replace("v7", "v8"), self.info.replace(rv.LIB, "other.so"),
                     self.info.replace("libc.so.0", "libc.so.6"), self.info + "\n(NEEDED) [libc.musl.so.1]",
                     self.info + "\nINTERP", self.info + "\n(RUNPATH) [/tmp]", self.info + "\n(TEXTREL)"):
            with self.subTest(info=info), self.assertRaises(ValueError):
                rv.validate_elf(self.header, info, self.exports, self.api)

    def test_missing_undefined_and_extra_symbols(self):
        for symbols in ("", self.exports.replace("12", "UND"),
                        self.exports + "\nFUNC GLOBAL DEFAULT 2 cndt_demo"):
            with self.subTest(symbols=symbols), self.assertRaises(ValueError):
                rv.validate_elf(self.header, self.info, symbols, self.api)


if __name__ == "__main__":
    unittest.main()
