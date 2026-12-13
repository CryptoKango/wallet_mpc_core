"""Mobile package invariants, independent of the local Xcode and Android NDK."""
import importlib.util
import os
from pathlib import Path
import struct
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import package_phone_example as demo
import mobile_targets as targets

spec = importlib.util.spec_from_file_location("mobile", ROOT / "scripts/build-mobile-sdk.py")
mobile = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mobile)


class MobileTests(unittest.TestCase):
    def test_demo_preserves_existing_target_selection_and_paths(self):
        mac = "aarch64-apple-darwin"
        self.assertEqual(demo.targets_for([], mac), [mac, *targets.ANDROID, *targets.IOS])
        self.assertEqual(demo.targets_for(["ios", "aarch64-apple-ios"], mac), list(targets.IOS))
        self.assertEqual(demo.targets_for(["android", "host"], mac), [*targets.ANDROID, mac])
        self.assertEqual(demo.targets_for(["armv7-linux-androideabi"], mac), ["armv7-linux-androideabi"])
        self.assertEqual(demo.profile("0")[1], Path("dist/mpc-phone-example/native"))
        self.assertEqual(demo.profile("1")[1], Path("dist/mpc-phone-example-inspection/native"))
        self.assertNotEqual(demo.profile("0")[2], demo.profile("1")[2])
        with self.assertRaises(ValueError):
            demo.targets_for(["unknown"], mac)

    def test_no_test_exports_or_inspection_profile(self):
        mobile.check_exports("_cndt_host_open", {"cndt_host_open"})
        for names in ("_cndt_host_close", "cndt_host_open\ncndt_demo_open"):
            with self.assertRaises(ValueError):
                mobile.check_exports(names, {"cndt_host_open"})
        with patch.dict(os.environ, CNDT_DEMO_SHARE_VIEW="1"), patch.object(sys, "argv", ["build", "--check"]):
            with self.assertRaisesRegex(ValueError, "CNDT_DEMO_SHARE_VIEW"):
                mobile.main()

    def test_android_abi_loader_alignment_and_api(self):
        info = f"""(SONAME) [{mobile.LIB}]
(NEEDED) [libc.so]
LOAD 0x0 0x0 R E 0x4000
LOAD 0x1 0x1 RW 0x4000
Android NT_ANDROID_TYPE_IDENT
description data: 18 00 00 00 72 32"""
        for target, (_, width, machine) in targets.ANDROID.items():
            header = b"\x7fELF" + bytes([width, 1]) + bytes(10) + struct.pack("<HH", 3, machine)
            mobile.check_android(target, header, info, "24")
            for other in (info.replace("R E 0x4000", "R E 0x1000"), info.replace("libc.so", "libc.so.6"),
                          info.replace("18 00", "19 00"), info + "\n(RUNPATH) [/tmp]",
                          info.replace(mobile.LIB, "libmpc_phone_demo.so")):
                with self.subTest(target=target, info=other), self.assertRaises(ValueError):
                    mobile.check_android(target, header, other, "24")
            with self.assertRaises(ValueError):
                mobile.check_android(target, header[:18] + b"\0\0", info, "24")

    def test_armv7_android_clang_and_cargo_target(self):
        with patch.object(os, "access", return_value=True):
            config = targets.android_env("armv7-linux-androideabi", Path("/ndk"), "24")
        self.assertEqual(config["CC_armv7_linux_androideabi"], "/ndk/armv7a-linux-androideabi24-clang")
        self.assertEqual(config["CC_armv7_linux_androideabi"], config["CARGO_TARGET_ARMV7_LINUX_ANDROIDEABI_LINKER"])

    def test_ios_slice_validation(self):
        device = dict(SupportedPlatform="ios", SupportedArchitectures=["arm64"], LibraryPath=mobile.STATIC)
        sim = dict(device, SupportedPlatformVariant="simulator", SupportedArchitectures=["arm64", "x86_64"])
        self.assertEqual(set(mobile.ios_slices({"AvailableLibraries": [sim, device]})),
                         {"iphoneos", "iphonesimulator"})
        for group in ([device], [device, device], [device, dict(sim, SupportedArchitectures=["arm64"])],
                      [device, dict(sim, SupportedPlatform="macos")]):
            with self.assertRaises(ValueError):
                mobile.ios_slices({"AvailableLibraries": group})

    def test_ios_simulator_minimum_does_not_raise_phone_minimum(self):
        with patch.dict(os.environ, IPHONEOS_DEPLOYMENT_TARGET="13.0"):
            self.assertEqual(targets.ios_minimum("aarch64-apple-ios"), "13.0")
            self.assertEqual(targets.ios_minimum("aarch64-apple-ios-sim"), "14.0")
        with patch.dict(os.environ, IPHONEOS_DEPLOYMENT_TARGET="16.0"):
            self.assertEqual(targets.ios_minimum("aarch64-apple-ios-sim"), "16.0")


if __name__ == "__main__":
    unittest.main()
