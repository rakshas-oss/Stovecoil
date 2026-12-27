"""Offline tests for the setup planner; no native compiler or service required."""
import argparse
import contextlib
import importlib.util
import io
import os
import sys
from pathlib import Path
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("guided_setup", Path(__file__).with_name("setup.py"))
setup = importlib.util.module_from_spec(spec)
spec.loader.exec_module(setup)


def arguments(**overrides):
    values = dict(profile="standard", debug=False, test=False, jobs=2,
                  sdk_root=None, dry_run=True, advanced=False)
    values.update(overrides)
    return argparse.Namespace(**values)


class SetupTests(unittest.TestCase):
    def test_default_plan_is_build_only(self):
        commands = setup.plan(arguments(), setup.PROFILES["standard"])
        if setup.CONFIG["kind"] == "cargo":
            self.assertEqual(commands[0][:2], ["cargo", "build"])
            self.assertEqual("--locked" in commands[0], setup.CONFIG["locked"])
            self.assertEqual(len(commands), 1)
        else:
            self.assertIn("-DENABLE_CUDA=OFF", commands[0])
            self.assertIn("-DENABLE_RUST_PORTABLE_RUNTIME=OFF", commands[0])
            self.assertIn("-DBUILD_TESTING=OFF", commands[0])
            self.assertEqual(commands[1][:2], ["cmake", "--build"])
            self.assertEqual(len(commands), 2)

    def test_test_and_debug_flags(self):
        commands = setup.plan(arguments(debug=True, test=True), setup.PROFILES["standard"])
        if setup.CONFIG["kind"] == "cargo":
            self.assertEqual(commands[-1][:2], ["cargo", "test"])
            self.assertNotIn("--release", commands[-1])
        else:
            self.assertIn("-DCMAKE_BUILD_TYPE=Debug", commands[0])
            self.assertIn("-DBUILD_TESTING=ON", commands[0])
            self.assertEqual(commands[-1][0], "ctest")

    def test_every_profile_plans_without_runtime_dispatch(self):
        for name, profile in setup.PROFILES.items():
            with self.subTest(profile=name):
                args = arguments(profile=name, sdk_root="/SDK path" if profile.get("sdk") else None)
                commands = setup.plan(args, profile)
                if setup.CONFIG["kind"] == "cargo":
                    self.assertEqual(commands[0][:2], ["cargo", "build"])
                    self.assertEqual(len(commands), 1)
                    self.assertTrue(all(flag in commands[0] for flag in profile.get("flags", [])))
                else:
                    self.assertEqual(commands[0][0], "cmake")
                    self.assertTrue(all(f"-D{k}={v}" in commands[0] for k, v in profile.get("flags", {}).items()))
                    if profile.get("sdk"):
                        self.assertIn(f"-D{profile['sdk']}=/SDK path", commands[0])
                    self.assertEqual(commands[1][2], commands[0][4])

    def test_platform_relevance(self):
        for profile in setup.PROFILES.values():
            if profile.get("os"):
                self.assertFalse(setup.supported(profile, "UnsupportedOS", "x86_64"))
            if profile.get("arm64"):
                self.assertFalse(setup.supported(profile, "Windows", "AMD64"))
                self.assertTrue(setup.supported(profile, "Windows", "ARM64"))
        self.assertTrue(setup.supported(setup.PROFILES["standard"], "Windows", "AMD64"))

    def test_dry_run_never_executes(self):
        with patch.object(setup.subprocess, "run") as run, contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(setup.main(["--dry-run"]), 0)
            run.assert_not_called()

    def test_advanced_default_only_asks_relevant_questions(self):
        with patch.object(setup.sys.stdin, "isatty", return_value=True), \
             patch("builtins.input", side_effect=["", "", ""]) as prompt, \
             contextlib.redirect_stdout(io.StringIO()):
            args = setup.poll(arguments(advanced=True))
        self.assertEqual(args.profile, "standard")
        self.assertIsNone(args.sdk_root)
        self.assertFalse(args.test)
        self.assertEqual(prompt.call_count, 3)

    def test_noninteractive_advanced_rejected(self):
        with patch.object(setup.sys.stdin, "isatty", return_value=False):
            with self.assertRaises(ValueError):
                setup.poll(arguments(advanced=True))

    def test_shell_free_execution_and_failure_stops(self):
        failure = setup.subprocess.CalledProcessError(7, ["build"])
        with patch.object(setup.shutil, "which", return_value="/tool"), \
             patch.object(setup.subprocess, "run", side_effect=failure) as run, \
             contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(setup.main(["--test"]), 7)
        self.assertEqual(run.call_count, 1)
        self.assertEqual(run.call_args.kwargs, {"cwd": setup.ROOT, "check": True})

    def test_cross_target_rejects_test(self):
        for name, profile in setup.PROFILES.items():
            if profile.get("cross"):
                with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                    setup.validate(arguments(profile=name, test=True), setup.parser_for_setup())

    def test_sdk_question_only_for_sdk_profile(self):
        for name, profile in setup.PROFILES.items():
            if profile.get("sdk"):
                with patch.object(setup, "supported", return_value=True), \
                     patch.object(setup.sys.stdin, "isatty", return_value=True), \
                     patch("builtins.input", side_effect=[name, "/SDK path", "", ""]) as prompt, \
                     patch.dict(os.environ, {}, clear=True), contextlib.redirect_stdout(io.StringIO()):
                    args = setup.poll(arguments(advanced=True))
                self.assertEqual(args.sdk_root, "/SDK path")
                self.assertEqual(prompt.call_count, 4)
                break


if __name__ == "__main__":
    unittest.main()
