#!/usr/bin/env python3
"""Guided, build-only setup; native build tools remain the authority."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shlex
import shutil
import subprocess
import sys

# Repository-local configuration: no sibling checkout or network discovery.
CONFIG = json.loads(r'''{
  "kind": "cargo",
  "locked": false,
  "profiles": {
    "standard": {
      "label": "Workspace build (recommended)",
      "flags": [
        "--workspace"
      ],
      "hint": "Local compilation only; no intelligence sync, assessment, or promotion."
    },
    "cli": {
      "label": "Operator CLI build",
      "flags": [
        "-p",
        "stovecoil-cli"
      ],
      "hint": "Builds the CLI without running it. Authorization continues to be separate."
    },
    "evidence-core": {
      "label": "Evidence and policy library build",
      "flags": [
        "-p",
        "stovecoil-core"
      ],
      "hint": "Builds the evidence and policy library without operating the assessment engine."
    }
  }
}''')
PROFILES = CONFIG["profiles"]
ROOT = Path(__file__).resolve().parents[1]


def supported(profile, system=None, machine=None):
    system = system or platform.system()
    machine = (machine or platform.machine()).lower()
    return (not profile.get("os") or system in profile["os"]) and (
        not profile.get("arm64") or machine in ("arm64", "aarch64")
    )


def tool_names(profile, test=False):
    names = ["cargo"] if CONFIG["kind"] == "cargo" else ["cmake"] + (
        ["ctest"] if test else []
    )
    return names + profile.get("tools", [])


def show_profiles(show_unsupported=True):
    choices = []
    for name, profile in PROFILES.items():
        if not supported(profile):
            if show_unsupported:
                print(f"{name}: {profile['label']} [not offered on this host]")
            continue
        choices.append(name)
        missing = [tool for tool in tool_names(profile) if not shutil.which(tool)]
        hint = f" [missing PATH tool: {', '.join(missing)}]" if missing else ""
        number = f"{len(choices)}. " if not show_unsupported else ""
        print(f"{number}{name}: {profile['label']}{hint}")
        print(f"   {profile['hint']}")
    return choices


def ask_yes(question, default=False):
    while True:
        answer = input(f"{question} [{'Y/n' if default else 'y/N'}]: ").strip().lower()
        if not answer:
            return default
        if answer in ("y", "yes"):
            return True
        if answer in ("n", "no"):
            return False
        print("Please answer yes or no.")


def poll(args):
    if not sys.stdin.isatty():
        raise ValueError("--advanced needs an interactive terminal; use --list and --profile instead.")
    print(f"Host: {platform.system()} {platform.machine()}. SDK/hardware support is not guaranteed by this menu.")
    choices = show_profiles(False)
    while True:
        answer = input("Choose a build profile [1]: ").strip() or "1"
        if answer in choices:
            args.profile = answer
            break
        if answer.isdecimal() and 1 <= int(answer) <= len(choices):
            args.profile = choices[int(answer) - 1]
            break
        print("Choose a listed profile number or name.")
    profile = PROFILES[args.profile]
    if profile.get("sdk") and not args.sdk_root:
        root = os.environ.get(profile["sdk"], "")
        answer = input(f"{profile['sdk']} path" + (f" [{root}]" if root else "") + ": ").strip()
        args.sdk_root = answer or root
    if not args.debug:
        args.debug = ask_yes("Build a debug configuration?")
    if not args.test and not profile.get("cross"):
        args.test = ask_yes("Run the local build's existing test suite?")
    return args


def validate(args, parser):
    profile = PROFILES[args.profile]
    if not supported(profile):
        parser.error("selected profile is not offered on this host; see --list and native build docs")
    if profile.get("cross") and args.test:
        parser.error("cross-target artifacts are build-only; use the repository's native validation guide")
    sdk = profile.get("sdk")
    if args.sdk_root and not sdk:
        parser.error("--sdk-root applies only to an SDK profile")
    if sdk:
        args.sdk_root = args.sdk_root or os.environ.get(sdk)
        if not args.sdk_root:
            parser.error(f"{args.profile} requires --sdk-root or {sdk}")
        args.sdk_root = str(Path(args.sdk_root).expanduser().resolve())
        if not args.dry_run and not Path(args.sdk_root).is_dir():
            parser.error(f"{sdk} is not a directory")
    if args.jobs < 1 or args.jobs > 256:
        parser.error("--jobs must be between 1 and 256")
    return profile


def plan(args, profile):
    mode = "Debug" if args.debug else "Release"
    jobs = str(args.jobs)
    if CONFIG["kind"] == "cargo":
        flags = profile.get("flags", [])
        locked = ["--locked"] if CONFIG["locked"] else []
        common = flags + locked + ["--jobs", jobs] + ([] if args.debug else ["--release"])
        commands = [["cargo", "build"] + common]
        if args.test:
            commands.append(["cargo", "test"] + common)
        return commands

    # Explicitly reset every supported optional CMake switch to prevent accidental
    # reuse of an enabled backend. Profile-specific output avoids cache crossover.
    definitions = {
        "ENABLE_CUDA": "OFF", "ENABLE_TENSORRT": "OFF", "BUILD_BROKER": "ON",
        "BUILD_TESTING": "ON" if args.test else "OFF", "BUILD_EXAMPLES": "OFF",
        "BUILD_BENCHMARKS": "OFF", "ENABLE_NVLINK_HARDWARE_TESTS": "OFF",
        "ENABLE_NUMA_HARDWARE_TESTS": "OFF",
    }
    for entry in PROFILES.values():
        for flag in entry.get("flags", {}):
            if flag.startswith("ENABLE_"):
                definitions.setdefault(flag, "OFF")
    definitions["ENABLE_INTEROP_ENCRYPTION"] = "OFF"
    definitions["BUILD_SHARED_LIBS"] = "OFF"
    definitions.update(profile.get("flags", {}))
    if profile.get("sdk"):
        definitions[profile["sdk"]] = args.sdk_root
    definitions["CMAKE_BUILD_TYPE"] = mode
    # Include SDK/configuration in the directory key; do not delete old builds.
    digest = hashlib.sha256(json.dumps(definitions, sort_keys=True).encode()).hexdigest()[:12]
    directory = f"build-setup-{args.profile}-{mode.lower()}-{digest}"
    configure = ["cmake", "-S", ".", "-B", directory]
    if profile.get("arm64"):
        configure += ["-A", "ARM64"]
    configure += [f"-D{key}={value}" for key, value in sorted(definitions.items())]
    commands = [configure, ["cmake", "--build", directory, "--config", mode, "--parallel", jobs]]
    if args.test:
        commands.append(["ctest", "--test-dir", directory, "-C", mode, "--output-on-failure"])
    return commands


def display(command):
    if platform.system() == "Windows":
        return subprocess.list2cmdline(command)
    return shlex.join(command)


def parser_for_setup():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--advanced", action="store_true", help="guided host-aware build polls")
    mode.add_argument("--profile", choices=list(PROFILES), help="explicit build profile")
    mode.add_argument("--list", action="store_true", help="list profiles and prerequisites")
    parser.add_argument("--dry-run", action="store_true", help="show the exact plan without executing")
    parser.add_argument("--test", action="store_true", help="run existing local tests after build")
    parser.add_argument("--debug", action="store_true", help="debug instead of release build")
    parser.add_argument("--jobs", type=int, default=min(8, os.cpu_count() or 1), help="parallel build job limit")
    parser.add_argument("--sdk-root", help="SDK directory for the selected SDK profile")
    return parser


def main(argv=None):
    parser = parser_for_setup()
    args = parser.parse_args(argv)
    if args.list:
        show_profiles()
        return 0
    try:
        if args.advanced:
            poll(args)
        args.profile = args.profile or "standard"
        profile = validate(args, parser)
        commands = plan(args, profile)
        print(f"Repository: {ROOT}")
        print(f"Profile: {profile['label']}")
        print(profile["hint"])
        for command in commands:
            print("+ " + display(command), flush=True)
        if args.dry_run:
            return 0
        missing = [name for name in tool_names(profile, args.test) if not shutil.which(name)]
        if missing:
            parser.error(f"required tools not found on PATH: {', '.join(missing)}")
        if args.advanced and not ask_yes("Run this build plan?", default=True):
            print("Cancelled; no build executed.")
            return 0
        for command in commands:
            subprocess.run(command, cwd=ROOT, check=True)
        print("Build plan completed. No services or live workflows were started by setup.")
        return 0
    except (EOFError, KeyboardInterrupt):
        print("\nSetup cancelled.", file=sys.stderr)
        return 130
    except subprocess.CalledProcessError as exc:
        print(f"Setup stopped after a failed command (exit {exc.returncode}).", file=sys.stderr)
        return exc.returncode if exc.returncode > 0 else 1
    except (OSError, ValueError) as exc:
        print(f"Setup error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
