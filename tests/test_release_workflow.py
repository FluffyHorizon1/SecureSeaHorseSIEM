#!/usr/bin/env python3
"""Run two steps of .github/workflows/release.yml in a scratch directory.

The release workflow runs only for a tag, and its last job only for a real
release, so nothing else notices when one of these steps is wrong. The Linux
packaging step runs with placeholder programs. The publish step runs with a
stand-in for gh that, like gh, needs a repository from GH_REPO or a checkout.

The Windows packaging step is PowerShell and is only read, not run.

Usage: python3 tests/test_release_workflow.py [--root <repository>]
"""
from __future__ import annotations

import argparse, os, re, subprocess, sys, tempfile
from pathlib import Path

FAILS = 0


def check(what: str, ok: bool, detail: str = "") -> None:
    global FAILS
    print(("ok: " if ok else "FAIL: ") + what)
    if not ok:
        FAILS += 1
        if detail:
            print("    " + detail.strip().replace("\n", "\n    "))


def step(text: str, name: str) -> tuple[str, dict[str, str]]:
    """The run: script and the env: values of the step called name."""
    lines = text.splitlines()
    start = next((i for i, l in enumerate(lines) if l.strip() == f"- name: {name}"), None)
    if start is None:
        sys.exit(f"test_release_workflow: no step named {name!r}")
    indent = len(lines[start]) - len(lines[start].lstrip())
    script: list[str] = []
    env: dict[str, str] = {}
    section = ""
    for line in lines[start + 1:]:
        depth = len(line) - len(line.lstrip())
        if line.strip() and depth <= indent:
            break
        if line.strip() and depth == indent + 2:
            section = line.strip()
        elif section == "run: |":
            script.append(line[indent + 4:])
        elif section == "env:" and ":" in line:
            key, value = line.strip().split(":", 1)
            env[key] = value.strip()
    return "\n".join(script) + "\n", env


def program(path: Path, body: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/bin/sh\n" + body + "\n")
    path.chmod(0o755)


def run(script: str, cwd: Path, **env: str) -> subprocess.CompletedProcess:
    base = {k: v for k, v in os.environ.items() if not k.startswith(("GITHUB_", "GH_", "GIT_"))}
    # A scratch directory inside somebody's checkout must not count as one.
    base["GIT_CEILING_DIRECTORIES"] = str(cwd.parent)
    return subprocess.run(["bash", "-c", script], cwd=cwd, env={**base, **env},
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    text = (ap.parse_args().root / ".github" / "workflows" / "release.yml").read_text()

    package, _ = step(text, "Package server and agent")
    cases = [
        # tag, VERSION, version in the archive names (None: the job must stop)
        ("v5.2.0", "5.2.0", "5.2.0"),
        ("v5.2.0-rc1", "5.2.0", "5.2.0-rc1"),
        ("v9.9.9", "5.2.0", None),
        ("v5.2.0", "5.2.1", None),
        ("v5.2.1-rc1", "5.2.0", None),
        ("v5.2.0.1", "5.2.0", None),
        ("", "5.2.0", "5.2.0-dryrun"),
    ]
    for tag, version, expected in cases:
        with tempfile.TemporaryDirectory() as tmp:
            cwd = Path(tmp)
            (cwd / "VERSION").write_text(version + "\n")
            program(cwd / "build/server/SeaHorseServer", "echo server")
            program(cwd / "build/client/SeaHorseClient", "echo agent")
            r = run(package, cwd, GITHUB_REF_TYPE="tag" if tag else "branch",
                    GITHUB_REF_NAME=tag or "main")
            made = sorted(p.name for p in cwd.glob("dist/*.tar.gz"))
        what = f"{'tag ' + tag if tag else 'dry run'} with VERSION {version}"
        if expected is None:
            check(f"{what} stops the packaging job", r.returncode != 0 and not made,
                  f"rc={r.returncode} archives={made}")
        else:
            want = [f"seahorse-{p}-{expected}-linux-x86_64.tar.gz" for p in ("agent", "server")]
            check(f"{what} is packaged as {expected}", r.returncode == 0 and made == want, r.stdout)

    windows, _ = step(text, "Package agent")
    check("the Windows packaging step compares the tag with VERSION",
          re.search(r"-split '-', 2\)\[0\] -ne \$version", windows) is not None
          and "throw" in windows)

    publish, env = step(text, "Create the release and upload assets")
    env = {k: v.replace("${{ github.repository }}", "owner/name")
               .replace("${{ github.token }}", "token") for k, v in env.items()}
    for tag, prerelease in (("v5.2.0", False), ("v5.2.0-rc1", True)):
        with tempfile.TemporaryDirectory() as tmp:
            cwd = Path(tmp) / "work"
            (cwd / "dist").mkdir(parents=True)
            (cwd / "dist" / "SHA256SUMS").write_text("x\n")
            program(Path(tmp) / "bin/gh",
                    '[ -n "$GH_REPO" ] || git rev-parse --git-dir || exit 1\n'
                    'echo "gh $GH_REPO $*"')
            r = run(publish, cwd, **env, GITHUB_REF_NAME=tag,
                    PATH=f"{tmp}/bin:{os.environ['PATH']}")
        check(f"{tag} is published to the repository without a checkout",
              r.returncode == 0 and f"gh owner/name release create {tag} dist/SHA256SUMS" in r.stdout,
              r.stdout)
        check(f"{tag} is {'' if prerelease else 'not '}marked as a pre-release",
              r.returncode == 0 and ("--prerelease" in r.stdout) == prerelease, r.stdout)

    print(f"test_release_workflow: {FAILS} failed")
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
