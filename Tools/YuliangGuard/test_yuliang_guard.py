"""Run with python3 -B test_yuliang_guard.py -v or --demo. Fixtures only in /tmp."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
import yuliang_guard as guard

CLI = Path(guard.__file__).resolve()
APPLY = ("--clean", "--apply", "--threshold-pct", "0")
DRY = ("--clean", "--dry-run")
SCRATCH = "tmp/agent-job/"


def put(root, rel, size=9, age=10):
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    path.write_bytes(b"x" * size)
    stamp = time.time() - age * guard.DAY
    os.utime(path, (stamp, stamp))
    return path


def populate(root):
    for rel, size in [
        ("tmp/repo-old/.git/HEAD", 1000),
        ("tmp/repo-old/src/demo.py", 11),
        ("tmp/repo-old/node_modules/lib/index.js", 13),
        ("active/package.json", 1000),
        ("active/node_modules/lib/index.js", 17),
        (".cache/huggingface/hub/blobs/model", 19),
        (".cache/ms-playwright/chromium-123/browser", 23),
        (SCRATCH + "scratch.tmp", 29),
        (SCRATCH + "chrome-profile/Cookies", 1000),
        (SCRATCH + "notes.sqlite", 1000),
        (SCRATCH + "deliverables/report.pdf", 1000),
        (".codex/cache/chunk.cache", 31),
    ]:
        put(root, rel, size)
    put(root, SCRATCH + "running.tmp", 37, 0)


def snapshot(root):
    result = {}
    for p in root.rglob("*"):
        st = p.lstat()
        value = os.readlink(p) if p.is_symlink() else p.read_bytes() if p.is_file() else None
        result[str(p.relative_to(root))] = st.st_ino, st.st_mode, st.st_mtime_ns, value
    return result


def invoke(root, *args):
    return subprocess.run([sys.executable, "-B", str(CLI), "--root", str(root), *args],
                          cwd=root.parent, text=True, capture_output=True)


class GuardTests(unittest.TestCase):
    def setUp(self):
        sandbox = tempfile.TemporaryDirectory(dir="/tmp", prefix="yl-test-")
        self.addCleanup(sandbox.cleanup)
        self.base = Path(sandbox.name).resolve()
        self.root = self.base / "scan"
        self.root.mkdir(mode=0o700)

    def cli(self, *args, root=None):
        proc = invoke(root or self.root, *args, "--json")
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        data = json.loads(proc.stdout)
        self.assertEqual(data["errors"], [])
        return data

    def test_scan_totals_risks_paths_read_only(self):
        populate(self.root)
        before = snapshot(self.root)
        result = self.cli("--scan")
        self.assertEqual(result["mode"], "scan")
        self.assertEqual(result["bytes_by_risk"], {"safe": 60, "confirm": 120})
        self.assertEqual(result["categories"], {
            name: {"safe": safe, "confirm": review} for name, safe, review in [
                ("agent_tmp", 29, 37), ("codex", 31, 0), ("huggingface", 0, 19),
                ("playwright", 0, 23), ("temp_repo", 0, 11),
                ("orphan_node_modules", 0, 13), ("node_modules", 0, 17)]})
        self.assertIn({"category": "agent_tmp", "risk": "safe", "bytes": 29,
                       "path": str(self.root / "tmp/agent-job")}, result["items"])
        self.assertEqual(result["actions"], [])
        table = invoke(self.root, "--scan")
        self.assertEqual(table.returncode, 0, table.stderr)
        for token in ["SAFE (B)", "CONFIRM (B)", "TOTAL", "huggingface", str(self.root)]:
            self.assertIn(token, table.stdout)
        self.assertEqual(before, snapshot(self.root))

    def test_dry_run_exact_files_no_mutation(self):
        populate(self.root)
        before = snapshot(self.root)
        data = self.cli(*DRY)
        self.assertEqual({(a["path"], a["status"]) for a in data["actions"]}, {
            (str(self.root / rel), "would_delete") for rel in
            (SCRATCH + "scratch.tmp", ".codex/cache/chunk.cache")})
        self.assertEqual(data["deleted_bytes"], 0)
        self.assertEqual(snapshot(self.root), before)

    def test_apply_deletes_only_planned_files_and_is_idempotent(self):
        populate(self.root)
        before = snapshot(self.root)
        result = self.cli(*APPLY)
        self.assertEqual(result["deleted_bytes"], 60)
        self.assertEqual([a["status"] for a in result["actions"]], ["deleted", "deleted"])
        after = snapshot(self.root)
        self.assertEqual(before.keys() - after.keys(), {SCRATCH + "scratch.tmp", ".codex/cache/chunk.cache"})
        self.assertFalse(after.keys() - before.keys())
        for rel, value in after.items():
            if value[-1] is not None:
                self.assertEqual(value, before[rel])
        self.assertEqual(self.cli(*APPLY)["actions"], [])
        self.assertEqual(snapshot(self.root), after)

    def test_auto_rules_and_age(self):
        for folder in [".cache/codex", ".claude/cache", "Library/Caches/Cursor",
                       "tmp/codex-job", "tmp/claude-code-42", "tmp/remotion-7"]:
            put(self.root, folder + "/chunk.part")
            put(self.root, folder + "/recent.tmp", age=6)
        npm = ".npm/_cacache/content-v2/sha512/ab/cd/"
        put(self.root, npm + "1" * 124, age=31)
        put(self.root, npm + "2" * 124, age=29)
        put(self.root, npm + "bad", age=50)
        data = self.cli(*APPLY)
        self.assertEqual(data["deleted_bytes"], 7 * 9)
        self.assertEqual(data["bytes_by_risk"]["confirm"], 8 * 9)
        self.assertTrue((self.root / (npm + "2" * 124)).exists())

    def test_review_never_auto_even_for_old_tmp(self):
        paths = {
            ".cache/huggingface": "huggingface", ".ollama/models": "ollama",
            ".cache/pip": "pip", ".npm/_logs": "npm", ".pnpm-store": "pnpm",
            "Library/Caches/ms-playwright": "playwright", ".cache/puppeteer/chrome": "puppeteer",
            "tmp/playwright-artifacts-abc": "playwright", "tmp/puppeteer-123": "puppeteer",
            ".cache/google-chrome-headless": "chrome", ".cache/uv": "uv",
            "project/node_modules/foo/.cache/codex": "orphan_node_modules",
            "Library/Application Support/Cursor/Code Cache": "cursor",
        }
        for folder in paths:
            put(self.root, folder + "/stale.tmp", age=120)
        before = snapshot(self.root)
        data = self.cli(*APPLY)
        self.assertEqual(set(data["categories"]), set(paths.values()))
        self.assertEqual(data["bytes_by_risk"], {"safe": 0, "confirm": len(paths) * 9})
        self.assertEqual(snapshot(self.root), before)

    def test_deny_precedes_allow_even_nested(self):
        for name in ["chrome-profile", "Profile 2", "User Data", "Default", "Cookies",
                     "Login Data", ".ssh", ".aws", "deliverables", "交付物", "Reports",
                     "dist", "database", "browser-profile", "output", "artifacts"]:
            put(self.root, name + "/tmp/agent-evil/temp.tmp")
        for name in [".env", ".env.local", "data.db", "a.DB-wal", "a.sqlite3", "a.sqlite-shm",
                     "id_rsa", "id_ed25519.tmp", "secret.pem", "private-key.tmp",
                     "Cookies.cache", "report.tmp", "FINAL.cache", "auth-token.part"]:
            put(self.root, SCRATCH + name)
        put(self.root, "unrelated/stale.tmp")
        before = snapshot(self.root)
        self.assertEqual(self.cli(*APPLY)["items"], [])
        self.assertEqual(snapshot(self.root), before)

    def test_busy_or_shared_directory(self):
        for i, marker in enumerate([".lock", "package.json", "LOCK", ".git"]):
            put(self.root, f"tmp/agent-{i}/{marker}")
            put(self.root, f"tmp/agent-{i}/old.cache")
        put(self.root, SCRATCH + "stale.tmp").parent.chmod(0o777)
        before = snapshot(self.root)
        self.assertEqual(self.cli(*APPLY)["actions"], [])
        self.assertEqual(snapshot(self.root), before)

    def test_links_and_special_files(self):
        outside = put(self.base, "outside/.cache/codex/valuable.tmp")
        directory = self.root / SCRATCH
        directory.mkdir(parents=True)
        (self.root / "escape").symlink_to(self.base / "outside", target_is_directory=True)
        (directory / "sym.tmp").symlink_to(outside)
        os.link(outside, directory / "hard.tmp")
        os.mkfifo(directory / "pipe.tmp")
        before = snapshot(self.base)
        result = self.cli(*APPLY)
        self.assertEqual(result["items"], [])
        self.assertEqual(result["skipped"], {"symlink": 2, "special_or_linked": 2})
        self.assertEqual(snapshot(self.base), before)

    def test_refused_roots_and_symlink_components(self):
        # Dangerous roots are tested as pure strings. No filesystem access to them.
        for raw in ["/", "//", "/home", "//home", "/Users", "/home/../tmp"]:
            with self.assertRaises(ValueError):
                guard.canonical_root(raw)
        real = put(self.root, "chrome-profile/tmp/agent-one/test.tmp")
        link = self.root / "alias"
        link.symlink_to(real.parent.parent)
        for root in [real.parent, link, link / "agent-one", self.root / "missing"]:
            proc = invoke(self.root, "--root", str(root), *APPLY, "--json")
            self.assertEqual(proc.returncode, 1)
            self.assertTrue(json.loads(proc.stdout)["errors"])
        self.assertTrue(real.exists())

    def test_apply_threshold_100_and_dry_gate(self):
        populate(self.root)
        before = snapshot(self.root)
        for action in ["--apply", "--dry-run"]:
            result = self.cli("--clean", action, "--threshold-pct", "100")
            self.assertFalse(result["threshold_passed"])
            self.assertEqual({a["status"] for a in result["actions"]}, {"below_threshold"})
            self.assertEqual(snapshot(self.root), before)

    def test_cli_apply_75_on_sandbox_volume(self):
        populate(self.root)
        data = self.cli("--clean", "--apply", "--threshold-pct", "75")
        self.assertEqual(data["threshold_passed"], data["usage_pct"] > 75)
        if not data["threshold_passed"]:
            self.assertEqual(data["deleted_bytes"], 0)
        self.assertTrue((self.root / SCRATCH / "notes.sqlite").exists())
        self.assertTrue((self.root / SCRATCH / "chrome-profile/Cookies").exists())
        self.assertTrue((self.root / SCRATCH / "deliverables/report.pdf").exists())

    def test_project_tmp_name_does_not_grant_auto_clean(self):
        # Pure path checks. No I/O outside the sandbox.
        for path in ["/project/tmp/agent-run", "/project/T/agent-run"]:
            self.assertIsNone(guard.auto_age("agent_tmp", Path(path), Path("old.tmp")))
        self.assertEqual(guard.auto_age("agent_tmp", Path("/private/var/folders/ab/cd/T/codex-run"),
                                        Path("old.tmp")), 7 * guard.DAY)

    def test_narrowing_root_cannot_escape_review_scope(self):
        p = put(self.root, "node_modules/pkg/.cache/codex/old.tmp")
        proc = invoke(p.parent, *APPLY, "--json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["actions"], [])
        self.assertTrue(p.exists())

    def test_narrowing_root_preserves_temp_repo_protection(self):
        repo = self.root / "tmp/repo-old"
        p = put(repo, ".cache/codex/old.tmp")
        (repo / ".git").mkdir()
        for root in (repo, repo / ".cache", p.parent):
            with self.subTest(root=root):
                scan = self.cli("--scan", root=root)
                self.assertEqual(scan["categories"], {"temp_repo": {"safe": 0, "confirm": 9}})
                self.assertEqual(self.cli(*DRY, root=root)["actions"], [])
                result = self.cli(*APPLY, root=root)
                self.assertEqual(result["actions"], [])
                self.assertEqual(result["deleted_bytes"], 0)
                self.assertTrue(p.exists())

    def test_temp_repo_marker_created_after_scan(self):
        repo = self.root / "tmp/project"
        p = put(repo, ".cache/codex/old.tmp")
        scanner = guard.Scanner(p.parent)
        scanner.scan()
        self.assertEqual([entry.path for entry in scanner.plan], [p])
        (repo / ".git").touch()
        self.assertEqual(guard.apply_one(p.parent, scanner.plan[0], 0), "protected")
        self.assertTrue(p.exists())

    def test_apply_skips_file_on_ancestor_marker_error(self):
        repo = self.root / "tmp/project"
        p = put(repo, ".cache/codex/old.tmp")
        repo_id = guard.identity(repo.stat())
        original = os.stat

        def deny_marker(name, *args, **kwargs):
            if name == ".git" and guard.identity(os.fstat(kwargs["dir_fd"])) == repo_id:
                raise PermissionError(13, "denied")
            return original(name, *args, **kwargs)

        args = guard.argparse.Namespace(scan=False, clean=True, apply=True, dry_run=False,
                                        root=str(self.root), threshold_pct=0)
        with patch.object(guard.os, "stat", side_effect=deny_marker):
            result = guard.run(args)
        self.assertTrue(result["errors"])
        self.assertEqual(result["actions"][0]["status"], "error")
        self.assertEqual(result["deleted_bytes"], 0)
        self.assertTrue(p.exists())

    def test_independent_codex_cache_with_narrow_root(self):
        p = put(self.root, "tmp/project/.cache/codex/old.tmp")
        dry = self.cli(*DRY, root=p.parent)
        self.assertEqual(dry["categories"], {"codex": {"safe": 9, "confirm": 0}})
        self.assertEqual(dry["actions"], [{"path": str(p), "bytes": 9, "status": "would_delete"}])
        result = self.cli(*APPLY, root=p.parent)
        self.assertEqual(result["deleted_bytes"], 9)
        self.assertFalse(p.exists())

    def test_exact_threshold_and_recheck_between_files(self):
        a = put(self.root, SCRATCH + "a.tmp")
        b = put(self.root, SCRATCH + "b.tmp")
        args = guard.argparse.Namespace(scan=False, clean=True, apply=True, dry_run=False,
                                        root=str(self.root), threshold_pct=75)
        with patch.object(guard, "usage", return_value=75):
            self.assertFalse(guard.run(args)["threshold_passed"])
        self.assertTrue(a.exists() and b.exists())
        with patch.object(guard, "usage", side_effect=[76, 75.001, 75]):
            result = guard.run(args)
        self.assertEqual([a["status"] for a in result["actions"]], ["deleted", "below_threshold"])
        self.assertTrue(b.exists())
        self.assertFalse(a.exists())

    def test_changed_file_or_lock_after_scan(self):
        p = put(self.root, SCRATCH + "stale.tmp")
        other = put(self.root, "tmp/agent-next/other.tmp")
        scanner = guard.Scanner(self.root)
        scanner.scan()
        self.assertEqual(len(scanner.plan), 2)
        p.write_bytes(b"live work")
        put(self.root, "tmp/agent-next/.lock")
        for entry in scanner.plan:
            self.assertEqual(guard.apply_one(self.root, entry, 0), "changed")
        self.assertEqual(p.read_bytes(), b"live work")
        self.assertTrue(other.exists())

    def test_parent_replaced_by_symlink_after_scan(self):
        p = put(self.root, SCRATCH + "file.tmp")
        scanner = guard.Scanner(self.root)
        scanner.scan()
        moved = self.base / "moved"
        p.parent.rename(moved)
        p.parent.symlink_to(moved)
        with self.assertRaises(OSError):
            guard.apply_one(self.root, scanner.plan[0], 0)
        self.assertTrue((moved / p.name).exists())

    def test_incomplete_scan_refuses_all_actions(self):
        p = put(self.root, SCRATCH + "stale.tmp")
        (self.root / "unreadable").mkdir()
        original = os.open

        def deny(name, *args, **kwargs):
            if name == "unreadable":
                raise PermissionError(13, "denied")
            return original(name, *args, **kwargs)

        args = guard.argparse.Namespace(scan=False, clean=True, apply=True, dry_run=False,
                                        root=str(self.root), threshold_pct=0)
        with patch.object(guard.os, "open", side_effect=deny):
            result = guard.run(args)
        self.assertTrue(result["errors"])
        self.assertEqual(result["actions"][0]["status"], "incomplete_scan")
        self.assertTrue(p.exists())

    def test_cli_rejects_ambiguous_or_invalid_flags(self):
        p = put(self.root, SCRATCH + "keep.tmp")
        invalid = [(), ("--clean",), ("--clean", "--apply"), ("--scan", "--apply"),
                   ("--scan", "--clean"), (*DRY, "--apply"), ("--scan", "--threshold-pct", "5")]
        invalid += [("--clean", "--apply", "--threshold-pct", x)
                    for x in ["nan", "inf", "-1", "100.1"]]
        for flags in invalid:
            with self.subTest(flags=flags):
                self.assertEqual(invoke(self.root, *flags).returncode, 2)
        self.assertTrue(p.exists())


def demo():
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="yl-demo-") as sandbox:
        root = Path(sandbox).resolve() / "scan"
        populate(root)
        for flags in [("--scan",), DRY, APPLY, ("--scan",)]:
            print("\n$ yuliang-guard --root", root, *flags, flush=True)
            proc = invoke(root, *flags)
            proc.check_returncode()
            print(proc.stdout, end="")


if __name__ == "__main__":
    if sys.argv[1:] == ["--demo"]:
        demo()
    else:
        unittest.main()
