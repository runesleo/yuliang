#!/usr/bin/env python3
"""余量 · AI 开发与代理垃圾扫描器。Python 3.9+ / macOS、Linux。"""
from __future__ import annotations

import argparse
import json
import math
import os
import re
import shutil
import stat
import sys
import time
from collections import Counter
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

DAY = 86400
SAFE, REVIEW = "safe", "confirm"
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
REFUSED = {"/", "/home", "/users", "/private", "/var", "/private/var", "/usr", "/system", "/volumes"}
BUSY = {".git", "package.json", ".lock", "LOCK", "lock", "SingletonLock"}
# These components veto discovery as well as application, including above --root.
DENY = set("""
.git .ssh .gnupg .aws .kube .secrets .env .pki .mozilla secrets credentials
keychains wallets wallet sessions auth tokens databases database db data.db
chrome-profile chrome-profiles chromium-profile browser-profile profiles profile google-chrome
default user-data user_data userdata cookies
network indexeddb webstorage history bookmarks
deliverable deliverables delivery deliveries report reports exports export output
outputs out release releases artifacts dist builds build final documents desktop
交付 交付物 交付目录 成果 报告 交付件
""".split()) | {"user data", "login data", "local state", "local storage", "session storage",
               "google chrome", "chrome", "chromium", "brave-browser", "firefox",
               "microsoft edge", "safari", "system volume information"}
SECRET = re.compile(
    r"(?:^|[._ -])(?:env|cookies?|credentials?|secrets?|tokens?|passwords?|keychain|"
    r"private[-_ ]?key|keys?|id_rsa|id_dsa|id_ecdsa|id_ed25519|db|sqlite\d*|"
    r"db3|mdb|sql|rdb|wal|pem|p12|pfx|kdbx|gpg|keystore|wallet|reports?|"
    r"deliverables?|delivery|outputs?|exports?|final)(?:$|[._ -])")
PROFILE = re.compile(r"(?:.*[-_ ])?(?:profiles?|user[-_ ]?data|login[-_ ]?data)(?:$|[ ._0-9-])")
AGENT_TMP = re.compile(r"(codex|claude(?:-code)?|cursor|ai-agent|agent|remotion)[-_].+")
BROWSER_TMP = re.compile(r"(playwright|puppeteer|puppeteer_dev_chrome_profile|pw-chromium)[-_].+")
CACHE_LEAF = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_-]*\.(tmp|cache|part)")
CACHES = {
    "codex": "codex", "claude": "claude", "claude-code": "claude",
    "cursor": "cursor", "cursor-compile-cache": "cursor",
    "ms-playwright": "playwright", "playwright": "playwright", "puppeteer": "puppeteer",
    "huggingface": "huggingface", "ollama": "ollama", "pip": "pip", "uv": "uv",
    "npm": "npm", "pnpm": "pnpm", "google-chrome-headless": "chrome",
    "remotion": "remotion",
}


def blocked(name):
    s = name.casefold()
    return (s in DENY or SECRET.search(s) or PROFILE.match(s)
            or s.startswith(("id_rsa", "id_ed25519", ".env", "交付", "报告",
                             "deliverable", "delivery-", "report-", "report_", "artifact")))


def temp_base(p):
    return p.name == "tmp" or (p.name == "T" and str(p).startswith("/private/var/folders/"))


def is_temp_repo(path, fd, names=None):
    """Use the directory listing when walking, otherwise probe the pinned directory."""
    if names is not None and ".git" not in names:
        return False
    if not (path.name.startswith(("clone-", "tmp-repo-", "repo-"))
            or any(temp_base(p) for p in path.parents)):
        return False
    if names is None:
        try:
            os.stat(".git", dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            return False
    return True


def trusted_temp(p):
    # A project can also have a tmp/ folder. Never grant auto-clean solely on its name.
    if str(p) in ("/tmp", "/private/tmp", "/var/tmp", "/private/var/tmp"):
        return True
    return temp_base(p) and str(p).startswith(("/tmp/", "/private/tmp/", "/private/var/folders/"))


def fingerprint(p):
    """Classify directories only. Recognition alone never authorizes removal."""
    name = p.name.casefold()
    parent = p.parent.name.casefold()
    pair = (parent, name)
    if parent == ".cache" or (parent == "caches" and p.parent.parent.name.casefold() == "library"):
        return CACHES.get(name)
    if parent in (".codex", ".claude", ".cursor") and name in ("cache", ".cache", "code cache", "gpucache"):
        return parent[1:]
    if pair in {(".ollama", "models"), ("ollama", "models")}:
        return "ollama"
    if pair in {(".npm", "_cacache"), (".npm", "_logs")}:
        return "npm"
    if name == ".pnpm-store" or pair == ("pnpm", "store"):
        return "pnpm"
    if name in (".playwright-mcp", "ms-playwright"):
        return "playwright"
    if pair in {("cursor", "cache"), ("cursor", "cacheddata"), ("cursor", "code cache"),
                ("cursor", "gpucache")}:
        return "cursor"
    if temp_base(p.parent):
        browser = BROWSER_TMP.fullmatch(name)
        if browser:
            return "puppeteer" if name.startswith("puppeteer") else "playwright"
        if AGENT_TMP.fullmatch(name):
            return "agent_tmp"
    return None


def auto_age(category, directory, relative):
    """Return a minimum age only for a closed list of reconstructible leaves."""
    if len(relative.parts) == 1 and CACHE_LEAF.fullmatch(relative.name):
        if category == "agent_tmp" and trusted_temp(directory.parent):
            return 7 * DAY
        if category in ("codex", "cursor", "claude") and (
            directory.parent.name in (".cache", ".cursor", ".codex", ".claude")
            or directory.parent.parts[-2:] == ("Library", "Caches")
        ):
            return 7 * DAY
    if (category == "npm" and directory.name == "_cacache"
            and re.fullmatch(r"content-v2/sha512/[0-9a-f]{2}/[0-9a-f]{2}/[0-9a-f]{124}",
                             relative.as_posix())):
        return 30 * DAY
    return None


def canonical_root(raw):
    raw = os.path.expanduser(raw)
    if ".." in Path(raw).parts:
        raise ValueError("根路径不能含 ..")
    root = Path("/" + os.path.abspath(raw).lstrip("/"))
    if sys.platform == "darwin" and root.parts[1:2] in (("tmp",), ("var",)):
        root = Path("/private").joinpath(*root.parts[1:])
    if str(root).casefold() in REFUSED or any(blocked(part) for part in root.parts):
        raise ValueError("拒绝系统根或受保护路径")
    return root


@contextmanager
def open_directory(path, check_ancestor=None):
    """Pin each component without following links and report the first matching ancestor."""
    fd = os.open("/", DIR_FLAGS)
    match = None
    try:
        for parent, component in zip(reversed(path.parents), path.parts[1:]):
            if check_ancestor and match is None and check_ancestor(parent, fd):
                match = parent
            child = os.open(component, DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd, match
    finally:
        os.close(fd)


def identity(st):
    return st.st_dev, st.st_ino


def signature(st):
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns,
            st.st_nlink, st.st_uid, st.st_mode)


def usage(fd):
    disk = shutil.disk_usage(fd)
    # df-style: capacity accessible to this user, excluding reserved blocks.
    if disk.used + disk.free <= 0:
        raise ValueError("无法确定可用容量")
    return 100 * disk.used / (disk.used + disk.free)


@dataclass(frozen=True)
class Candidate:
    path: Path
    root_id: tuple
    parent_id: tuple
    version: tuple
    category: str
    directory: Path


class Scanner:
    def __init__(self, root):
        self.root = root
        self.now = time.time()
        self.groups = Counter()
        self.skipped = Counter()
        self.plan = []
        self.errors = []

    def scan(self):
        with open_directory(self.root, is_temp_repo) as (fd, repo):
            self.root_id = identity(os.fstat(fd))
            self.pct = usage(fd)
            if repo:
                inherited = ("temp_repo", repo)
            else:
                inherited = None
                for parent in reversed(self.root.parents):
                    rule = fingerprint(parent)
                    if rule or parent.name == "node_modules":
                        inherited = (rule or "node_modules", parent)
                        break
            self.walk(fd, self.root, inherited)

    def walk(self, fd, path, group):
        current = os.fstat(fd)
        with os.scandir(fd) as entries:
            items = sorted(entries, key=lambda item: item.name)
        names = {item.name for item in items}
        if is_temp_repo(path, fd, names) and (not group or group[0] != "temp_repo"):
            group = ("temp_repo", path)
        elif group is None:
            rule = fingerprint(path)
            if path.name == "node_modules":
                rule = "node_modules"
            if rule:
                group = (rule, path)
        for item in items:
            name = item.name
            try:
                if item.is_symlink():
                    self.skipped["symlink"] += 1
                    continue
                if not group and not item.is_dir(follow_symlinks=False):
                    continue
                # Browser downloads may contain a binary literally named "chrome".
                runtime = (group and group[0] in ("puppeteer", "playwright")
                           and name in ("chrome", "chromium", "firefox"))
                if blocked(name) and not runtime:
                    self.skipped["protected"] += 1
                    continue
                child = path / name
                if item.is_dir(follow_symlinks=False):
                    nxt = group
                    if name == "node_modules" and (not group or group[0] in ("temp_repo", "agent_tmp")):
                        markers = {"package.json", "yarn.lock", "pnpm-lock.yaml",
                                   "package-lock.json", "pnpm-workspace.yaml", "bun.lock", "bun.lockb"}
                        nxt = ("node_modules" if names & markers else "orphan_node_modules", child)
                    sub = os.open(name, DIR_FLAGS, dir_fd=fd)
                    try:
                        if os.fstat(sub).st_dev != self.root_id[0]:
                            self.skipped["mount"] += 1
                        else:
                            self.walk(sub, child, nxt)
                    finally:
                        os.close(sub)
                elif group:
                    st = item.stat(follow_symlinks=False)
                    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_dev != self.root_id[0]:
                        self.skipped["special_or_linked"] += 1
                        continue
                    category, directory = group
                    age = None
                    if category in ("agent_tmp", "codex", "claude", "cursor", "npm"):
                        age = auto_age(category, directory, child.relative_to(directory))
                    risk = REVIEW
                    if (age and self.now - st.st_mtime >= age and st.st_uid == os.geteuid()
                            and current.st_uid == st.st_uid and not current.st_mode & 0o022
                            and not BUSY.intersection(names)):
                        risk = SAFE
                        self.plan.append(Candidate(child, self.root_id, identity(current),
                                                   signature(st), category, directory))
                    self.groups[category, risk, str(directory)] += st.st_size
            except OSError as exc:
                self.errors.append(f"{path / name}: {exc.strerror}")

    def rows(self):
        return [dict(category=c, risk=r, path=p, bytes=n)
                for (c, r, p), n in sorted(self.groups.items(), key=lambda kv: -kv[1])]


def has_marker(fd):
    for marker in BUSY:
        try:
            os.stat(marker, dir_fd=fd, follow_symlinks=False)
            return True
        except FileNotFoundError:
            pass
    return False


def apply_one(root, candidate, threshold):
    path = candidate.path
    path.relative_to(root)
    if (any(blocked(s) for s in path.parts) or
            fingerprint(candidate.directory) != candidate.category):
        return "protected"
    age = auto_age(candidate.category, candidate.directory, path.relative_to(candidate.directory))
    if not age:
        return "protected"
    with open_directory(root) as (base, _), open_directory(path.parent, is_temp_repo) as (parent, repo):
        if repo:
            return "protected"
        info = os.fstat(parent)
        if (identity(os.fstat(base)) != candidate.root_id or identity(info) != candidate.parent_id
                or info.st_uid != os.geteuid() or info.st_mode & 0o022
                or has_marker(parent)):
            return "changed"
        if usage(parent) <= threshold:
            return "below_threshold"
        st = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
        if (signature(st) != candidate.version or st.st_uid != os.geteuid() or st.st_nlink != 1
                or not stat.S_ISREG(st.st_mode) or time.time() - st.st_mtime < age):
            return "changed"
        os.unlink(path.name, dir_fd=parent)
        return "deleted"


def run(args):
    root = canonical_root(args.root)
    scanner = Scanner(root)
    scanner.scan()
    rows = scanner.rows()
    totals = {SAFE: 0, REVIEW: 0}
    categories = {}
    for row in rows:
        risk = row["risk"]
        totals[risk] += row["bytes"]
        categories.setdefault(row["category"], {SAFE: 0, REVIEW: 0})[risk] += row["bytes"]
    mode = "scan" if args.scan else "apply" if args.apply else "dry-run"
    threshold = args.threshold_pct
    allowed = threshold is None or scanner.pct > threshold
    result = dict(schema_version=1, mode=mode, root=str(root), usage_pct=scanner.pct,
                  threshold_pct=threshold, threshold_passed=allowed if threshold is not None else None,
                  bytes_by_risk=totals, categories=categories, items=rows,
                  skipped=dict(scanner.skipped), errors=scanner.errors, actions=[], deleted_bytes=0)
    if args.clean:
        incomplete = bool(scanner.errors)
        for candidate in scanner.plan:
            if incomplete:
                status = "incomplete_scan"
            elif not allowed:
                status = "below_threshold"
            elif args.dry_run:
                status = "would_delete"
            else:
                try:
                    status = apply_one(root, candidate, threshold)
                except OSError as exc:
                    status = "error"
                    scanner.errors.append(f"{candidate.path}: {exc.strerror}")
            size = candidate.version[2]
            result["actions"].append(dict(path=str(candidate.path), bytes=size, status=status))
            if status == "deleted":
                result["deleted_bytes"] += size
    return result


def display(value):
    return "".join(ch if ch.isprintable() else ascii(ch)[1:-1] for ch in value)


def print_table(data):
    print(f"{data['mode']}  {display(data['root'])}  磁盘使用率 {data['usage_pct']:.4f}%")
    if data["threshold_pct"] is not None:
        print(f"阈值 > {data['threshold_pct']:g}%   " +
              ("通过" if data["threshold_passed"] else "未超过，跳过清理"))
    print(f"{'CATEGORY':<24} {'SAFE (B)':>16} {'CONFIRM (B)':>16}")
    for category, sizes in sorted(data["categories"].items()):
        print(f"{category:<24} {sizes[SAFE]:>16,} {sizes[REVIEW]:>16,}")
    total = data["bytes_by_risk"]
    print(f"{'TOTAL':<24} {total[SAFE]:>16,} {total[REVIEW]:>16,}")
    print("SAFE 可自动清理候选    CONFIRM 仅供确认    均为逻辑字节")
    for row in data["items"]:
        print(f"{row['category']:<24} {row['risk']:<8} {row['bytes']:>16,}  {display(row['path'])}")
    for action in data["actions"]:
        print(f"{action['status']:<20} {action['bytes']:>16,}  {display(action['path'])}")
    print(f"已删 {data['deleted_bytes']:,} B    跳过 {data['skipped']}    错误 {len(data['errors'])}")
    for err in data["errors"][:10]:
        print("ERROR", display(err))


def main(argv=None):
    parser = argparse.ArgumentParser(prog="yuliang-guard", allow_abbrev=False)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--scan", action="store_true", help="只读扫描")
    mode.add_argument("--clean", action="store_true", help="必须指定演练或执行")
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--dry-run", action="store_true", help="仅列出文件计划")
    action.add_argument("--apply", action="store_true", help="按阈值清理白名单文件")
    parser.add_argument("--threshold-pct", type=float, help="使用率严格高于该百分比才清理")
    parser.add_argument("--root", default=".", help="扫描根，默认当前目录")
    parser.add_argument("--json", action="store_true", help="输出 JSON")
    args = parser.parse_args(argv)
    pct = args.threshold_pct
    if args.clean != (args.apply or args.dry_run) or (args.scan and pct is not None):
        parser.error("使用 --scan 或 --clean (--dry-run | --apply --threshold-pct N)")
    if args.apply and pct is None:
        parser.error("--apply 需要显式 --threshold-pct")
    if pct is not None and (not math.isfinite(pct) or not 0 <= pct <= 100):
        parser.error("阈值范围是 0 到 100")
    try:
        result = run(args)
    except (OSError, ValueError, RecursionError) as exc:
        if args.json:
            print(json.dumps({"schema_version": 1, "errors": [str(exc)]}))
        else:
            print("ERROR", display(str(exc)), file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(result, sort_keys=True))
    else:
        print_table(result)
    return int(bool(result["errors"]))


if __name__ == "__main__":
    sys.exit(main())
