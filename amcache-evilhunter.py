#!/usr/bin/env python3

"""
AmCache-EvilHunter: parse and analyze a Windows Amcache.hve registry hive.
by Cristian Souza (cristianmsbr@gmail.com)
"""

import argparse
import csv
import json
import os
import re
import sqlite3
import struct
import sys
import tempfile
import time
from datetime import datetime, timedelta
from pathlib import Path, PureWindowsPath

import requests
from requests.exceptions import RequestException

from Registry.Registry import Registry as RegistryHive
from Registry.Registry import RegistryKeyNotFoundException
from Registry.RegistryParse import RegistryException

from rich.console import Console
from rich.markup import escape
from rich.progress import (
    BarColumn, MofNCompleteColumn, Progress, TextColumn, TimeElapsedColumn,
)
from rich.table import Table

VERSION = "0.1.0"
VT_API_URL = "https://www.virustotal.com/api/v3/files/{hash}"
OPENTIP_API_URL = "https://opentip.kaspersky.com/api/v1/search/hash?request={hash}"
HASHLOOKUP_BULK_URL = "https://hashlookup.circl.lu/bulk/sha1"

HASHLOOKUP_CHUNK = 500          # hashes per bulk request
HTTP_TIMEOUT = 15               # seconds, single lookups
HASHLOOKUP_TIMEOUT = 60         # seconds, bulk lookups
RATE_LIMIT_WAIT = 60            # seconds to wait after an HTTP 429
RATE_LIMIT_WAIT_MAX = 120       # upper bound for a server-provided Retry-After
DEFAULT_CACHE_TTL_DAYS = 7      # verdicts
NEGATIVE_CACHE_TTL_DAYS = 1     # "hash unknown" answers go stale faster
MAX_CONSECUTIVE_FAILURES = 5    # stop the lookups when the service is unreachable

# What reading a damaged, truncated or foreign hive can raise
HIVE_READ_ERRORS = (RegistryException, struct.error, ValueError, OverflowError, IndexError)

# Core fields to persist for SHA-1–bearing records
KEEP_FIELDS = {
    # Common uninstall/AppV entries
    "ProgramId", "ProgramInstanceId", "Name", "Version", "Publisher",
    "Language", "InstallDate", "Source", "RootDirPath", "HiddenArp",
    "UninstallString", "RegistryKeyPath", "MsiPackageCode",
    "MsiProductCode", "MsiInstallDate", "(default)", "FilePath",
    # Amcache-specific entries
    "SHA-1", "LowerCaseLongPath", "OriginalFileName", "BinFileVersion",
    "BinaryType", "ProductName", "ProductVersion", "LinkDate",
    "BinProductVersion", "Size", "Usn",
    "IsOsComponent",
    # Computed date
    "RecordDate",
}

# Extra export columns, added only when the matching feature is enabled
KNOWN_FIELDS = ["KnownGood"]
HASHLOOKUP_FIELDS = ["HL_Source", "HL_KnownMalicious"]
VT_FIELDS = ["VT_Detections", "VT_TotalEngines", "VT_Ratio", "VT_Label"]
OPENTIP_FIELDS = ["OpenTIP_FileStatus"]
TI_FIELDS = ["TI_Status"]

SUSPICIOUS_NAMES = {
    "lb3", "lockbit", "ryuk", "darkside", "conti",
    "maze", "emotet", "trickbot", "qbot", "cerber",
    "svchost", "scvhost", "svch0st", "svhost",
    "rundll32", "rundll", "explorer", "expl0rer", "expiorer",
    "csrss", "csrs", "winlogon", "winlog0n", "winlogin",
    "lsass", "lsas", "isass", "services", "service", "svces",
    "dllhost", "dihost", "dllhst", "conhost", "conhost1",
    "conhost64", "spoolsv", "splsv", "spools", "taskhostw",
    "taskhost", "taskhost64", "taskhostw1", "wmiprvse",
    "mshta", "mshta32", "wscript", "wscript1", "cscript",
    "cscript5", "regsvr32", "regsvr321",
}
HEX_NAME_RE = re.compile(r"^[0-9a-f]{8,}$", re.IGNORECASE)

# Locations where a binary deserves a lookup before anything else
RISKY_PATH_PARTS = (
    "\\users\\", "\\programdata\\", "\\temp\\", "\\tmp\\", "\\perflogs\\",
    "\\$recycle.bin\\", "\\windows\\tasks\\", "\\windows\\debug\\",
)

SHA1_RE = re.compile(r"^[0-9a-f]{40}$")
# A SHA-1 inside free text; tolerates the "0000" prefix Amcache puts on FileId
SHA1_TOKEN_RE = re.compile(r"\b(?:0000)?([0-9a-fA-F]{40})\b")

console = Console()


class AuthFailed(Exception):
    """The threat-intelligence API rejected the key."""


class RateLimited(Exception):
    """The threat-intelligence API asked us to slow down (or quota is gone)."""

    def __init__(self, retry_after=None):
        super().__init__("rate limited")
        self.retry_after = retry_after


class LookupFailed(Exception):
    """A single lookup failed for a transient reason (network, 5xx, bad JSON)."""


class HiveError(Exception):
    """The input file cannot be read as an Amcache hive."""


def prompt_overwrite(path):
    if path.exists():
        try:
            ans = input(f"File {path} exists. Overwrite? [y/N]: ")
        except EOFError:
            print(f"\nError: {path} exists and there is no terminal to ask about overwriting it.",
                  file=sys.stderr)
            sys.exit(1)
        if ans.lower() != 'y':
            print("Aborted: file not overwritten.", file=sys.stderr)
            sys.exit(0)


def as_bool(value):
    """Interpret a registry value (DWORD or string) as a boolean."""
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes")
    return bool(value)


def is_suspicious_name(name):
    """
    True when an executable name exactly matches one of our known suspicious
    names (case-insensitive), OR is a one-letter/all-digit name, OR looks like
    a random hex string.
    """
    name = PureWindowsPath(name or "").name.lower()
    if not name.endswith(".exe"):
        return False
    stem = name[:-4]
    return bool(
        stem in SUSPICIOUS_NAMES
        or len(stem) == 1
        or stem.isdigit()
        or HEX_NAME_RE.match(stem)
    )


def find_suspicious(data):
    """Keep only records whose Name matches is_suspicious_name()."""
    filtered = {}
    for cat, recs in data.items():
        keep = {rec: vals for rec, vals in recs.items()
                if is_suspicious_name(vals.get("Name", ""))}
        if keep:
            filtered[cat] = keep
    return filtered


def missing_publisher(data):
    """
    Keep only records where the Publisher field is missing or empty.
    """
    filtered = {}
    for cat, recs in data.items():
        keep = {}
        for rec, vals in recs.items():
            if not vals.get("Publisher"):
                keep[rec] = vals
        if keep:
            filtered[cat] = keep
    return filtered


def triage_priority(vals):
    """
    Decides the ORDER of threat-intelligence lookups, so that a limited
    quota is spent on the most interesting files first.
    """
    score = 0
    if is_suspicious_name(vals.get("Name", "")):
        score += 4
    path = str(vals.get("FilePath", "")).lower()
    if any(part in path for part in RISKY_PATH_PARTS):
        score += 2
    if not vals.get("Publisher"):
        score += 2
    if not as_bool(vals.get("IsOsComponent")):
        score += 1
    return score


class AmcacheParser:
    """Parser for offline Amcache.hve registry hive."""
    def __init__(self, hive_path, start=None, end=None):
        if not hive_path.is_file():
            raise FileNotFoundError(f"Hive file not found: {hive_path}")
        try:
            self.registry = RegistryHive(str(hive_path))
        except HIVE_READ_ERRORS as e:
            raise HiveError(f"'{hive_path}' is not a valid registry hive.") from e

        self.path = hive_path
        self.start = start
        self.end = end
        self.unreadable = 0     # records skipped because they could not be read

    def compute_record_date(self, vals, rec_key):
        """Convert Windows FILETIME values to datetime, fallback to key timestamp."""
        def filetime_to_dt(ft_raw):
            try:
                if isinstance(ft_raw, bytes):
                    ft_int = int.from_bytes(ft_raw, "little", signed=False)
                elif isinstance(ft_raw, int):
                    ft_int = ft_raw
                else:
                    return None
                return datetime(1601, 1, 1) + timedelta(microseconds=ft_int // 10)
            except (TypeError, ValueError, OverflowError):
                return None

        for fname in ("LastModifiedTime", "LastWriteTime", "ModifiedTime", "CreationTime"):
            dt = filetime_to_dt(vals.get(fname))
            if dt:
                return dt
        return rec_key.timestamp()

    def parse(self):
        """Walk the Amcache hive and collect record values."""
        try:
            root = self.registry.open("Root")
            subs = {k.name(): k for k in root.subkeys()}
        except RegistryKeyNotFoundException as e:
            raise HiveError(f"'{self.path}' is not an Amcache hive (it has no Root key).") from e
        except HIVE_READ_ERRORS as e:
            raise HiveError(f"'{self.path}' is truncated or corrupt ({e}).") from e
        parent = subs.get("InventoryApplicationFile") or subs.get("File") or root

        try:
            records = parent.subkeys()
        except HIVE_READ_ERRORS as e:
            raise HiveError(f"'{self.path}' is truncated or corrupt ({e}).") from e

        data = {"Amcache": {}}
        for rec in records:
            try:
                vals = {v.name(): v.value() for v in rec.values()}
                vals["FilePath"] = vals.get("LowerCaseLongPath", rec.name())
                record_dt = self.compute_record_date(vals, rec)
                vals["RecordDate"] = record_dt.isoformat()
            except HIVE_READ_ERRORS:
                self.unreadable += 1
                continue

            if "FileId" in vals:
                vals["SHA-1"] = vals.pop("FileId")

            rd = record_dt.date()
            if self.start and rd < self.start.date():
                continue
            if self.end and rd > self.end.date():
                continue

            data["Amcache"][rec.name()] = vals

        return data


def normalize_data(data):
    """
    Trim whitespace on all strings; lowercase SHA-1 and strip its "0000"
    prefix; fall back to the path's basename when a record has no Name
    (older Windows 10 builds do not store one).
    """
    for recs in data.values():
        for vals in recs.values():
            for k, v in list(vals.items()):
                if isinstance(v, str):
                    vals[k] = v.strip()

            for k in ("SHA-1", "SHA1"):
                sha = vals.get(k)
                if isinstance(sha, str):
                    sha = sha.lower()
                    if len(sha) == 44 and sha.startswith("0000"):
                        sha = sha[4:]
                    vals[k] = sha

            if not vals.get("Name"):
                vals["Name"] = PureWindowsPath(str(vals.get("FilePath", ""))).name


def valid_sha1(vals):
    """Return the record's SHA-1 if it is a well-formed one, else None."""
    sha = vals.get("SHA-1")
    if isinstance(sha, str) and SHA1_RE.match(sha):
        return sha
    return None


# Known-good sources

def load_known_good(paths):
    """
    Build a set of SHA-1 hashes that must never be sent to a TI service.
    """
    known = set()
    for path in paths:
        if not path.is_file():
            raise FileNotFoundError(f"Known-good file not found: {path}")
        with path.open("rb") as f:
            magic = f.read(4)

        before = len(known)
        if magic == b"regf":
            baseline = AmcacheParser(path).parse()
            normalize_data(baseline)
            for recs in baseline.values():
                for vals in recs.values():
                    sha = valid_sha1(vals)
                    if sha:
                        known.add(sha)
        else:
            with path.open("r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    for match in SHA1_TOKEN_RE.finditer(line):
                        known.add(match.group(1).lower())
        loaded = len(known) - before
        if loaded:
            console.print(f"[dim]Known-good: {loaded} SHA-1 loaded from {path}[/]")
        else:
            console.print(f"[yellow]Warning:[/] no SHA-1 found in known-good file {path}")
    return known


def hashlookup_bulk(session, hashes):
    """
    Ask CIRCL hashlookup about many SHA-1 at once. Returns {sha1: result} for
    every hash that got an answer; a hash that is missing from the returned
    dict was NOT checked (service unreachable) and is simply treated as unknown
    by the caller.
    """
    out = {}
    for i in range(0, len(hashes), HASHLOOKUP_CHUNK):
        chunk = hashes[i:i + HASHLOOKUP_CHUNK]
        cacheable = True
        try:
            resp = session.post(
                HASHLOOKUP_BULK_URL,
                json={"hashes": [h.upper() for h in chunk]},
                headers={"Accept": "application/json"},
                timeout=HASHLOOKUP_TIMEOUT,
            )
            if resp.status_code == 404:
                # Nothing usable came back
                entries, cacheable = [], False
            else:
                resp.raise_for_status()
                entries = resp.json()
                if not isinstance(entries, list):
                    raise ValueError("unexpected answer format")
        except (RequestException, ValueError) as e:
            console.print(
                f"[yellow]Warning:[/] hashlookup request failed ({e}); "
                f"{len(hashes) - i} hash(es) were not pre-filtered."
            )
            break

        found = {}
        for entry in entries:
            if isinstance(entry, dict) and isinstance(entry.get("SHA-1"), str):
                found[entry["SHA-1"].lower()] = entry

        for sha in chunk:
            entry = found.get(sha)
            if entry is None:
                out[sha] = {"found": False, "_cache": cacheable}
                continue
            malicious = entry.get("KnownMalicious") or ""
            if isinstance(malicious, (list, tuple)):
                malicious = ", ".join(str(m) for m in malicious)
            out[sha] = {
                "found": True,
                "source": str(entry.get("source") or entry.get("db") or ""),
                "malicious": str(malicious),
                "_cache": True,
            }
    return out


def hashlookup_is_known_good(result):
    """
    A hashlookup hit only counts as known-good when hashlookup itself does not
    list the file as malicious (KnownMalicious). The bulk endpoint returns the
    stored record only, without the hashlookup:trust score of single lookups.
    """
    return bool(result and result.get("found") and not result.get("malicious"))


# Persistent lookup cache

def default_cache_path():
    base = os.getenv("LOCALAPPDATA") or os.getenv("XDG_CACHE_HOME")
    if not base:
        try:
            base = str(Path.home() / ".cache")
        except RuntimeError:            # no home directory (service account, bare container)
            base = tempfile.gettempdir()
    return Path(base) / "amcache-evilhunter" / "lookups.sqlite"


class LookupCache:
    """
    SQLite cache of lookup answers, shared by every run on this machine.
    The cache is best-effort: if the database fails mid-run (locked by another
    process, disk full...), a warning is shown once and the run continues
    without it.
    """
    def __init__(self, path, ttl_days):
        self.ttl = ttl_days * 86400
        self.negative_ttl = min(self.ttl, NEGATIVE_CACHE_TTL_DAYS * 86400)
        self.broken = False
        path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(str(path), timeout=10)
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS lookups ("
            "provider TEXT NOT NULL, sha1 TEXT NOT NULL, result TEXT NOT NULL, "
            "ts INTEGER NOT NULL, PRIMARY KEY (provider, sha1))"
        )
        self.db.commit()

    def _give_up(self, error):
        self.broken = True
        console.print(f"[yellow]Warning:[/] lookup cache error ({error}); continuing without the cache.")

    def get_many(self, provider, hashes):
        out = {}
        if self.broken:
            return out
        now = time.time()
        try:
            for i in range(0, len(hashes), 500):
                chunk = hashes[i:i + 500]
                marks = ",".join("?" * len(chunk))
                rows = self.db.execute(
                    f"SELECT sha1, result, ts FROM lookups WHERE provider = ? AND sha1 IN ({marks})",
                    [provider, *chunk],
                )
                for sha, raw, ts in rows:
                    try:
                        result = json.loads(raw)
                    except ValueError:
                        continue
                    if not isinstance(result, dict):
                        continue
                    ttl = self.ttl if result.get("found") else self.negative_ttl
                    if now - ts <= ttl:
                        out[sha] = result
        except sqlite3.Error as e:
            self._give_up(e)
        return out

    def put_many(self, provider, results):
        """Store {sha1: result} in a single transaction."""
        if self.broken or not results:
            return
        now = int(time.time())
        rows = [
            (provider, sha, json.dumps({k: v for k, v in result.items() if not k.startswith("_")}), now)
            for sha, result in results.items()
        ]
        try:
            self.db.executemany(
                "INSERT OR REPLACE INTO lookups (provider, sha1, result, ts) VALUES (?, ?, ?, ?)", rows
            )
            self.db.commit()
        except sqlite3.Error as e:
            self._give_up(e)

    def put(self, provider, sha, result):
        self.put_many(provider, {sha: result})

    def close(self):
        try:
            self.db.close()
        except sqlite3.Error:
            pass


class NullCache:
    """Stand-in used with --no-cache or when the cache file is unusable."""
    def get_many(self, provider, hashes):
        return {}

    def put_many(self, provider, results):
        pass

    def put(self, provider, sha, result):
        pass

    def close(self):
        pass


def clear_cache(path):
    """
    Delete every cached answer and return how many were removed.
    """
    if not path.is_file():
        return None
    db = sqlite3.connect(str(path), timeout=10)
    try:
        exists = db.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'lookups'"
        ).fetchone()
        if not exists:
            return None
        removed = db.execute("SELECT COUNT(*) FROM lookups").fetchone()[0]
        db.execute("DELETE FROM lookups")
        db.commit()
        db.execute("VACUUM")
        return removed
    finally:
        db.close()


def open_cache(args):
    if args.no_cache:
        return NullCache()
    path = args.cache or default_cache_path()
    try:
        return LookupCache(path, args.cache_ttl)
    except (OSError, sqlite3.Error) as e:
        console.print(f"[yellow]Warning:[/] cache '{path}' is unusable ({e}); continuing without it.")
        return NullCache()


# Threat-intelligence providers

def _retry_after(resp):
    try:
        return int(resp.headers.get("Retry-After", ""))
    except (TypeError, ValueError):
        return None


class VirusTotal:
    name = "vt"
    label = "VirusTotal"
    column = "VT"
    fields = VT_FIELDS

    def __init__(self, session, api_key):
        self.session = session
        self.api_key = api_key

    def fetch(self, sha):
        """Return {"found": False} or {"found": True, "det", "total", "label"}."""
        try:
            resp = self.session.get(
                VT_API_URL.format(hash=sha),
                headers={"x-apikey": self.api_key},
                timeout=HTTP_TIMEOUT,
            )
        except RequestException as e:
            raise LookupFailed(str(e)) from e

        if resp.status_code == 404:
            return {"found": False}
        if resp.status_code in (401, 403):
            raise AuthFailed(f"VirusTotal refused the request (HTTP {resp.status_code}): check VT_API_KEY")
        if resp.status_code == 429:
            raise RateLimited(_retry_after(resp))
        if not resp.ok:
            raise LookupFailed(f"HTTP {resp.status_code}")

        try:
            attrs = resp.json()["data"]["attributes"]
            stats = attrs["last_analysis_stats"]
            det = stats.get("malicious", 0) + stats.get("suspicious", 0)
            total = sum(stats.get(k, 0) for k in stats)
            label = (attrs.get("popular_threat_classification") or {}).get("suggested_threat_label", "")
        except (ValueError, KeyError, TypeError, AttributeError) as e:
            raise LookupFailed(f"unexpected response ({e})") from e
        return {"found": True, "det": det, "total": total, "label": label or ""}

    @staticmethod
    def is_detection(result):
        return bool(result.get("found") and (result.get("det") or 0) > 0)

    @staticmethod
    def cell(result):
        if not result.get("found"):
            return "N/A"
        return f"{result.get('det')}/{result.get('total')}"

    @staticmethod
    def export(result):
        if result is None:
            return {"VT_Detections": None, "VT_TotalEngines": None, "VT_Ratio": "", "VT_Label": ""}
        if not result.get("found"):
            return {"VT_Detections": None, "VT_TotalEngines": None, "VT_Ratio": "N/A", "VT_Label": ""}
        return {
            "VT_Detections": result.get("det"),
            "VT_TotalEngines": result.get("total"),
            "VT_Ratio": f"{result.get('det')}/{result.get('total')}",
            "VT_Label": result.get("label", ""),
        }


class OpenTIP:
    name = "opentip"
    label = "OpenTIP"
    column = "OT"
    fields = OPENTIP_FIELDS

    def __init__(self, session, api_key):
        self.session = session
        self.api_key = api_key

    def fetch(self, sha):
        """Return {"found": False} or {"found": True, "status": FileStatus}."""
        try:
            resp = self.session.get(
                OPENTIP_API_URL.format(hash=sha),
                headers={"x-api-key": self.api_key},
                timeout=HTTP_TIMEOUT,
            )
        except RequestException as e:
            raise LookupFailed(str(e)) from e

        if resp.status_code == 404:
            return {"found": False}
        if resp.status_code == 401:
            raise AuthFailed("OpenTIP rejected the API key (check OPENTIP_API_KEY)")
        if resp.status_code in (403, 429):      # OpenTIP answers 403 when the quota is exceeded
            raise RateLimited(_retry_after(resp))
        if not resp.ok:
            raise LookupFailed(f"HTTP {resp.status_code}")

        try:
            status = (resp.json().get("FileGeneralInfo") or {}).get("FileStatus")
        except (ValueError, AttributeError) as e:
            raise LookupFailed(f"unexpected response ({e})") from e
        if not status:
            return {"found": False}
        return {"found": True, "status": str(status)}

    @staticmethod
    def is_detection(result):
        return bool(result.get("found") and str(result.get("status", "")).lower() == "malware")

    @staticmethod
    def cell(result):
        return result.get("status", "N/A") if result.get("found") else "N/A"

    @staticmethod
    def export(result):
        if result is None:
            return {"OpenTIP_FileStatus": ""}
        return {"OpenTIP_FileStatus": OpenTIP.cell(result)}


def run_lookups(provider, hashes, cache, rpm, stats):
    """
    Query the TI provider for each hash, in the given (priority) order.
    Returns ({sha1: result}, {sha1: reason}).
    """
    results, unanswered = {}, {}
    min_interval = 60.0 / rpm if rpm else 0.0
    last_request = None
    stop_reason = None
    failures_in_a_row = 0
    last_error = ""

    progress = Progress(
        TextColumn(f"[cyan]{provider.label}[/]"), BarColumn(), MofNCompleteColumn(),
        TimeElapsedColumn(), TextColumn("{task.description}"),
        console=console, transient=True,
    )
    with progress:
        task = progress.add_task("", total=len(hashes))
        try:
            for sha in hashes:
                if stop_reason:
                    unanswered[sha] = stop_reason
                    progress.advance(task)
                    continue

                for attempt in (1, 2):
                    if last_request is not None:
                        wait = min_interval - (time.monotonic() - last_request)
                        if wait > 0:
                            time.sleep(wait)
                    last_request = time.monotonic()
                    try:
                        result = provider.fetch(sha)
                        results[sha] = result
                        cache.put(provider.name, sha, result)
                        stats["queried"] += 1
                        failures_in_a_row = 0
                        break
                    except RateLimited as e:
                        if attempt == 2:
                            # Still refused after waiting: the quota is gone.
                            stop_reason = "quota"
                            unanswered[sha] = "quota"
                            break
                        pause = min(max(e.retry_after or RATE_LIMIT_WAIT, 1), RATE_LIMIT_WAIT_MAX)
                        progress.update(task, description=f"[yellow]rate limited, waiting {pause}s[/]")
                        time.sleep(pause)
                        progress.update(task, description="")
                    except LookupFailed as e:
                        unanswered[sha] = "error"
                        last_error = str(e)
                        failures_in_a_row += 1
                        if failures_in_a_row >= MAX_CONSECUTIVE_FAILURES:
                            # The service is unreachable: do not wait for a
                            # timeout on every remaining hash.
                            stop_reason = "unreachable"
                        break
                progress.advance(task)
        except KeyboardInterrupt:
            for sha in hashes:
                if sha not in results and sha not in unanswered:
                    unanswered[sha] = "interrupted"
            stats["interrupted"] = True

    if stop_reason == "quota":
        console.print(
            f"[yellow]Warning:[/] {provider.label} quota exhausted; "
            f"{sum(1 for r in unanswered.values() if r == 'quota')} hash(es) left without a verdict. "
            "Answers so far are cached: run again later to resume."
        )
    failed = sum(1 for r in unanswered.values() if r == "error")
    if failed:
        note = ""
        if stop_reason == "unreachable":
            skipped = sum(1 for r in unanswered.values() if r == "unreachable")
            note = (f" Stopped after {MAX_CONSECUTIVE_FAILURES} failures in a row; "
                    f"{skipped} hash(es) not attempted.")
        console.print(
            f"[yellow]Warning:[/] {failed} {provider.label} lookup(s) failed "
            f"(last error: {escape(last_error)}).{note}"
        )
    return results, unanswered


# Enrichment

def enrich(data, provider, cache, session, local_known, use_hashlookup,
           max_lookups, rpm):
    """
    Annotate every record in place with known-good and threat-intelligence
    information, spending TI lookups only where they can tell us something:

      1. unique SHA-1 only (one lookup per hash, however many records share it)
      2. minus hashes in the local known-good lists          (--known-good)
      3. minus hashes CIRCL hashlookup knows as non-malicious (free, bulk)
      4. minus hashes already answered in the local cache
      5. the rest go to VirusTotal/OpenTIP, most suspicious first
    """
    stats = {
        "records": 0, "unique": 0, "known_local": 0, "known_hashlookup": 0,
        "hl_flagged": 0, "cached": 0, "queried": 0,
        "over_limit": 0, "detections": 0, "not_found": 0, "interrupted": False,
    }

    by_hash = {}
    for recs in data.values():
        for vals in recs.values():
            stats["records"] += 1
            sha = valid_sha1(vals)
            if sha:
                by_hash.setdefault(sha, []).append(vals)
    stats["unique"] = len(by_hash)

    # known-good
    known = {sha: "local" for sha in by_hash if sha in local_known}
    stats["known_local"] = len(known)

    hl = {}
    if use_hashlookup:
        todo = [sha for sha in by_hash if sha not in known]
        hl = cache.get_many("hashlookup", todo)
        missing = [sha for sha in todo if sha not in hl]
        if missing:
            with console.status(f"[cyan]hashlookup[/] checking {len(missing)} hash(es)..."):
                fresh = hashlookup_bulk(session, missing)
            cache.put_many("hashlookup", {sha: r for sha, r in fresh.items() if r.get("_cache")})
            hl.update(fresh)
        for sha, result in hl.items():
            if hashlookup_is_known_good(result):
                known[sha] = "hashlookup"
                stats["known_hashlookup"] += 1
            elif result.get("found") and result.get("malicious"):
                stats["hl_flagged"] += 1

    # threat intelligence
    ti, status = {}, {}
    if provider:
        candidates = [sha for sha in by_hash if sha not in known]
        for sha in known:
            status[sha] = "skipped_known_good"

        ti = cache.get_many(provider.name, candidates)
        stats["cached"] = len(ti)
        for sha in ti:
            status[sha] = "cached"

        def priority(sha):
            recs = by_hash[sha]
            return (max(triage_priority(v) for v in recs),
                    max(str(v.get("RecordDate", "")) for v in recs))

        todo = sorted((sha for sha in candidates if sha not in ti), key=priority, reverse=True)
        if max_lookups is not None and len(todo) > max_lookups:
            for sha in todo[max_lookups:]:
                status[sha] = "skipped_limit"
            stats["over_limit"] = len(todo) - max_lookups
            todo = todo[:max_lookups]

        if todo:
            results, unanswered = run_lookups(provider, todo, cache, rpm, stats)
            ti.update(results)
            for sha in results:
                status[sha] = "queried"
            status.update(unanswered)

        for sha, result in ti.items():
            if provider.is_detection(result):
                stats["detections"] += 1
            elif not result.get("found"):
                stats["not_found"] += 1

    # write everything back onto the records
    for sha, recs in by_hash.items():
        hl_result = hl.get(sha)
        ti_result = ti.get(sha)
        for vals in recs:
            vals["KnownGood"] = known.get(sha, "")
            if use_hashlookup:
                found = bool(hl_result and hl_result.get("found"))
                vals["HL_Source"] = hl_result.get("source", "") if found else ""
                vals["HL_KnownMalicious"] = hl_result.get("malicious", "") if found else ""
            if provider:
                vals.update(provider.export(ti_result))
                state = status.get(sha, "")
                if ti_result is not None and not ti_result.get("found"):
                    state = "not_found" if state == "queried" else "cached_not_found"
                vals["TI_Status"] = state
                vals["_ti_cell"] = provider.cell(ti_result) if ti_result is not None else state
                vals["_detected"] = bool(ti_result is not None and provider.is_detection(ti_result))
    return stats


# Output

def select_records(data, provider, only_detections, hide_known):
    """Yield (category, record_name, vals) for the records to show and save."""
    for cat, recs in data.items():
        for rec_name, vals in recs.items():
            if not vals.get("SHA-1"):
                continue
            if hide_known and vals.get("KnownGood"):
                continue
            if only_detections and provider and not vals.get("_detected"):
                continue
            yield cat, rec_name, vals


def prune_record(vals, extra_fields=()):
    """Select only the KEEP_FIELDS (plus the enabled extra fields) from vals."""
    if not vals.get("SHA-1"):
        return {}
    out = {}
    for field in sorted(KEEP_FIELDS) + list(extra_fields):
        if field == "IsOsComponent":
            continue
        if field in vals:
            out[field] = vals[field]
    out["IsOsComponent"] = as_bool(vals.get("IsOsComponent"))
    return out


def extra_fields_for(provider, known_enabled, hashlookup_enabled):
    fields = []
    if known_enabled:
        fields += KNOWN_FIELDS
    if hashlookup_enabled:
        fields += HASHLOOKUP_FIELDS
    if provider:
        fields += provider.fields + TI_FIELDS
    return fields


def write_json(path, rows, extra_fields):
    """Write selected records to a JSON Lines file."""
    with path.open("w", encoding="utf-8") as f:
        for cat, rec_name, vals in rows:
            kept = prune_record(vals, extra_fields)
            if not kept:
                continue
            kept["Category"] = cat
            kept["RecordName"] = rec_name
            f.write(json.dumps(kept, ensure_ascii=False, default=str) + "\n")


def write_csv(path, rows, extra_fields):
    """Write selected records to a CSV file."""
    headers = ["Category", "RecordName", "SHA-1"]
    other = [f for f in KEEP_FIELDS if f not in {"SHA-1", "FilePath"}]
    headers += sorted(other) + ["FilePath"] + list(extra_fields)

    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=headers)
        writer.writeheader()
        for cat, rec_name, vals in rows:
            kept = prune_record(vals, extra_fields)
            if not kept:
                continue
            writer.writerow({"Category": cat, "RecordName": rec_name, **kept})


def known_cell(vals, hashlookup_enabled):
    """Text for the 'Known' column."""
    if vals.get("KnownGood"):
        return f"[green]{vals['KnownGood']}[/]"
    if hashlookup_enabled and vals.get("HL_KnownMalicious"):
        return f"[yellow]flagged: {escape(str(vals['HL_KnownMalicious']))}[/]"
    return "-"


def print_table(rows, provider, known_enabled, hashlookup_enabled):
    """Render the selected records, oldest first."""
    table = Table(show_header=True, header_style="bold cyan", expand=True)
    table.add_column("SHA-1", style="dim")
    table.add_column("Name")
    table.add_column("RecordDate", justify="center")
    table.add_column("OS?", justify="center")
    if known_enabled:
        table.add_column("Known?", justify="center")
    if provider:
        table.add_column(provider.column, justify="right")
    if isinstance(provider, VirusTotal):
        table.add_column("Threat")

    for _, _, vals in sorted(rows, key=lambda r: str(r[2].get("RecordDate", ""))):
        row = [
            escape(str(vals.get("SHA-1"))),
            escape(str(vals.get("Name", ""))),
            vals.get("RecordDate", ""),
            "Yes" if as_bool(vals.get("IsOsComponent")) else "No",
        ]
        if known_enabled:
            row.append(known_cell(vals, hashlookup_enabled))

        style = None
        if provider:
            cell = vals.get("_ti_cell", "")
            if vals.get("_detected"):
                style = "bold red"
            elif cell == "N/A":
                cell = "[yellow]N/A[/]"         # unknown everywhere: worth a look
            elif cell.startswith("skipped"):
                cell = "[dim]skipped[/]"
            else:
                cell = escape(cell)
            row.append(cell)
        if isinstance(provider, VirusTotal):
            row.append(escape(vals.get("VT_Label") or ""))
        table.add_row(*[str(c) for c in row], style=style)

    console.print(table)


def print_summary(stats, provider, known_enabled):
    lines = [f"[bold]Summary:[/] {stats['records']} records, {stats['unique']} unique SHA-1"]
    if known_enabled:
        known = stats["known_local"] + stats["known_hashlookup"]
        line = (f"  Known-good: [green]{known}[/] "
                f"(hashlookup {stats['known_hashlookup']}, local {stats['known_local']})")
        if stats["hl_flagged"]:
            line += f"; [yellow]{stats['hl_flagged']} listed as malicious by a hashlookup source[/]"
        lines.append(line)
    if provider:
        line = (f"  {provider.label}: {stats['queried']} queried, {stats['cached']} from cache, "
                f"{stats['known_local'] + stats['known_hashlookup']} skipped as known-good")
        if stats["over_limit"]:
            line += f", [yellow]{stats['over_limit']} left out by --max-lookups[/]"
        lines.append(line)
        lines.append(f"  Verdicts: [bold red]{stats['detections']} with detections[/], "
                     f"{stats['not_found']} unknown to {provider.label}")
    if stats["interrupted"]:
        lines.append("  [yellow]Interrupted: results are partial[/]")
    for line in lines:
        console.print(line)


def main():
    """CLI entry point for amcache_evilhunter."""
    parser = argparse.ArgumentParser(
        description="AmCache-EvilHunter: parse and analyze a Windows Amcache.hve registry hive.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=f"AmCache-EvilHunter {VERSION} by Cristian Souza (cristianmsbr@gmail.com)"
    )

    group = parser.add_mutually_exclusive_group()
    group.add_argument("-v", "--vt", action="store_true",
                       help="Enable VirusTotal lookups (requires VT_API_KEY)")
    group.add_argument("--opentip", action="store_true",
                       help="Enable Kaspersky OpenTIP lookups (requires OPENTIP_API_KEY)")

    parser.add_argument('-V', '--version', action='version',
                        version=f"AmCache-EvilHunter {VERSION} by Cristian Souza")
    parser.add_argument("-i", "--input", type=Path, help="Path to Amcache.hve")
    parser.add_argument("--start", type=str, help="YYYY-MM-DD; only records on or after this date")
    parser.add_argument("--end", type=str, help="YYYY-MM-DD; only records on or before this date")
    parser.add_argument("--search", type=str, help="Comma-separated terms (case-insensitive)")
    parser.add_argument("--find-suspicious", action="store_true",
                        help="Filter only records matching known suspicious name patterns")
    parser.add_argument("--missing-publisher", action="store_true",
                        help="Filter only records with missing Publisher")
    parser.add_argument("--exclude-os", action="store_true", help="Only include non-OS-component files")
    parser.add_argument("--only-detections", action="store_true",
                        help="Show/save only files with >=1 detection")
    parser.add_argument("--json", type=Path, help="Path to write JSON Lines")
    parser.add_argument("--csv", type=Path, help="Path to write CSV")

    known = parser.add_argument_group(
        "known-good filtering",
        "Known files are never sent to VirusTotal/OpenTIP. They stay in the output "
        "(marked in the 'Known' column) unless --hide-known is given."
    )
    hl_group = known.add_mutually_exclusive_group()
    hl_group.add_argument("--hashlookup", action="store_true",
                          help="Mark files known to CIRCL hashlookup. Automatic with --vt/--opentip")
    hl_group.add_argument("--no-hashlookup", action="store_true",
                          help="Do not send hashes to CIRCL hashlookup")
    known.add_argument("--known-good", type=Path, action="append", default=[], metavar="FILE",
                       help="Local known-good SHA-1 list: a text/CSV/NSRL file, or a baseline "
                            "Amcache.hve from a clean machine. Repeatable")
    known.add_argument("--hide-known", action="store_true",
                       help="Leave known-good files out of the table and exports")

    lookups = parser.add_argument_group("lookup control")
    lookups.add_argument("--max-lookups", type=int, metavar="N",
                         help="Send at most N hashes to VirusTotal/OpenTIP, most suspicious first")
    lookups.add_argument("--rpm", type=int, default=0, metavar="N",
                         help="Limit to N lookups per minute (4 for the public VirusTotal API)")
    lookups.add_argument("--cache", type=Path, metavar="FILE",
                         help="Lookup cache file (default: %s)" % str(default_cache_path()).replace("%", "%%"))
    lookups.add_argument("--cache-ttl", type=int, default=DEFAULT_CACHE_TTL_DAYS, metavar="DAYS",
                         help=f"Reuse cached answers for DAYS days (default: {DEFAULT_CACHE_TTL_DAYS}; "
                              f"'unknown hash' answers: {NEGATIVE_CACHE_TTL_DAYS})")
    lookups.add_argument("--no-cache", action="store_true", help="Neither read nor write the lookup cache")
    lookups.add_argument("--clear-cache", action="store_true",
                         help="Delete every cached answer first; without -i, do only that and exit")
    args = parser.parse_args()

    if not args.input and not args.clear_cache:
        parser.error("the following arguments are required: -i/--input")

    def fail(message):
        console.print(f"[bold red]Error:[/] {message}", style="red")
        sys.exit(1)

    vt_api_key = None
    ot_api_key = None
    if args.vt:
        vt_api_key = os.getenv("VT_API_KEY")
        if not vt_api_key:
            fail("VT_API_KEY environment variable not set")
    if args.opentip:
        ot_api_key = os.getenv("OPENTIP_API_KEY")
        if not ot_api_key:
            fail("OPENTIP_API_KEY environment variable not set")

    if args.max_lookups is not None and args.max_lookups < 0:
        fail("--max-lookups must be 0 or more")
    if args.rpm < 0 or args.cache_ttl < 0:
        fail("--rpm and --cache-ttl must be 0 or more")

    # parse date filters
    start_dt = None
    end_dt = None
    if args.start:
        try:
            start_dt = datetime.strptime(args.start, "%Y-%m-%d")
        except ValueError:
            fail("--start must be YYYY-MM-DD")
    if args.end:
        try:
            end_dt = datetime.strptime(args.end, "%Y-%m-%d")
        except ValueError:
            fail("--end must be YYYY-MM-DD")
    if start_dt and end_dt and start_dt > end_dt:
        fail("--start must be on or before --end")

    # parse search terms
    search_terms = None
    if args.search:
        search_terms = [t.strip().lower() for t in args.search.split(",") if t.strip()]

    # check the obvious mistakes before touching the cache or asking anything
    if args.input and not args.input.is_file():
        fail(f"Hive file not found: {args.input}")
    if args.json and args.csv and args.json.resolve() == args.csv.resolve():
        fail("--json and --csv must be different files")

    if args.clear_cache:
        cache_path = args.cache or default_cache_path()
        try:
            removed = clear_cache(cache_path)
        except (OSError, sqlite3.Error) as e:
            fail(f"could not clear the cache '{cache_path}': {e}")
        if removed is None:
            console.print(f"No lookup cache to clear at {cache_path}")
        else:
            console.print(f"Cache cleared: {removed} cached answer(s) removed from {cache_path}")
        if not args.input:
            return

    # ask about overwriting before any lookup is spent
    for out_path in (args.json, args.csv):
        if out_path:
            prompt_overwrite(out_path)

    ti_enabled = args.vt or args.opentip
    if args.only_detections and not ti_enabled:
        console.print("[yellow]Warning:[/] --only-detections has no effect without --vt or --opentip")
    use_hashlookup = (args.hashlookup or ti_enabled) and not args.no_hashlookup
    known_enabled = use_hashlookup or bool(args.known_good)

    cache = NullCache()
    try:
        hive = AmcacheParser(args.input, start_dt, end_dt)
        data = hive.parse()
        normalize_data(data)
        if hive.unreadable:
            console.print(f"[yellow]Warning:[/] {hive.unreadable} record(s) could not be read "
                          "and were skipped (damaged hive?)")

        if search_terms:
            filtered = {}
            for cat, recs in data.items():
                keep = {
                    rec: vals
                    for rec, vals in recs.items()
                    if any(term in vals.get("FilePath", "").lower() for term in search_terms)
                }
                if keep:
                    filtered[cat] = keep
            data = filtered

        # filter suspicious patterns
        if args.find_suspicious:
            data = find_suspicious(data)

        # filter suspicious publishers
        if args.missing_publisher:
            data = missing_publisher(data)

        if args.exclude_os:
            filtered = {}
            for cat, recs in data.items():
                keep = {rec: vals for rec, vals in recs.items() if not as_bool(vals.get("IsOsComponent"))}
                if keep:
                    filtered[cat] = keep
            data = filtered

        local_known = load_known_good(args.known_good)

        session = requests.Session()
        provider = None
        if args.vt:
            provider = VirusTotal(session, vt_api_key)
        elif args.opentip:
            provider = OpenTIP(session, ot_api_key)

        if use_hashlookup or provider:
            cache = open_cache(args)

        stats = enrich(
            data, provider, cache, session, local_known,
            use_hashlookup=use_hashlookup,
            max_lookups=args.max_lookups,
            rpm=args.rpm,
        )

        rows = list(select_records(data, provider, args.only_detections, args.hide_known))
        if rows:
            print_table(rows, provider, known_enabled, use_hashlookup)
        if known_enabled or provider:
            print_summary(stats, provider, known_enabled)

        if not rows:
            msg = "No entries found."
            if ti_enabled and args.only_detections:
                msg = "No entries with detections found."
            console.print(f"[bold red]{msg}[/]")
            sys.exit(1 if ti_enabled and args.only_detections else 0)

        extra = extra_fields_for(provider, known_enabled, use_hashlookup)
        if args.json:
            write_json(args.json, rows, extra)
        if args.csv:
            write_csv(args.csv, rows, extra)

    except RequestException as e:
        fail(f"HTTP error: {e}")
    except (HiveError, AuthFailed, OSError) as e:
        fail(e)
    finally:
        cache.close()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        console.print("\n[bold yellow]Operation cancelled by user.[/]")
        sys.exit(0)
