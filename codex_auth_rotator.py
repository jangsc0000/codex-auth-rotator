#!/usr/bin/env python3
"""
Refresh Codex auth.json tokens and rename files with usage limits.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional
from urllib import error, request

import tomllib

CLIENT_ID = "app_EMoamEEZ73f0CkXaXp7hrann"
DEFAULT_REFRESH_URL = "https://auth.openai.com/oauth/token"
DEFAULT_BASE_URL = "https://chatgpt.com/backend-api/"
DEFAULT_USER_AGENT = "codex-cli"

ACCOUNT_FIELD_CHOICES = ("email_local", "email", "account_id", "filename")
LIMIT_MODE_CHOICES = ("used", "left")


@dataclass
class RateLimitWindow:
    used_percent: float
    window_minutes: Optional[int]


@dataclass
class RateLimits:
    primary: Optional[RateLimitWindow]
    secondary: Optional[RateLimitWindow]


@dataclass
class AuthFileRecord:
    path: Path
    auth_data: dict[str, Any]
    tokens: dict[str, Any]
    email: Optional[str]
    account_id: Optional[str]
    last_refresh: Optional[datetime]
    mtime: float


def now_utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def get_codex_home(path_override: Optional[str]) -> Path:
    if path_override:
        return Path(path_override).expanduser()
    return Path(os.environ.get("CODEX_HOME", Path.home() / ".codex")).expanduser()


def normalize_base_url(base_url: str) -> str:
    url = base_url.strip()
    while url.endswith("/"):
        url = url[:-1]
    if (
        (url.startswith("https://chatgpt.com") or url.startswith("https://chat.openai.com"))
        and "/backend-api" not in url
    ):
        url = f"{url}/backend-api"
    return url


def load_base_url(codex_home: Path, profile: Optional[str], override: Optional[str]) -> str:
    if override:
        return normalize_base_url(override)
    config_path = codex_home / "config.toml"
    if config_path.exists():
        try:
            data = tomllib.loads(config_path.read_text())
            profiles = data.get("profiles")
            if profile and isinstance(profiles, dict):
                profile_cfg = profiles.get(profile)
                if isinstance(profile_cfg, dict) and profile_cfg.get("chatgpt_base_url"):
                    return normalize_base_url(str(profile_cfg["chatgpt_base_url"]))
            if data.get("chatgpt_base_url"):
                return normalize_base_url(str(data["chatgpt_base_url"]))
        except Exception:
            pass
    return normalize_base_url(DEFAULT_BASE_URL)


def usage_endpoint(base_url: str) -> str:
    if "/backend-api" in base_url:
        return f"{base_url}/wham/usage"
    return f"{base_url}/api/codex/usage"


def decode_jwt_payload(token: str) -> dict[str, Any]:
    parts = token.split(".")
    if len(parts) < 2:
        return {}
    payload_b64 = parts[1]
    padding = "=" * (-len(payload_b64) % 4)
    try:
        payload_bytes = base64.urlsafe_b64decode(payload_b64 + padding)
        payload = json.loads(payload_bytes.decode("utf-8"))
        if isinstance(payload, dict):
            return payload
    except Exception:
        return {}
    return {}


def extract_account_info(id_token: Optional[str]) -> tuple[Optional[str], Optional[str]]:
    if not id_token:
        return None, None
    payload = decode_jwt_payload(id_token)
    email = payload.get("email") if isinstance(payload, dict) else None
    auth = payload.get("https://api.openai.com/auth") if isinstance(payload, dict) else None
    account_id = None
    if isinstance(auth, dict):
        account_id = auth.get("chatgpt_account_id")
    return email, account_id


def get_filename_account_label(path: Path) -> Optional[str]:
    name = path.name
    if not name.startswith("auth.json"):
        return None
    if name == "auth.json":
        return None
    suffix = name[len("auth.json") :]
    if suffix.startswith("_"):
        suffix = suffix[1:]
    if not suffix:
        return None
    return suffix.split("_", 1)[0]


def sanitize_filename_component(value: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", value.strip())
    return cleaned or "unknown"


def choose_account_label(
    field: str,
    email: Optional[str],
    account_id: Optional[str],
    path: Path,
) -> str:
    label: Optional[str] = None
    if field == "email_local" and email:
        label = email.split("@", 1)[0]
    elif field == "email":
        label = email
    elif field == "account_id":
        label = account_id
    elif field == "filename":
        label = get_filename_account_label(path)

    if not label:
        label = email.split("@", 1)[0] if email else account_id
    if not label:
        label = get_filename_account_label(path)
    if not label:
        label = "unknown"
    return sanitize_filename_component(label)


def extract_error_code(body: str) -> Optional[str]:
    try:
        data = json.loads(body)
    except Exception:
        return None
    if not isinstance(data, dict):
        return None
    err = data.get("error")
    if isinstance(err, dict):
        code = err.get("code")
        return str(code) if code else None
    if isinstance(err, str):
        return err
    code = data.get("code")
    return str(code) if code else None


def refresh_tokens(refresh_token: str, refresh_url: str) -> tuple[dict[str, Any], Optional[str]]:
    payload = {
        "client_id": CLIENT_ID,
        "grant_type": "refresh_token",
        "refresh_token": refresh_token,
        "scope": "openid profile email",
    }
    data = json.dumps(payload).encode("utf-8")
    req = request.Request(
        refresh_url,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with request.urlopen(req, timeout=30) as resp:
            body = resp.read().decode("utf-8")
        parsed = json.loads(body)
        if not isinstance(parsed, dict):
            return {}, "refresh response was not a JSON object"
        return parsed, None
    except error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        code = extract_error_code(body)
        detail = f"HTTP {exc.code}"
        if code:
            detail += f" ({code})"
        return {}, f"refresh failed: {detail}"
    except error.URLError as exc:
        return {}, f"refresh failed: {exc}"


def parse_rate_limit_window(window: Any) -> Optional[RateLimitWindow]:
    if not isinstance(window, dict):
        return None
    used_percent = window.get("used_percent")
    try:
        used_percent_f = float(used_percent)
    except Exception:
        return None
    limit_window_seconds = window.get("limit_window_seconds")
    window_minutes = None
    if isinstance(limit_window_seconds, int) and limit_window_seconds > 0:
        window_minutes = (limit_window_seconds + 59) // 60
    return RateLimitWindow(used_percent=used_percent_f, window_minutes=window_minutes)


def parse_rate_limits(payload: dict[str, Any]) -> RateLimits:
    rate_limit = payload.get("rate_limit")
    if not isinstance(rate_limit, dict):
        return RateLimits(primary=None, secondary=None)
    primary = parse_rate_limit_window(rate_limit.get("primary_window"))
    secondary = parse_rate_limit_window(rate_limit.get("secondary_window"))
    return RateLimits(primary=primary, secondary=secondary)


def get_limits_label(window_minutes: Optional[int]) -> Optional[str]:
    if window_minutes is None:
        return None
    minutes = max(0, int(window_minutes))
    minutes_per_hour = 60
    minutes_per_day = 24 * minutes_per_hour
    minutes_per_week = 7 * minutes_per_day
    minutes_per_month = 30 * minutes_per_day
    rounding_bias = 3
    if minutes <= minutes_per_day + rounding_bias:
        adjusted = minutes + rounding_bias
        hours = max(1, adjusted // minutes_per_hour)
        return f"{hours}h"
    if minutes <= minutes_per_week + rounding_bias:
        return "weekly"
    if minutes <= minutes_per_month + rounding_bias:
        return "monthly"
    return "annual"


def pick_weekly_and_fiveh(rate_limits: RateLimits) -> tuple[Optional[RateLimitWindow], Optional[RateLimitWindow]]:
    weekly = rate_limits.secondary
    fiveh = rate_limits.primary

    if weekly is None and rate_limits.primary:
        label = get_limits_label(rate_limits.primary.window_minutes)
        if label == "weekly":
            weekly = rate_limits.primary
    if fiveh is None and rate_limits.secondary:
        label = get_limits_label(rate_limits.secondary.window_minutes)
        if label and label.endswith("h"):
            fiveh = rate_limits.secondary
    return weekly, fiveh


def format_percent(value: Optional[float], mode: str) -> str:
    if value is None:
        return "na"
    value = max(0.0, min(100.0, value))
    if mode == "left":
        value = max(0.0, 100.0 - value)
    return str(int(round(value)))


def fetch_usage(
    access_token: str,
    account_id: Optional[str],
    base_url: str,
) -> tuple[dict[str, Any], Optional[str]]:
    url = usage_endpoint(base_url)
    headers = {
        "Authorization": f"Bearer {access_token}",
        "User-Agent": DEFAULT_USER_AGENT,
    }
    if account_id:
        headers["ChatGPT-Account-Id"] = account_id
    req = request.Request(url, headers=headers, method="GET")
    try:
        with request.urlopen(req, timeout=30) as resp:
            body = resp.read().decode("utf-8")
        parsed = json.loads(body)
        if not isinstance(parsed, dict):
            return {}, "usage response was not a JSON object"
        return parsed, None
    except error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        return {}, f"usage failed: HTTP {exc.code}: {body[:200]}"
    except error.URLError as exc:
        return {}, f"usage failed: {exc}"


def parse_last_refresh(value: Any) -> Optional[datetime]:
    if not isinstance(value, str) or not value:
        return None
    normalized = value.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def load_auth_record(path: Path, quiet: bool = False) -> Optional[AuthFileRecord]:
    try:
        auth_data = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        if not quiet:
            print(f"[skip] {path.name}: failed to read JSON: {exc}")
        return None

    tokens = auth_data.get("tokens")
    if not isinstance(tokens, dict):
        if not quiet:
            print(f"[skip] {path.name}: missing tokens")
        return None

    id_token_value = tokens.get("id_token")
    email, account_id_from_token = extract_account_info(
        id_token_value if isinstance(id_token_value, str) else None
    )
    account_id = tokens.get("account_id") if isinstance(tokens.get("account_id"), str) else None
    if not account_id and account_id_from_token:
        account_id = account_id_from_token

    try:
        mtime = path.stat().st_mtime
    except OSError:
        mtime = 0.0

    return AuthFileRecord(
        path=path,
        auth_data=auth_data,
        tokens=tokens,
        email=email if isinstance(email, str) else None,
        account_id=account_id if isinstance(account_id, str) else None,
        last_refresh=parse_last_refresh(auth_data.get("last_refresh")),
        mtime=mtime,
    )


def make_account_key(record: AuthFileRecord) -> str:
    if record.account_id:
        return f"account_id:{record.account_id}"
    if record.email:
        return f"email:{record.email.lower()}"
    return f"file:{record.path.name}"


def select_canonical(records: list[AuthFileRecord], keep_auth_json: bool) -> AuthFileRecord:
    if keep_auth_json:
        for record in records:
            if record.path.name == "auth.json":
                return record

    def sort_key(record: AuthFileRecord) -> float:
        if record.last_refresh:
            return record.last_refresh.timestamp()
        return record.mtime

    return max(records, key=sort_key)


def resolve_dedupe_dir(codex_home: Path, override: Optional[str]) -> Path:
    if override:
        path = Path(override).expanduser()
        if not path.is_absolute():
            path = codex_home / path
        return path
    return codex_home / "duplicates"


def collect_auth_files(codex_home: Path) -> list[Path]:
    if not codex_home.exists():
        return []
    return sorted(
        [
            p
            for p in codex_home.iterdir()
            if p.is_file() and p.name.startswith("auth.json")
        ]
    )


def make_unique_path(directory: Path, name: str) -> Path:
    target = directory / name
    if not target.exists():
        return target
    for i in range(1, 1000):
        candidate = directory / f"{name}_{i}"
        if not candidate.exists():
            return candidate
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
    return directory / f"{name}_{timestamp}"


def write_auth_json(path: Path, data: dict[str, Any], dry_run: bool) -> None:
    if dry_run:
        return
    payload = json.dumps(data, indent=2, sort_keys=False) + "\n"
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(payload)


def refresh_record(
    record: AuthFileRecord,
    refresh_url: str,
    dry_run: bool,
) -> None:
    tokens = record.tokens
    refresh_token_value = tokens.get("refresh_token")
    if not isinstance(refresh_token_value, str) or not refresh_token_value:
        print(f"[warn] {record.path.name}: missing refresh_token; skipping refresh")
        return

    refresh_result, refresh_error = refresh_tokens(refresh_token_value, refresh_url)
    if refresh_error:
        print(f"[warn] {record.path.name}: {refresh_error}")
    else:
        id_token = refresh_result.get("id_token")
        access_token = refresh_result.get("access_token")
        refresh_token_new = refresh_result.get("refresh_token")
        if isinstance(id_token, str) and id_token:
            tokens["id_token"] = id_token
        if isinstance(access_token, str) and access_token:
            tokens["access_token"] = access_token
        if isinstance(refresh_token_new, str) and refresh_token_new:
            tokens["refresh_token"] = refresh_token_new
        record.auth_data["last_refresh"] = now_utc_iso()
        record.auth_data["tokens"] = tokens
        record.last_refresh = parse_last_refresh(record.auth_data.get("last_refresh"))
        write_auth_json(record.path, record.auth_data, dry_run)


def update_record_identity(record: AuthFileRecord, dry_run: bool) -> None:
    tokens = record.tokens
    id_token_value = tokens.get("id_token")
    email, account_id_from_token = extract_account_info(
        id_token_value if isinstance(id_token_value, str) else None
    )
    if isinstance(email, str) and email:
        record.email = email
    if not record.account_id and account_id_from_token:
        tokens["account_id"] = account_id_from_token
        record.account_id = account_id_from_token
        record.auth_data["tokens"] = tokens
        write_auth_json(record.path, record.auth_data, dry_run)


def resolve_target_path(
    directory: Path,
    target_name: str,
    account_key: str,
) -> tuple[Path, bool]:
    target_path = directory / target_name
    if not target_path.exists():
        return target_path, False

    existing = load_auth_record(target_path, quiet=True)
    if existing and make_account_key(existing) == account_key:
        return target_path, True
    return make_unique_path(directory, target_name), False


def handle_duplicates(
    duplicates: list[AuthFileRecord],
    dedupe_dir: Path,
    dedupe_delete: bool,
    dry_run: bool,
) -> None:
    if not duplicates:
        return

    if dedupe_delete:
        for record in duplicates:
            if dry_run:
                print(f"[dry-run] remove {record.path.name}")
            else:
                record.path.unlink(missing_ok=True)
                print(f"[dedupe] removed {record.path.name}")
        return

    if not dry_run:
        dedupe_dir.mkdir(parents=True, exist_ok=True)
    for record in duplicates:
        target_path = make_unique_path(dedupe_dir, record.path.name)
        if dry_run:
            print(f"[dry-run] move {record.path.name} -> {target_path}")
        else:
            record.path.rename(target_path)
            print(f"[dedupe] moved {record.path.name} -> {target_path.name}")


def process_account_group(
    account_key: str,
    records: list[AuthFileRecord],
    base_url: str,
    refresh_url: str,
    account_field: str,
    limit_mode: str,
    keep_auth_json: bool,
    dedupe: bool,
    dedupe_dir: Path,
    dedupe_delete: bool,
    dry_run: bool,
) -> None:
    canonical = select_canonical(records, keep_auth_json)
    duplicates = [record for record in records if record.path != canonical.path]

    refresh_record(canonical, refresh_url, dry_run)
    update_record_identity(canonical, dry_run)

    tokens = canonical.tokens
    access_token_value = tokens.get("access_token")
    account_id = tokens.get("account_id")
    if not isinstance(access_token_value, str) or not access_token_value:
        print(f"[warn] {canonical.path.name}: missing access_token; skipping usage")
        usage_payload = {}
    else:
        usage_payload, usage_error = fetch_usage(
            access_token_value,
            account_id if isinstance(account_id, str) else None,
            base_url,
        )
        if usage_error:
            print(f"[warn] {canonical.path.name}: {usage_error}")

    rate_limits = parse_rate_limits(usage_payload) if usage_payload else RateLimits(None, None)
    weekly_window, fiveh_window = pick_weekly_and_fiveh(rate_limits)
    weekly_value = format_percent(
        weekly_window.used_percent if weekly_window else None, limit_mode
    )
    fiveh_value = format_percent(fiveh_window.used_percent if fiveh_window else None, limit_mode)

    account_label = choose_account_label(
        account_field,
        canonical.email,
        canonical.account_id,
        canonical.path,
    )
    target_name = f"auth.json_{account_label}_{weekly_value}_{fiveh_value}"

    if canonical.path.name == "auth.json" and keep_auth_json:
        print(
            f"[ok] {canonical.path.name}: refreshed, usage weekly={weekly_value} 5h={fiveh_value} (kept auth.json)"
        )
    elif canonical.path.name == target_name:
        print(
            f"[ok] {canonical.path.name}: refreshed, usage weekly={weekly_value} 5h={fiveh_value}"
        )
    else:
        target_path, overwrite = resolve_target_path(canonical.path.parent, target_name, account_key)
        if dry_run:
            print(
                f"[dry-run] {canonical.path.name} -> {target_path.name} (weekly={weekly_value}, 5h={fiveh_value})"
            )
        else:
            if overwrite:
                canonical.path.replace(target_path)
            else:
                canonical.path.rename(target_path)
            print(
                f"[ok] {canonical.path.name} -> {target_path.name} (weekly={weekly_value}, 5h={fiveh_value})"
            )

    if dedupe and duplicates:
        handle_duplicates(duplicates, dedupe_dir, dedupe_delete, dry_run)


def run_once(args: argparse.Namespace) -> None:
    codex_home = get_codex_home(args.codex_home)
    refresh_url = os.environ.get("CODEX_REFRESH_TOKEN_URL_OVERRIDE", DEFAULT_REFRESH_URL)
    base_url = load_base_url(codex_home, args.profile, args.base_url)

    files = collect_auth_files(codex_home)
    if not files:
        print(f"[info] no auth.json* files found in {codex_home}")
        return

    records: list[AuthFileRecord] = []
    for path in files:
        record = load_auth_record(path)
        if record:
            records.append(record)

    if not records:
        print(f"[info] no usable auth.json* files found in {codex_home}")
        return

    groups: dict[str, list[AuthFileRecord]] = {}
    for record in records:
        if args.dedupe:
            key = make_account_key(record)
        else:
            key = f"file:{record.path.name}"
        groups.setdefault(key, []).append(record)

    dedupe_dir = resolve_dedupe_dir(codex_home, args.dedupe_dir)

    for account_key, group in sorted(groups.items(), key=lambda item: item[0]):
        process_account_group(
            account_key=account_key,
            records=group,
            base_url=base_url,
            refresh_url=refresh_url,
            account_field=args.account_field,
            limit_mode=args.limit_mode,
            keep_auth_json=args.keep_auth_json,
            dedupe=args.dedupe,
            dedupe_dir=dedupe_dir,
            dedupe_delete=args.dedupe_delete,
            dry_run=args.dry_run,
        )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Refresh Codex auth.json tokens and rename files with usage limits."
    )
    parser.add_argument(
        "--codex-home",
        help="Path to CODEX_HOME (default: $CODEX_HOME or ~/.codex).",
    )
    parser.add_argument(
        "--base-url",
        help="Override ChatGPT base URL (default from config.toml or chatgpt.com).",
    )
    parser.add_argument(
        "--profile",
        help="Config profile name to read chatgpt_base_url from.",
    )
    parser.add_argument(
        "--interval-seconds",
        type=int,
        default=0,
        help="If set, rerun every N seconds. Default runs once.",
    )
    parser.add_argument(
        "--account-field",
        choices=ACCOUNT_FIELD_CHOICES,
        default="email_local",
        help="Account label source for filenames.",
    )
    parser.add_argument(
        "--limit-mode",
        choices=LIMIT_MODE_CHOICES,
        default="left",
        help="Store used percent or remaining percent in filenames.",
    )
    parser.add_argument(
        "--keep-auth-json",
        action="store_true",
        help="Do not rename auth.json; only refresh it.",
    )
    parser.add_argument(
        "--dedupe",
        dest="dedupe",
        action="store_true",
        default=True,
        help="Group files by account and keep only one output per account (default).",
    )
    parser.add_argument(
        "--no-dedupe",
        dest="dedupe",
        action="store_false",
        help="Process each file independently (no dedupe).",
    )
    parser.add_argument(
        "--dedupe-delete",
        action="store_true",
        help="Delete duplicate files instead of moving them.",
    )
    parser.add_argument(
        "--dedupe-dir",
        help="Directory to move duplicate files into (default: <CODEX_HOME>/duplicates).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Show actions without writing or renaming files.",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    interval = max(0, args.interval_seconds)
    while True:
        run_once(args)
        if interval <= 0:
            break
        time.sleep(interval)


if __name__ == "__main__":
    main()
