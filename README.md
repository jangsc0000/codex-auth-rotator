# Codex Auth Rotator

Refreshes Codex `auth.json*` files using the OAuth refresh token, fetches
usage limits, and renames files as:

```
auth.json_{Account}_{Weeklylimit}_{5hlimit}
```

`Weeklylimit` and `5hlimit` are percentages (remaining by default).

## Requirements

- Python 3.11+ (uses `tomllib`)
- Codex CLI login files in `~/.codex/` (or `$CODEX_HOME`)

## Usage

Run once (default):

```
python3 /home/jangsc0000/codex-auth-rotator/codex_auth_rotator.py
```

Run every hour:

```
python3 /home/jangsc0000/codex-auth-rotator/codex_auth_rotator.py --interval-seconds 3600
```

Keep `auth.json` in place (do not rename it):

```
python3 /home/jangsc0000/codex-auth-rotator/codex_auth_rotator.py --keep-auth-json
```

Use used percent instead of remaining percent:

```
python3 /home/jangsc0000/codex-auth-rotator/codex_auth_rotator.py --limit-mode used
```

Dry run:

```
python3 /home/jangsc0000/codex-auth-rotator/codex_auth_rotator.py --dry-run
```

Disable account dedupe (process every file independently):

```
python3 /home/jangsc0000/codex-auth-rotator/codex_auth_rotator.py --no-dedupe
```

Delete duplicate files instead of moving them:

```
python3 /home/jangsc0000/codex-auth-rotator/codex_auth_rotator.py --dedupe-delete
```

## Notes

- Refresh uses `https://auth.openai.com/oauth/token` with the same client ID
  Codex uses. Override via `CODEX_REFRESH_TOKEN_URL_OVERRIDE`.
- Usage is fetched from `https://chatgpt.com/backend-api/wham/usage` by default.
  If `chatgpt_base_url` exists in `config.toml`, it will be used.
- If usage is unavailable, `Weeklylimit` or `5hlimit` will be `na`.
- By default, files are grouped by account and only one file per account is
  kept in place. Duplicates are moved to `<CODEX_HOME>/duplicates` unless
  `--dedupe-delete` is used.
