# h0mes-mcp

Zero-dependency Model Context Protocol (MCP) server running on my Debian home server (`h0mes`) over Tailscale. It lets AI coding clients check host health, inspect container and systemd logs safely, search my setup notes, and append change logs without opening raw SSH sessions or reading 28 KB of markdown on every turn.

## Why I wrote it

Changing a container or systemd unit used to mean reading the full setup guide and history file over SSH and rewriting duplicate copies on my PC (~15,000 to 25,000 tokens across four or five turns, plus ~2,200 tokens of raw `docker ps`, `df`, and `journalctl` output for basic health checks). Debian `forky` also blocks global `pip install` under PEP 668, so `h0mes_mcp.py` uses only the Python 3.12+ standard library over stateless Streamable HTTP (`POST /mcp`).

## Tools

1. `server_overview()` returns a ~95-token (375-byte) plain-text snapshot under a 9-second deadline: uptime, load, RAM/swap, CPU temp, pfSense KVM router state, NICs/bridges/Tailscale, storage mounts probed with a 1.5-second timeout, local ADB socket status (`127.0.0.1:5037` with serials stripped), and Docker container health via `/var/run/docker.sock` separating stopped CasaOS standby apps (`Exited 0/137/143`) from crashes or split Compose stacks.
2. `service_inspect(target, lines=25)` resolves Docker containers case-insensitively over `/var/run/docker.sock` (skipping `Config.Env` and demultiplexing 8-byte log frames in Python) or queries `systemd` units via `journalctl --output=json`. It strips ANSI escapes before redacting secrets, MACs, phones, and OTPs, filters telephony unit lines per journal entry, and wraps output in `<untrusted_log_data_<nonce>>`.
3. `docs(doc, section, query)` lists headings (~215 tokens, with a symlink split-brain check), reads one `##` section via a CommonMark fence parser, or searches across the server docs.
4. `log_history(title, details, date)` validates code fences, locks `.h0mes_docs.lock` with `flock`, rotates timestamped `.bak` backups (newest 10), preserves file mode (`os.fchmod`), swaps `HISTORY.md` via `os.replace()` + directory `os.fsync()`, and logs an audit line to stderr.
5. `update_guide(section, content, mode)` updates a single `##` section in `SERVER_GUIDE.md`, restores unchanged `[REDACTED]` lines from disk during `replace` edits, and returns a short unified diff.

## Faults and edge cases I hit

1. `tempfile.mkstemp()` creates temp files as `0600`, so `os.replace()` dropped read permissions on `SERVER_GUIDE.md` until `stat().st_mode` was copied via `os.fchmod()` before replacing.
2. Splitting markdown on `^## ` broke when bash code blocks contained `##` comments, and an unclosed fence at EOF poisoned later appends. Validating edits between synthetic `## _a` and `## _b` headings inside a CommonMark fence parser fixed both.
3. `journald` splits multi-line `print()` calls on newlines, and inspecting `user-1000.slice` dumped user stdout without matching the telephony unit name. I patched the notifier to log character counts instead of SMS bodies, blocked `.slice`/`.scope` targets, and filtered journal JSON entries by `_SYSTEMD_USER_UNIT` + `SYSLOG_IDENTIFIER`.
4. Live `adbd` on `127.0.0.1:5037` sends `b"OKAY"` and the 4-hex length in separate TCP writes, so a single `sock.recv()` truncated responses until replaced with `recv_exact()`.
5. Reading `/proc/<pid>/cmdline` directly can block on `mmap_lock` for `D`-state processes, and `with ThreadPoolExecutor` hangs in `shutdown(wait=True)` on wedged SATA/NTFS `statvfs()` calls. Checking `/proc/<pid>/comm` first and probing mounts on daemon threads with a per-mount in-flight guard avoids both hangs.
6. In `systemd --user`, `ProtectSystem=strict` left `$HOME` writable until `ReadOnlyPaths=%h`, `ReadWritePaths=%h/docs`, and an `ExecStartPre` canary test were added, while simultaneously marking every mount `ro` in `/proc/mounts`. Parsing super-block options after ` - ` in `/proc/self/mountinfo` eliminated the false read-only alerts.
7. An idempotence check (`scrub(scrub(x)) == scrub(x)`) caught `\s*` backtracking on `Authorization: [REDACTED]` eating the space on a second pass, which would have broken line-level secret restoration in `update_guide`.

## Boundaries

1. Network and auth: `verify_request()` drops non-allowlisted IPs at `accept()` time (`TasksMax=64`), pinned to loopback and explicit `/32` Tailscale client IPs. Requests require a per-device 256-bit Bearer token (`MCP_TOKENS`, checked with `hmac.compare_digest`), valid `Host` and `MCP-Protocol-Version` headers, and no `Origin` or `Sec-Fetch-Site` headers.
2. Write jail: `h0mes-mcp.service` sets `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ReadOnlyPaths=%h`, `ReadWritePaths=%h/docs`, `PrivateTmp=yes`, and `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`. Writes outside `~/docs` fail with `EROFS`.
3. `docker` group note: The host user is in the `docker` group for `/var/run/docker.sock`, which is root-equivalent on Linux if the Python runtime itself were ever compromised. Inside `h0mes_mcp.py`, requests are `GET`-only and restricted by `DOCKER_PATH_RE` to container list, inspect, and log paths.
4. Untrusted logs: Read tools set `readOnlyHint: true` and write tools set `destructiveHint` so clients can prompt before doc writes; writes are rate-limited to 10/min and audited to journald.

## Setup

```bash
python3 h0mes_mcp.py self-test
python3 h0mes_mcp.py scan-repo

mkdir -p ~/docs
cp config.env.example config.env && chmod 600 config.env
python3 h0mes_mcp.py gen-token
cp h0mes-mcp.service ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now h0mes-mcp.service
```

Client config (`mcp_config.json`):

```json
{
  "mcpServers": {
    "h0mes": {
      "url": "http://100.64.0.10:8765/mcp",
      "headers": {
        "Authorization": "Bearer <64-hex-device-token>"
      },
      "timeoutSeconds": 15
    }
  }
}
```
