# h0mes-mcp

Zero-dependency Model Context Protocol (MCP) server running on my Debian home server (`h0mes`) for both Tailscale IDE clients and local `Ollama` models (`Qwen3-14B` for tool-calling and `Gemma 4 12B` for multimodal docs) on my 16 GB Radeon RX 9060 XT desktop. It lets an LLM check host health, inspect container and systemd logs safely, search my setup notes, and append change logs without opening raw SSH sessions or blowing out a local KV cache on 30 KB of markdown.

## Why I wrote it (and the 16 GB VRAM budget)

On a Radeon RX 9060 XT 16 GB, `Qwen3-14B` quantized at `Q4_K_M` uses ~9.3 GB of VRAM for model weights, leaving ~6 GB for the KV cache and Windows display overhead before spilling over PCIe into system RAM. Changing a container or systemd unit under my old workflow meant reading the full setup guide and history file over SSH and rewriting duplicate copies (~15,000 to 25,000 tokens across 4 to 6 turns), which chewed up local KV cache, slowed prefill, and burned unnecessary tokens on cloud clients too.

Debian `forky` also blocks global `pip install` under PEP 668, so `h0mes_mcp.py` uses only the Python 3.12+ standard library over stateless Streamable HTTP (`POST /mcp`).

## Measured token usage (`30 KB` doc corpus, 40 containers)

| Task | Before (raw SSH + full-file sync) | With `h0mes-mcp` | Saved |
| :--- | :--- | :--- | :--- |
| Full server health check | ~2,200 tokens (5 SSH commands) | ~95 tokens (`371 B` overview) | ~96% |
| Port, path, or runbook lookup | ~7,500 tokens (full `GUIDE` + `HISTORY`) | ~80-220 tokens (`docs` slice/search) | ~97% |
| Container or unit log check | ~1,500-4,000+ tokens (raw logs + `inspect`) | ~350-600 tokens (capped + deduped) | ~80% |
| Log a server change | ~15,000-25,000 tokens (4 files, 4-6 turns) | ~85 tokens (1 call, 0 prior lines read) | ~99% |

Keeping a full check-inspect-log loop under ~800 tokens total keeps `Qwen3-14B` (`Q4_K_M`) and `Gemma 4 12B` comfortably inside 16 GB VRAM with fast prefill and room left over for long multi-step sessions.

## Tools

1. `server_overview()` returns a ~95-token (`371 B`) plain-text snapshot under a 9-second deadline: uptime, load, RAM/swap, CPU temp, pfSense KVM router state, NICs/bridges/Tailscale, storage mounts probed with a 1.5-second timeout, local ADB socket status (`127.0.0.1:5037` with serials stripped), and Docker container health via `/var/run/docker.sock` separating stopped CasaOS standby apps (`Exited 0/137/143`) from crashes or split Compose stacks.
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
7. An idempotence check (`scrub(scrub(x)) == scrub(x)`) and a single-line invariant (`scrub(t) == "\n".join(scrub(l) ...)`) caught `\s*` backtracking across spaces and newlines, which would have mangled multi-line docs and broken secret restoration in `update_guide`.

## Boundaries

1. Network and auth: `verify_request()` drops non-allowlisted IPs at `accept()` time (`TasksMax=64`), pinned to `127.0.0.1` and explicit `/32` Tailscale or LAN workstation IPs (for `Ollama` and IDE clients). Requests require a per-device 256-bit Bearer token (`MCP_TOKENS`, checked with `hmac.compare_digest`), valid `Host` and `MCP-Protocol-Version` headers, and no `Origin` or `Sec-Fetch-Site` headers.
2. Write jail: `h0mes-mcp.service` sets `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ReadOnlyPaths=%h`, `ReadWritePaths=%h/docs`, `PrivateTmp=yes`, and `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`. Writes outside `~/docs` fail with `EROFS`, and `docs()` flags a `split-brain` warning if a raw SSH command ever replaces a `~/` symlink with a regular file.
3. `docker` group note: The host user is in the `docker` group for `/var/run/docker.sock`, which is root-equivalent on Linux if the Python runtime itself were ever compromised. Inside `h0mes_mcp.py`, requests are `GET`-only and restricted by `DOCKER_PATH_RE` to container list, inspect, and log paths.
4. Untrusted logs: Read tools set `readOnlyHint: true` and write tools set `destructiveHint` so clients can prompt before doc writes; writes are rate-limited to 10/min and audited to journald.

## Setup

```bash
python3 h0mes_mcp.py self-test

mkdir -p ~/docs
cp config.env.example config.env && chmod 600 config.env
python3 h0mes_mcp.py gen-token
# edit config.env with generated token(s), tailscale /32s, and /home/<user>/docs paths
cp h0mes-mcp.service ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now h0mes-mcp.service
```

Client config (`mcp_config.json`, using `127.0.0.1` on the server itself or the host's Tailscale IP remotely):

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
