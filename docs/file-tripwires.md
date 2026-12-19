# File-read tripwires (`flytrap watch`, Linux)

A decoy normally trips when it is *used*: a request with the token, a login with the password. An agent
that reads a decoy file but tries the real credential sitting next to it first is caught late, or not at
all. `flytrap watch` closes that gap on Linux hosts: it reports the moment a decoy file is opened.

```
flytrap watch                 # every decoy file planted on this host
flytrap watch ~/ /srv/app     # only decoy files under these paths
```

It runs in the foreground until Ctrl-C or SIGTERM (run it under systemd or your process supervisor), and
prints `watching N decoy files` once its watches are in place. It reaches the trap server like every other
CLI command (`FLYTRAP_SERVER` / `FLYTRAP_TOKEN`, or the local data directory). On macOS and Windows it exits
with code 2: `file-read tripwires need Linux (inotify)`.

## What is watched

Only files that exist **solely as decoys**, planted on this host (the host name `flytrap plant` recorded):

- whole files Flytrap created (`insert: create` packs: runbooks, honey files, `.mcp.json`, `~/.docker/config.json`, ...);
- append targets Flytrap created because they did not exist (`create_missing: true` packs, e.g. `~/.pgpass` on a host that had none).

A real file Flytrap appended a decoy to (your `.env.production`, an existing `~/.aws/credentials`) is never
watched: your application reads it all the time, and every read would be a false alarm. Those decoys still
trip when they are used.

The watcher asks the trap server for the manifest at start and every 30 seconds (`--refresh`), so decoys
planted or removed while it runs are picked up.

## How it works

- inotify (`IN_OPEN`) on the **parent directory** of each decoy file, filtered by name. A directory watch
  follows the name, so it keeps working when the file is replaced or deleted and recreated. Listing a
  directory or `stat`-ing a file is not an open and is not reported; `cat`, `grep -r`, editors, `cp` and
  `tar` are.
- At most one report per file every 10 seconds.
- Each open is posted to the trap server's admin API (`POST /api/file-open`, admin token). The server
  checks it against the manifest (active decoy, this host, this exact path, a file Flytrap created) and
  records a `file-open` event: protocol `host`, source `host:<hostname>` (there is no IP), `detail.path`.
  From there it is a decoy touch like any other: it opens or extends an incident, gets a verdict and alerts.
- Several different decoy files opened within 10 seconds is evidence `rapid_decoy_reads:N`: people open
  one file at a time; agents and scripts read a directory.

## Flytrap's own reads

`flytrap plant` reads files it appends to (and scans `.env` files for naming), and `flytrap remove` reads
every decoy file and rewrites shared ones. Before touching files, both ask the server to ignore file-open
reports for the decoys involved for two minutes (`POST /api/decoys/quiet`, renewed before each step, capped
at ten minutes). Removed decoys are ignored afterwards anyway. A read by someone else during that short
window is missed; it is only ever the window of a plant or remove you started yourself.

## Caveats

- **It cannot see who opened the file.** inotify reports the open, not the process or user. Backup agents
  (restic, borg, rsync, Time Machine-style snapshots), file indexers (`updatedb`/`locate`, desktop search),
  antivirus and endpoint scanners, `grep -r` over your home directory, and your own AI coding agents also
  open files. Exclude decoy paths from those tools, or expect their runs as incidents (their timing is
  regular, which helps when reading the alert). Secret scanners can use `flytrap allowlist` to skip files
  Flytrap created.
- **The host is the source.** File-open incidents are grouped under `host:<hostname>`, separate from the
  network incident the same intruder opens when it uses a credential. Read them together.
- **Linux only**, and only where the watcher's user can read the directories (run it as the user the
  decoys were planted for).
- **Local reads only.** Reads over NFS/SMB from another machine are not seen by inotify on this host.
- **Queue overflow.** Under heavy file activity the kernel can drop events (`IN_Q_OVERFLOW`); the watcher
  logs it.
- It is still passive: the watcher only observes this host's own files and reports to your trap server.
