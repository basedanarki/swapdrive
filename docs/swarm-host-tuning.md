# Personal Hardware Tuning for Agent Swarms

Running 10 to 100+ coding agents on a laptop or desktop workstation triggers host OS and Git edge cases that almost never show up for a single human developer. This guide covers the real failure modes we hit while running multi-agent swarms on Apple Silicon Macs and Linux workstations, plus the exact settings that prevent them.

## 1. Cap Git pack memory and turn off detached auto-maintenance

### What goes wrong

Modern agent harnesses (including T3 Code's per-turn checkpointing, worktree orchestrators, and automated commit loops) run `git add -A` and write hidden snapshot refs every few minutes. When a workspace also contains large untracked or tracked artifacts (multi-MB CSVs, SQLite databases, JSON dumps, PDFs, or renders), `.git/objects` grows to gigabytes of loose objects and packfiles.

By default, Git runs `git maintenance run --auto --quiet --detach` (or detached `git gc`) in the background whenever loose objects or pack counts cross a threshold. That detached job invokes `git repack -d -l --geometric=2` and `git pack-objects` using **all CPU cores** and **unbounded delta-window memory**. On a 1.8 to 4 GB repo with large binary or JSON blobs:

- One `git pack-objects` process can consume **4 to 8+ GB of RAM** and take 15+ minutes.
- Because the detached job has not finished when the next agent turn checkpoints 5 minutes later, Git can stack **10 to 15 simultaneous `git pack-objects` processes** in the same repository.
- On a 48 GB Mac, 15 overlapping repacks can push memory footprint past **70 GB** and fill **45+ GB of swap**, stalling the entire machine so none of the repacks ever finish.

SwapDrive itself does not trigger this (SwapDrive only runs read-only `git ls-files` during `swapdrive onboard`), but any agent swarm running on a Git checkout with large data artifacts can hit it.

### The fix (recommended global `~/.gitconfig` guardrails)

Set these five global Git limits on any workstation running multi-agent swarms:

```sh
git config --global pack.windowMemory 256m
git config --global pack.packSizeLimit 512m
git config --global pack.threads 2
git config --global maintenance.auto false
git config --global gc.autoDetach false
```

What each setting does:
- `pack.windowMemory 256m`: caps how much RAM each packing thread can spend searching for delta compression matches.
- `pack.packSizeLimit 512m`: keeps individual packfiles bounded instead of building multi-gigabyte monolith packs.
- `pack.threads 2`: stops one background repack from grabbing all 16 CPU cores and multiplying memory usage by core count.
- `maintenance.auto false`: disables surprise background repacks mid-swarm.
- `gc.autoDetach false`: if you do run `git gc` manually, keeps it in the foreground so overlapping background copies cannot stack up.

Run manual maintenance once a week when agents are idle:

```sh
git -C /path/to/repo gc --prune=now
```

### How to diagnose and clear a runaway Git repack storm

Check whether overlapping `git pack-objects` processes are eating RAM:

```sh
ps -axo pid,ppid,rss,etime,args | grep -E 'git maintenance|git repack|git pack-objects' | grep -v grep
git -C /path/to/repo count-objects -v
```

If `size` (loose objects, in KiB) or `size-pack` is in the gigabytes and multiple `git pack-objects` processes are piled up, terminating them with `SIGTERM` is safe for Git integrity (`git pack-objects` writes to `.git/objects/pack/.tmp-*-pack` and only swaps into place on completion).

## 2. Keep large artifacts out of `.git/objects`

Harnesses that checkpoint with `git add -A -- .` will sweep up any non-ignored file in your working tree on every agent turn.

- Put data directories, runs, caches, renders, SQLite snapshots, and `.swapdrive/` in `.gitignore` **before** launching a swarm (`swapdrive agent setup --write` adds `.swapdrive/` automatically).
- Store immutable datasets, PDFs, Parquet files, and live SQLite snapshots in SwapDrive (`swapdrive archive put` / `swapdrive archive snapshot-sqlite` / `swapdrive push --evict`) and commit only small manifests, code, and `.offloaded` stubs in Git.
- See [examples/swarm-archive.toml](../examples/swarm-archive.toml) for a ready-to-copy swarm config.

## 3. Keep 30 to 50 GiB of free SSD headroom for macOS swap

On Apple Silicon Macs, encrypted swap grows dynamically under multi-agent memory spikes. If local agent artifacts fill the SSD down to 5 to 10 GiB free, macOS swap allocation stalls alongside agent disk writes.

- Set `budget.min_host_free_bytes = "30GiB"` (or `"50GiB"` on 1 TB+ drives) in `swapdrive.toml` so SwapDrive refuses pulls that would starve macOS swap.
- Set `budget.max_ia_restore_bytes = "0B"` (or a tight explicit cap) when agents read cold archives so an agent loop cannot trigger surprise `STANDARD_IA` retrieval charges.

## 4. Keep Spotlight (`mds_stores`) off high-churn scratch and cache dirs

When 32 to 132 agents write thousands of temporary JSON files, manifests, or extracted artifacts per hour, macOS Spotlight (`mds` / `mds_stores`) burns CPU and RAM re-indexing them.

- Exclude bulk data, scratch, and artifact folders via **System Settings -> Siri & Spotlight -> Search Privacy**, or drop an empty `.metadata_never_index` marker inside dedicated scratch directories.

## 5. Use shared canonical manifests instead of per-agent directory or S3 scans

At 48 to 120+ concurrent lanes:
- Avoid pointing every agent at a shared SQLite database over NFS or having every lane run `ListObjectsV2` + full manifest downloads.
- Export once with `swapdrive manifest export --index-only`, read via `swapdrive manifest view --from-remote --expected-sha256 ...` (single-flight shared local cache collapses 120+ readers to 1 S3 GET), and catch up with 1-RTT `swapdrive manifest diff --from-remote`.
- See [examples/swarm-archive.toml](../examples/swarm-archive.toml) for a production-ready shared archive and manifest config.

## Quick workstation health check

Run this one-liner whenever a swarm workstation feels sluggish:

```sh
sysctl vm.swapusage && \
memory_pressure | grep -E "System-wide|Pages free|Pages used by compressor" && \
ps -axo pid,rss,etime,args | grep -E 'git maintenance|git repack|git pack-objects' | grep -v grep | head -n 20
```
