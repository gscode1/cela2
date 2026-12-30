# Cela 2.0: proof of concept

Status: PoC complete, 27 December 2026 (verified end-to-end on 3 ARM64 CentOS Stream 10 UTM VMs with Docker MinIO; see `README.md` for measured numbers). An experiment, not ready for real secrets or production.

## The question

> I built agent sandboxes on Kubernetes ([Cela](https://github.com/gscode1/cela)). How much of it did I really need?

Cela 2.0 runs agents in microVMs on 1 or 3 control nodes plus N workers. The PoC was measured on three equal machines. If one machine dies, its agents continue on another. There is no Kubernetes and no separate database to run.

## The demo

This is all the PoC has to do:

1. **Start** an agent from a short YAML file. It works through a list of 20 items, calls an LLM for each one, and saves after each.
2. **Block:** it tries a site it has no grant for. The attempt fails and appears in the events.
3. **Hide the key:** search the sandbox for the API key. It is not there, but the LLM calls work.
4. **Change access live:** add a grant, and the site works. Remove it, and the open connection closes. The agent never restarts.
5. **Pull the plug** on the agent's machine. It starts on another one and continues with the next item.

```yaml
sandbox: researcher
image: ghcr.io/me/researcher:1.0
cpu: 1
memory: 1Gi
state: 10Mi
grants:
  - host: api.anthropic.com
    secret: anthropic-key
```

```bash
cela apply researcher.yaml
cela grant add researcher example.com
cela grant remove researcher example.com
cela list
cela events
cela logs researcher
cela delete researcher
```

Applying a finished sandbox again re-runs it. `cela stop <sandbox>` stops a sandbox without deleting its saved state, `grace:` sets the `SIGTERM` grace period on planned stops, `disk:` sets the guest COW root disk size (1–512 GiB), and `max_restarts:` stops crash-looping sandboxes after that many crashes. `cela version` prints the binary version, and `cela nodes` shows each node's status (`ready`, `draining`, `down`) and version. `cela list` shows restart counts and crash details. Unknown YAML fields and unknown API JSON fields are rejected.

## Setup

On the laptop:

```bash
curl -fsSL https://raw.githubusercontent.com/gscode1/cela2/main/install.sh | sh
cela init root@machine1 root@machine2 root@machine3
cela secret set anthropic-key --host api.anthropic.com --header x-api-key
cela s3 set --endpoint https://s3.example.com --bucket cela-state
```

- `install.sh` installs a fixed version, verifies its checksum, and warns if the install directory is not on `PATH`.
- The macOS CLI is pure Go (built without BoxLite/CGO or etcd). The published Linux binary is the combined node and CLI binary (glibc 2.34 or newer); build with `CGO_ENABLED=0 go build ./cmd/cela` for a static pure-Go Linux CLI.
- `init` uses the laptop's normal `ssh` and honors `~/.ssh/known_hosts` (prompting on a TTY for unknown keys, or pass `--accept-host-keys` for scripts; changed host keys are always refused). It checks that host names resolve, checks each machine, installs the Linux binary for its architecture, creates the keys and certificates (or reuses the existing keys, stopping if they are unreadable or differ between machines), and starts both systemd units (`cela.service` and `cela-sandbox.service`).
- A released CLI downloads the matching node binary, and a source build needs `--binary`, `--version`, or `--base-url`. Verified downloads are cached and their SHA-256 is checked again on each use. Uploads use `scp -C` and show progress.
- The machines need glibc 2.34 or newer (Ubuntu 22.04+, Debian 12+, RHEL 9+).
- The S3 bucket must already exist and be reachable from the machines, not just the laptop. A fresh 3-node `init` reminds you to run `s3 set`, and `cela demo` fails fast without S3 on a multi-node or control-only cluster.
- `cela join --from root@machine1 root@worker1` adds workers once S3 is set, using the same checks and binary. `cela nodes` lists all nodes. `init --control-only` sets up control nodes that run no sandboxes and need no KVM.
- Re-running `init` or `join` upgrades nodes in place: binaries are staged (saving `/usr/local/bin/cela.prev`), drained, swapped, restarted one node at a time, and uncordoned. Silent role changes require `--allow-role-change`. `cela init --skip <host>` upgrades the 2 surviving control nodes of a 3-node cluster; `cela control replace` replaces a dead control member; `cela backup` / `cela init --restore` export and restore logical cluster records (keeping secrets sealed and advancing `rev_offset`); `cela config --from` recovers a lost laptop config without restarting services. Going from 1 to 3 control nodes in place is refused.
- `secret set` and `s3 set` ask for the secret values (including S3 access key and secret key), so they never appear in shell history.
- The laptop keeps one config file with the addresses of the control nodes, the CA certificate and the admin key. If one machine is down or does not answer a read within 10 s, the CLI tries the next. `init` backs up a different cluster's config to `config.yaml.bak.<timestamp>` before replacing it.
- `demo/try-local.sh` sets up one node in a local Lima VM, without S3 or failover.

## How it works

![How Cela 2.0 works](architecture.svg)

Control-only nodes run `cela.service` without `cela-sandbox.service`. Single-node clusters store `/state` locally when S3 is not configured.

| Part | Choice |
|---|---|
| Program | One Go binary on every machine, run as two systemd units: `cela` (`OOMScoreAdjust=-500`, `CPUWeight=500`, `IOWeight=500`, `WatchdogSec=30`: API, embedded etcd, egress proxy, image puller with 24 h unused-bundle GC) and `cela-sandbox` (BoxLite microVMs in `PrivateNetwork=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `NoNewPrivileges=yes`, and `InaccessiblePaths=` hiding keys, etcd data, local-state, and `/run/cela/etcd`, bridged to the proxy over a Unix socket) |
| Records | etcd, built into `cela`. On control nodes only. Sandbox specs (`/sandboxes/`), runtime status (`/sandbox-status/`), and latest state keys (`/sandbox-state/`) are stored separately so `.commit` saves never rewrite specs or wake `/sandboxes/` watches; nodes keep a watch-backed in-memory cache (30 s periodic resync) for reconciliation and zero-etcd-read inbound HTTP forwarding. Local clients use a `0600` Unix domain socket under `/run/cela/etcd/etcd.sock`; workers use the mTLS client API on `:2379` with cert-CN RBAC (`worker:<name>`). Three control nodes also use mTLS peer traffic on `:2380`, restricted to control-node certs carrying `cela-control.internal`. Both ports require a certificate from the cluster CA and listen on all interfaces unless their URL is loopback (`localhost`, `127.0.0.0/8`, or `::1`). `cela.service` exits immediately if embedded etcd stops unexpectedly |
| MicroVMs | BoxLite `v0.18.0` (`BOXLITE_TELEMETRY=off`). `cela` pulls OCI images on the host network (pre-pulled on every node that runs sandboxes on `apply`, with exponential backoff on failure) and passes local OCI bundles to `cela-sandbox` via `WithRootfsPath`. On ARM64 Linux, `cela` downloads the SHA-256-pinned `libkrunfw.so.5`, extracts the raw ARM64 `KERNEL_BUNDLE` Image, verifies a `.sha256` sidecar on startup, and boots BoxLite via `custom-kernel` / `SetKernelPath` (avoiding BoxLite's static glibc-2.28 `dlopen` bug) |
| Network | Kernel-enforced isolation via systemd `PrivateNetwork=yes` on `cela-sandbox`: private `lo` only (no default route, no DNS, no host `127.0.0.1` or LAN, no `nftables`). A small TCP-to-Unix-socket bridge on `cela-sandbox`'s `lo` forwards to `cela`'s egress proxy. The proxy reuses Cela's rule-evaluation and tunnel-tracking design (reading grants from etcd instead of Postgres) plus selective TLS MITM for secret-bearing hosts, with at most 256 concurrent connections per sandbox. Sandboxes receive `HTTP_PROXY`/`HTTPS_PROXY` with a per-sandbox random token |
| State | One `.tar.gz` copy of `/state` per save in any S3-compatible bucket. etcd records which object name is the latest |
| Access | One rotatable admin key (`cela admin rotate-key`, stored as SHA-256 hash in `/config/admin_key_hash`) for the CLI, plus an optional token per sandbox that opens only its `/v1/sandboxes/<name>/http/...` route. Inter-node calls (`logs`, `exec`, `http`, `drain`) authenticate with mTLS client certificates (never `admin.key`); `logs`, `exec`, and `drain` allow only unrevoked control certs. `cela nodes revoke <name>` removes a worker's etcd user/role and adds it to `/revoked-nodes/` |
| Secrets | Stored in etcd, sent only over TLS, added to requests by the proxy |

**Failover.** Each machine renews its claims every 3 s. The 15 s self-fence deadline is measured from *before* the last successful renewal RPC was sent, using `CLOCK_BOOTTIME` (so VM pause/suspend still counts, not just `CLOCK_MONOTONIC`). At 15 s without renewal, it hard-kills its sandboxes (`ForceRemove`, no grace wait, no exit save) and closes their proxy connections; every proxy dial and request also checks the local lease deadline fail-closed. At 25 s, another machine may claim them with a higher claim revision. Exit code 0 marks the sandbox finished (not restarted); crashes and machine loss restart it. On boot or reconnect, a node purges orphaned local BoxLite boxes it no longer owns in etcd before reclaiming.

**Saves.** `/state` is bind-mounted into the sandbox. While running, the agent saves by writing a new value to `/state/.commit` and waiting for the same value in `/state/.committed` (matching `docs/requriments.md`); exit code 0 also saves automatically. S3 cannot refuse an old save, so it never decides anything. Every save streams and disk-spools one `.tar.gz` archive (max `1Gi` `state:` limit, capped at 2 concurrent state ops per node with timeouts scaling up to 4 min, using a cached pooled S3 client per config) sealed with chunked AES-256-GCM under `CELAENC2` (object key, chunk index, and final-chunk flag as AAD; older `CELAENC1` and unsealed archives remain readable) under a new name. Upload failures emit `state.save_failed`, and start/restore failures apply cluster-wide crash backoff and emit `sandbox.start_failed`. Leftover working directories under `/var/lib/cela/state` are cleared before etcd opens, and below 1 GiB free disk space on `/var/lib/cela` the node stops claiming, prunes unused images immediately, and fences the largest local `/state` user. Cela then records the key under `/sandbox-state/<name>` in one claim-guarded step (never rewriting `/sandboxes/<name>`) that fails if the machine no longer owns the sandbox. A restart reads the latest name from etcd, never from a list of files in S3. Cela keeps the 5 newest snapshots per sandbox and removes older ones; `cela stop` preserves them and `cela delete` removes them all. A save fails on a symlink with an absolute target or one that leads outside `/state`, and skips Unix sockets and FIFOs. It also fails above 100,000 entries or below 64 directory levels, and each entry counts 512 bytes plus the length of its path and link target towards the `state:` limit. Archives are namespaced by the cluster CA's fingerprint, so clusters sharing a bucket do not collide. `cela s3 set` copies the latest archives to a new bucket. Copies left in the old bucket, and archives that an older version saved under `state/<name>/` in S3, are never deleted automatically.

**Keys.** The proxy decrypts HTTPS only for hosts whose grant has a secret, strips `Authorization`, `Proxy-Authorization`, `X-Api-Key`, `Api-Key`, and `Cookie` before setting (`Header.Set`) the secret header (so SDKs like Anthropic work with a dummy placeholder key), and enforces optional secret `--methods` and `--path-prefix` scoping. Removing a grant that does not exist returns `404`; removing an existing one closes both pass-through `CONNECT` tunnels and active MITM streams and upstream connections. Pass-through `CONNECT` tunnels verify that the TLS ClientHello SNI matches the granted hostname; non-TLS protocols require an explicit `tcp: true` (`--tcp`) grant without a secret.

**Node certificates.** Each node checks its server certificate daily and renews it live via TLS callbacks when within 30 days of expiry.

**Cluster ID and backups.** `cluster_id` is stored under `/config/cluster_id` (initialized from the CA fingerprint for backwards compatibility), decoupling S3 state namespaces from future CA changes. `cela backup` exports durable records with secrets/S3 credentials still sealed, and `cela init --restore` restores them while advancing `/config/rev_offset` so post-restore snapshots rank newer during pruning.

**Observability.** `GET /metrics` (admin auth) exposes Prometheus gauges for etcd health/DB size, free disk, cert expiry, drain state, owned sandboxes, memory budget/reserved, and dropped events. Audit events (including `exec`, secret, S3, token, stop, and drain actions) are mirrored as JSON lines to stderr/journald. Sandbox output is persisted in rotating log files (`/var/lib/cela/logs`, 2×256 KiB per sandbox) so crash logs remain readable until deletion.

**Certificate.** To add a key, the proxy shows the sandbox a certificate signed by a node-local egress MITM CA (`egress-ca.{crt,key}`), completely separate from the cluster identity CA. Cela builds a merged CA bundle (system root CAs plus that node's egress CA), mounts it into the sandbox at start, and sets `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE` and `CURL_CA_BUNDLE` to the merged bundle, plus `NODE_EXTRA_CA_CERTS` to `cela-ca.pem` (and `NODE_USE_ENV_PROXY=1` so Node's `fetch` uses `HTTPS_PROXY`), so both secret-injected hosts and public HTTPS sites (`example.com`) verify.

**Secrets.** Each secret is tied to one host when it is set. The proxy checks this, so a grant cannot send `anthropic-key` anywhere except `api.anthropic.com`. No command shows a value: `cela secret list` prints only name, host, header and update time. `cela secret delete` is refused with `409` while an active grant references the secret. Whole `/secrets/*` and `/config/s3` records are sealed at rest in etcd with AES-256-GCM (`/etc/cela/secrets.key`, etcd key as AAD) to protect snapshots/WAL/backups; because every node must decrypt values in RAM to inject headers, live node root still exposes them. Use test keys with a low spending limit until the PoC is security-reviewed. The `secret set` command stays the same.

**Inbound tokens.** `cela token create <sandbox>` prints a random token once; etcd stores only its SHA-256 hash. Creating a new token or running `cela token revoke` immediately closes live streams opened with the old one. The token is stripped before the request reaches the sandbox, and is deleted with the sandbox.

**Inbound HTTP.** Cookies set by a sandbox are scoped to `/v1/sandboxes/<name>/http/`, because all sandboxes share the API host; `cela port-forward` strips that prefix again, so it does not isolate cookies: browsers share them across all ports on `127.0.0.1`, including other forwarded sandboxes and localhost apps. Go's `ServeMux` redirects paths containing `//` to the cleaned path. Forwarding to an unreachable owner node returns `503 Service Unavailable` (`Retry-After: 1`) so clients retry during failover.

**Memory.** BoxLite's `WithMemory` caps KVM guest RAM only; `cela-sandbox` writes host cgroup v2 `memory.max` on `/sys/fs/cgroup/boxlite/<id>` (and an aggregate cap, the memory budget below, on `/sys/fs/cgroup/boxlite/memory.max`), separate from `cela.service`. `cela.service` sets `OOMScoreAdjust=-500`, so a sandbox that uses too much memory cannot take etcd down with it.

Each node that runs sandboxes has a memory budget of `max(MemTotal - 768, 512)` MiB. The same budget sets the aggregate cgroup cap and limits what the node claims: each sandbox is charged its `memory` + 64 MiB, and a node does not claim one that does not fit. `cela server --memory-budget-mib` overrides only the claim check. Nodes decide on their own, without a central scheduler: the random delay before a claim grows with the share of its budget that the node uses, so fuller nodes claim later (on large hosts running small sandboxes, the bias is small). `cela nodes` shows each node's sandbox count and reserved/budget memory, derived from active claims. A sandbox that fits on no node stays `pending`, and `cela apply`, `cela run` and `cela list` show the reason. Only memory is checked at claim time, not CPU or disk.

**Logs.** `cela logs` attaches to the sandbox's main execution output (via BoxLite's execution attach API) and forwards over mTLS if the CLI connects to a machine that does not currently own the sandbox.

## Scope

**In:** the four primitives (Sandbox, Grant, Claim, Event), one admin key, and 1 or 3 control nodes plus N workers: Linux machines with KVM (optional on control-only nodes) and the same CPU architecture on one network. Authenticated HTTP and WebSocket connections to a sandbox's declared `port`, brokered through the Cela API on `:8443` with the admin key or a per-sandbox inbound token, are now also in scope.

**Out:** users and logins, IdP/SSO, RBAC, sandbox-to-sandbox (A2A) grants, passing on grants, pools, containers, subagents, extensions, sleep and wake, public ingress, TLS/DNS management and per-user auth for sandbox connections, growing from 1 to 3 control nodes in place, credential gateways such as OneCLI, scraping raw kernel-dropped bypass attempts into events (only proxy-denied attempts appear in `events`), OpenTelemetry, RPM and bootc packages, NAT, and any web interface.

**The rule:** if the demo works without it, it is out. New ideas go into `docs/requriments.md`, which is the long-term vision.

## Steps

Each step must work before the next one starts.

The step 1 test is `cmd/step1/main.go`.

| Step | Done when |
|---|---|
| **1. One microVM behind the proxy** | A BoxLite microVM inside an empty network namespace (`PrivateNetwork=yes` / `unshare --net`) boots offline from a local OCI bundle (`WithRootfsPath`, `BOXLITE_TELEMETRY=off`). It reaches an allowed host only through the Unix-socket proxy bridge, fails closed on direct IP, IPv6, hostname, UDP DNS, BoxLite's built-in DNS, host `127.0.0.1` and host LAN IP, and confirms cgroup v2 memory limits are active |
| **2. Grants and keys** | Demo steps 2 to 4 work on one machine, including closing an active streaming or keep-alive connection on `grant remove` and an Anthropic-style SDK call using a dummy placeholder key. `curl`, Python and Node trust both the proxy's certificate and public certificates (`example.com`). A grant that pairs a secret with the wrong host is refused |
| **3. Claims** | `cela init` sets up three machines and pre-pulls the image on all three. A killed agent starts again elsewhere from the beginning, and `cela logs` works regardless of which machine the CLI hits |
| **4. State** | It continues from its last `.commit` save, and exit code 0 finishes without restarting |
| **5. Publish** | The demo works 10 times in a row (using `cela delete` between runs), `install.sh` works on a clean machine, and the README lets someone else repeat it |

## If something fails

- **BoxLite's minimal guest rootfs needs network on first boot, or `gvproxy` misbehaves in `PrivateNetwork=yes`:** try `VmmNative` (built-in initramfs) or pre-warm the guest rootfs once on the host before starting `cela-sandbox`. If `gvproxy` requires a non-loopback interface, add an unrouted dummy interface or veth; otherwise fall back to UID-based `nftables` with explicit cgroup v2 delegation.
- **BoxLite itself is unusable:** try microsandbox, behind the same small interface.
- **Failover starts two copies in normal tests:** fix it or do not publish. It is the main claim.

## Tests for the main claim

1. Pull the power: the agent continues on another machine.
2. Cut the machine off from the other two, but not from the internet: the old copy stops before the new one starts.
3. Reconnect it: its old claim is refused.
4. Crash it during a save: the previous save is used.
5. Freeze it (VM pause or `SIGSTOP`), let another machine take over, then unfreeze it: its late save is refused and its proxy stops forwarding immediately.

## What to measure

Measure Cela and Cela 2.0 on the same hardware, or do not compare them:

- Time from `apply` to the agent's first output
- Time from pulling the plug to the agent's next output (with the agent image already cached on all three machines; measure cold pull separately if shown)
- Memory used by the platform itself, with no agents running
- Number of separate components to install

## What to say honestly

- It is an experiment and has had no security review.
- Secrets are sealed at rest in etcd with `/etc/cela/secrets.key`, which protects snapshots/WAL/backups — not live root compromise of a node.
- Sandboxes on the same machine share `cela-sandbox`'s loopback and rely on per-sandbox proxy tokens for identity.
- In the PoC, the `state:` limit is checked on save rather than enforced as a live disk quota.
- Two copies can overlap briefly in rare cases, such as a frozen machine waking up.
- Work since the last save is repeated.
- All machines share one site, and S3 must stay available.
- With one control node, workers stop their sandboxes if it is down for more than about 8–11 s.
- Workers do not hold `ca.key` or `admin.key` and use least-privilege etcd cert-CN roles (`worker:<name>`), but still hold `/etc/cela/secrets.key`; pair `cela nodes revoke <name>` with rotating third-party secrets if a worker is compromised.
- If the video uses shorter timeouts, say so.
- Similar projects exist: CubeSandbox, OpenShell, Agent Substrate and Kubernetes Agent Sandbox.
