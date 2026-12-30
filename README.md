# Cela 2.0 (`v0.1.0-alpha.3`)

A Kubernetes-free microVM agent sandbox platform running on 1 or 3 Linux control nodes plus any number of worker nodes, with embedded etcd, a live egress grant and secret-injection proxy, monotonic claim failover, and S3-backed `/state` saves.

> **Experimental alpha.** Not security-reviewed and not ready for production or real secrets. See [Honest limitations](#honest-limitations) and [docs/poc.md](docs/poc.md).

![Demo: 3-node Cela 2.0 cluster install, S3 and LiteLLM secret setup, stateful HTTP agent, secret isolation, egress blocking, and SIGKILL failover](docs/demo.gif)

*3-node install, S3 state and proxy-injected LiteLLM secret, stateful HTTP agent over `cela port-forward` (external callers can also use scoped tokens), default-deny egress, and survival after killing the owner node (waits are cut; failover takes about 24–30 s). Recorded with [demo/demo.tape](demo/demo.tape) and [demo/chat-agent.yaml](demo/chat-agent.yaml).*

## Quickstart

You need one Linux VM with `/dev/kvm` and SSH access:

```bash
curl -fsSL https://raw.githubusercontent.com/gscode1/cela2/main/install.sh | sh
cela init root@<vm-ip>     # or: cela init ubuntu@<vm-ip>  (auto-installs bwrap, uses sudo -n)
cela demo
```

`install.sh` downloads `v0.1.0-alpha.3` (override with `CELA_VERSION`), verifies `SHA256SUMS`, and installs to `~/.local/bin`. It warns you if that directory is not on your `PATH`.

A released `cela` downloads the matching node binary automatically. A CLI [built from source](#build-from-source) has no default release, so pass `--binary`, `--version`, or `--base-url` to `cela init` and `cela join`.

To run your own agent without writing YAML:

```bash
cela run my-agent --image python:3.13-alpine --grant api.anthropic.com=anthropic-key -- python3 -u /app/agent.py
```

With `-f`, `cela run` follows the logs and returns an error if the sandbox failed when they end.

Applying a sandbox again (`cela run` or `cela apply`) restarts it only if its spec changed, but a finished sandbox always runs again. `cela stop <sandbox>` stops a sandbox without deleting its saved state, and `max_restarts:` stops crash-looping sandboxes after that many crashes (0 means unlimited). `grace:` (1 s–5 m, default 10 s) sets the `SIGTERM` grace period on planned stops, and `disk:` (1–512 GiB) sets the guest COW root disk size. Unknown YAML fields and unknown API JSON fields are rejected.

`cpu:` accepts `0.125` to `16` in steps of `0.001`. Leaving it out or setting it to `0` means `1`; any other value outside the range is rejected.

### No VM? Try locally

From a clone of this repo, with [Lima](https://lima-vm.io) (`brew install lima`) on macOS 15+ and an Apple M3 or newer (older chips have no nested virtualization):

```bash
./demo/try-local.sh             # 1 node in the VM cela-1
cela demo
./demo/try-local.sh --destroy   # delete the VM
```

- With a `cela` built from source, set `CELA_LINUX_BIN` (a node binary you built), `CELA_VERSION` (a release to download), or `CELA_BASE_URL` (another download location).
- Like any `cela init`, it replaces `~/.config/cela/config.yaml` and backs up a different cluster's config to `config.yaml.bak.<timestamp>`. Set `CELA_CONFIG` to write to another file.
- The VM skips Lima's `nerdctl` download, and `cela init` installs `bwrap` in it.
- It is a single node without failover. The VM's address is not reachable from other VMs, so use real machines for 3 nodes or workers.
- On Linux, run `cela init` against any VM with `/dev/kvm`. The Lima template uses Apple's `vz` driver.

## Architecture

A cluster has 1 or 3 **control nodes**, which run embedded etcd, and 0 or more **worker nodes**, which run none and use the control nodes' etcd. Sandboxes run on both, except on control nodes set up with `--control-only`.

![How Cela 2.0 works: 1 or 3 control nodes with embedded etcd plus worker nodes, two systemd units per node, kernel-isolated BoxLite microVMs, secret-injecting egress proxy, and S3 state snapshots](docs/architecture.svg)

One Go binary (`cela`) runs on each machine as two systemd units (control-only nodes run only the first):

- **`cela.service`** (host network, `OOMScoreAdjust=-500`, `CPUWeight=500`, `IOWeight=500`, `WatchdogSec=30`, `TimeoutStopSec=45`, optional `EnvironmentFile=-/etc/cela/cela.env`): HTTPS API (`:8443`), Prometheus `/metrics` (admin auth), embedded etcd on control nodes (local client API on the `0600` Unix socket `/run/cela/etcd/etcd.sock`; mTLS client API for workers on `:2379` with cert-CN RBAC roles; mTLS Raft peer traffic on `:2380` restricted to control-node certs with 3 control nodes), watch-backed in-memory cluster cache (30 s periodic resync), egress proxy (`/run/cela/proxy.sock`) using a node-local egress MITM CA (`egress-ca.{crt,key}`), OCI image puller with unused-bundle GC, and claim/state reconciler. On `SIGTERM`, it drains and releases its sandboxes gracefully; it exits immediately if embedded etcd stops unexpectedly.
- **`cela-sandbox.service`** (`PrivateNetwork=yes`, `Wants=cela.service`, `Delegate=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `NoNewPrivileges=yes`, `InaccessiblePaths=` hiding PKI, `/etc/cela`, etcd data, local-state, and `/run/cela/etcd`): BoxLite `v0.18.0` microVMs (`BOXLITE_TELEMETRY=off`) with a private loopback-only network namespace, rotating persisted logs (`/var/lib/cela/logs`, 2×256 KiB per sandbox), and a TCP-to-Unix-socket bridge (`127.0.0.1:3128` → `/run/cela/proxy.sock`).

No `nftables` rules, no per-sandbox network namespaces, no Kubernetes, and no separate database.

## Prerequisites

- **1 or 3 control nodes, plus 0 or more workers:** Linux machines with `/dev/kvm` (not needed with `--control-only`), cgroup v2, systemd, and SSH access as root or as a user with passwordless `sudo`. `cela init` and `cela join` install `bubblewrap` (`bwrap`) if it is missing.
  - glibc 2.34 or newer: Ubuntu 22.04+, Debian 12+, or RHEL 9+ / CentOS Stream 9+.
  - All nodes need the same CPU architecture.
  - PoC tested on 3 ARM64 CentOS Stream 10 VMs (SELinux Enforcing, glibc 2.39) in UTM on Apple Silicon.
  - On ARM64 CentOS Stream 10, `cela` automatically extracts the raw `KERNEL_BUNDLE` ARM64 `Image` from `libkrunfw.so.5.4.0` and boots BoxLite via `custom-kernel`.
- **1 S3-compatible bucket** (MinIO, R2, S3, etc.), needed with 3 control nodes or any worker. The bucket must already exist, and its endpoint must be reachable from the nodes, not just from your laptop. A single node without workers keeps state locally.
- **Firewall:** allow `:2379` (etcd clients) and `:2380` (etcd peers, 3 control nodes only) only between cluster nodes. Every control node opens `:2379`, even without workers. Both ports require a certificate from the cluster CA. Your laptop and all nodes need `:8443`.
- **Laptop CLI:** on macOS, pure Go with no BoxLite or etcd linked. The published Linux release binary is the combined node and CLI binary and needs glibc 2.34 or newer; for a static pure-Go Linux CLI, build with `CGO_ENABLED=0 go build ./cmd/cela`.

## Build from source

```bash
# Laptop CLI (macOS or Linux, pure Go)
CGO_ENABLED=0 go build -o ./cela ./cmd/cela

# Node binary (build on Linux with CGO and BoxLite libboxlite.a)
CGO_ENABLED=1 go build -o ./cela-linux-arm64 ./cmd/cela
```

Install your node binary with `cela init --binary ./cela-linux-arm64 ...`, or pass `--version <tag>` or `--base-url <url>` to download one.

## 3-node cluster setup

Three nodes add failover. A single node has local state, no `:2380` peer port, and no failover. To add more machines later, see [Adding worker nodes](#adding-worker-nodes-cela-join). Going from 1 to 3 control nodes in place is not supported. To replace a failed control member in a 3-node cluster, use `cela control replace`; to upgrade the two healthy survivors while one is unreachable, pass `--skip <host>` to `cela init`.

```bash
cela init root@machine1 root@machine2 root@machine3
cela s3 set --endpoint http://<minio-host>:9000 --bucket cela-state
cela demo
```

- A fresh 3-node `cela init` reminds you to run `cela s3 set`. Until you do, `cela demo` fails fast on any multi-node or control-only cluster.
- A released `cela init` downloads the matching node binary. Override it with `--version`, `--base-url`, or `--binary ./cela-linux-arm64`; a source build requires one of them. An explicit `--version` wins over `CELA_BASE_URL`. Downloads are cached on your laptop, and their SHA-256 is checked again on every use.
- It checks that every host name resolves before installing anything (use IP addresses or DNS names, not SSH config aliases), and uploads the binary with `scp -C`, showing progress.
- It checks `/dev/kvm`, cgroup v2, and that all nodes have the same CPU architecture, honors your normal `~/.ssh/known_hosts` (prompting interactively for unknown host keys on a TTY, or pass `--accept-host-keys` for scripts; changed host keys are always refused), installs `bwrap` if missing, generates (or preserves on re-run without `--reset`) the root CA, admin key, and `/etc/cela/secrets.key` (`0600`), issues per-node mTLS certs (`ServerAuth` + `ClientAuth`; control certs carry `cela-control.internal` for `:2380` peer auth, worker certs carry `CN=worker:<name>`), streams keys over SSH stdin, installs both units, starts `cela.service` then `cela-sandbox.service`, and writes `~/.config/cela/config.yaml` (`0600`). If that file belongs to a different cluster, it is first backed up to `config.yaml.bak.<timestamp>`.
- Each sandbox-running node generates its own local egress MITM CA (`egress-ca.{crt,key}`) and mounts only that CA into sandboxes, keeping the cluster identity CA completely out of guests.
- Inter-node calls (`logs`, `exec`, `http`, `drain`) authenticate with verified mTLS client certificates (never `admin.key`); `logs`, `exec`, and `drain` accept only unrevoked control-node certs (or the admin key).
- `cela admin rotate-key` rotates the cluster admin API key live (storing only its SHA-256 hash under `/config/admin_key_hash` in etcd and updating your laptop config). `cela nodes revoke <name>` adds a node to `/revoked-nodes/`, removes its etcd user/role immediately, and blocks its client certificate on peer-forwarded routes and re-registration.
- Pass-through `CONNECT` tunnels inspect the TLS ClientHello SNI and require it to match the granted hostname; use `tcp: true` in YAML or `cela grant add ... --tcp` for non-TLS protocols (cannot be combined with a secret). Secrets support optional `--methods` and `--path-prefix` scoping (stored sealed in etcd); MITM requests strip `Authorization`, `Proxy-Authorization`, `X-Api-Key`, `Api-Key`, and `Cookie` before injecting the secret header.
- The etcd ports `:2379` and `:2380` listen on all interfaces, because the advertised address may not exist on the node (NAT). Only a loopback URL (`localhost`, `127.0.0.0/8`, or `::1`) keeps them on loopback. Clients and peers need a certificate from the cluster CA.
- Re-running it without `--reset` reuses the keys found on the nodes. It stops if a node's keys are unreadable, incomplete, corrupt, or different from another node's. It also refuses a worker node, and a host list that differs from the cluster's existing control nodes (for a single node, a different address).
- Re-running it is also how you upgrade. It stages the new binary on each node (keeping `/usr/local/bin/cela.prev` for rollback), drains each node gracefully before restarting one at a time, waits for each to become healthy, and uncordons it. With 3 nodes, it restarts nodes that are down first, and a healthy one only while the other two are healthy. Silent role changes (`control` ↔ `control-only`) are refused unless `--allow-role-change` is passed.
- `cela drain <node>` and `cela uncordon <node>` cordon a node and gracefully stop/save/release its sandboxes. `cela backup --out backup.json` exports a logical snapshot (secrets and S3 credentials remain sealed ciphertext), and `cela init --restore backup.json --secrets-key <path>` restores it onto a fresh cluster (preserving `cluster_id` and snapshot revision ordering). `cela config --from <user@control>` recovers a lost laptop config without restarting services.
- Each node checks its server certificate daily and renews it live via TLS callbacks when 30 days or less remain. All audit events (including `exec`, secret, S3, token, stop, and drain actions) are mirrored as JSON lines to stderr/journald.
- `secret set` and `s3 set` prompt without echoing so credentials stay out of shell history.
- `cela secret list` shows each secret's name, host, header, and update time, never its value. `cela secret delete <name>` is refused with `409` while an active grant references the secret.
- `cela grant remove` returns `404` if the grant does not exist.
- Cela keeps the 5 newest `/state` snapshots per sandbox, in S3 or in local state on a single node. `cela stop <sandbox>` preserves them; `cela delete` removes them.
- `/state` archives are disk-spooled and streamed (up to 2 concurrent state operations per node, with timeouts scaling up to 4 minutes) and sealed with chunked AES-256-GCM using `/etc/cela/secrets.key` (`CELAENC2` envelope bound to the object key, chunk index, and final-chunk flag as AAD). Older `CELAENC1` and unsealed `.tar.gz` archives remain readable for backwards compatibility. S3 clients are cached and reused per config.
- Sandbox specs (`/sandboxes/`), runtime status (`/sandbox-status/`), and latest state keys (`/sandbox-state/`) are stored separately in etcd so `.commit` saves never trigger `/sandboxes/` watches and status/state writers never clobber spec fields. Nodes serve reconciliation and forwarded inbound HTTP lookups from a watch-backed local cache (30 s periodic resync), and return retryable `503 Service Unavailable` (`Retry-After: 1`) when an owner node is unreachable during failover.
- On startup, sandbox-running nodes clear leftover working directories under `/var/lib/cela/state` before opening etcd (every start restores from S3 or local state). When free disk space on `/var/lib/cela` falls below 1 GiB, the node stops claiming new sandboxes, prunes unreferenced OCI image bundles immediately, and fences the largest local `/state` user. Unreferenced OCI bundles older than 24 hours are also pruned every 10 minutes.
- On ARM64 Linux, the extracted `libkrunfw` kernel image is verified against a SHA-256 sidecar (`<kernel>.sha256`) on startup so upgrades and tampering trigger a fresh verified download.
- A `/state` save fails if it contains a symlink with an absolute target or one that leads outside `/state`. Unix sockets and FIFOs are skipped. Archives in S3 are namespaced by the cluster CA's fingerprint, so clusters can share a bucket.
- `state:` accepts up to `1Gi`. A `/state` save also fails above 100,000 entries, below 64 directory levels, or above the `state:` limit. Besides file contents, each entry counts 512 bytes plus the length of its path and link target towards that limit, so many small files need a larger `state:`.
- `cela s3 set` copies each sandbox's latest archive to the new bucket and can be repeated if it fails. It returns an error as long as an archive is missing, even if the bucket stays the same.
- Cela never deletes archives in S3 that an older version saved under `state/<name>/` (without the cluster fingerprint), nor the copies left in the old bucket after `cela s3 set`. Delete them yourself once you no longer need them.
- Whole-record AES-256-GCM sealing encrypts `/secrets/*` and `/config/s3` JSON in etcd using `/etc/cela/secrets.key` (with the etcd key as AAD, so `Host`, `Header`, `Endpoint`, and credentials are all authenticated).
- Private LAN destinations (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, `fc00::/7`) are blocked by default; opt in per host with `allow_private: true` in YAML or `cela grant add <sb> <host> --allow-private`. Loopback (`127.0.0.0/8`, `::1`) and link-local/IMDS (`169.254.0.0/16`, `fe80::/10`, `fd00:ec2::254`) remain always blocked.
- Pass `--config <path>` (or `CELA_CONFIG`) to target a different config file, and `--reset` on `cela init` to wipe `/var/lib/cela`, `/run/cela`, and `/etc/cela/secrets.key`.

## Adding worker nodes (`cela join`)

Workers add capacity without joining the etcd quorum. They need S3, because their sandboxes can move to any node.

```bash
cela init root@control1                     # or 3 control nodes; add --control-only to run no sandboxes on them
cela s3 set --endpoint http://<minio-host>:9000 --bucket cela-state
cela join --from root@control1 root@worker1 root@worker2
cela nodes                                  # name, role, status, version, sandboxes, memory, API URL, last heartbeat
```

- `--from` names any control node. `cela join` registers each worker's etcd cert-CN user (`worker:<name>` with least-privilege RBAC roles), copies only `ca.crt`, the worker's own cert/key, and `/etc/cela/secrets.key` (never `ca.key` or `admin.key`; leftover copies from older versions are removed on upgrade), and stops if the control node's CA differs from the one in your config.
- It checks every worker before changing any Cela files or services; only `bwrap` may be installed during these checks. It refuses a control node (one with `/var/lib/cela/etcd`), a worker of another cluster, a different CPU architecture, and a hostname already used by another node. Offline nodes drop out of this check after 60 seconds, so do not reuse the hostname of a node that is only temporarily offline.
- With `--control-only`, control nodes need no `/dev/kvm` or `bwrap`. Pass the flag again whenever you re-run `cela init`; switching roles requires `--allow-role-change`.
- **Upgrade:** upgrade the control nodes first by re-running `cela init` with the same hosts and without `--reset`, then re-run `cela join` with the same workers. Both restart one node at a time.
- After `cela init --reset`, run `cela s3 set` and `cela join` again, because the old workers have the old keys.
- **Retire a worker** by running this on it as root. Its sandboxes restart on other nodes from their last save, and it disappears from `cela nodes` within about a minute:

```bash
systemctl disable --now cela-sandbox.service cela.service
rm -rf /var/lib/cela /etc/cela /etc/systemd/system/cela.service /etc/systemd/system/cela-sandbox.service
```

The wipe removes the worker's files. To evict a worker (especially if compromised), run `cela nodes revoke <name>` from your laptop to drop its etcd user/role and deny its certificate on peer routes, and rotate any third-party secrets it could access (since workers still hold `/etc/cela/secrets.key`).

## Inbound HTTP & WebSockets

Declare one HTTP port per sandbox, with `port: 8080` in YAML or `--port`:

```bash
cela run my-agent --image python:3.13-alpine --port 8080 -- python3 -m http.server 8080 --bind 0.0.0.0
```

**The app must bind `0.0.0.0:8080`, not `127.0.0.1:8080`.** BoxLite's `gvproxy` dials the guest NIC (`192.168.127.2:<port>`), so a server on guest loopback is unreachable.

Call it through any node with the CA from `~/.config/cela/config.yaml` (saved here as `ca.pem`) and a token for that sandbox:

```bash
TOK=$(cela token create my-agent)
curl --cacert ca.pem -H "Authorization: Bearer $TOK" https://<node>:8443/v1/sandboxes/my-agent/http/

# The admin key works too, but it controls the whole cluster:
curl --cacert ca.pem -H "Authorization: Bearer <admin_key>" https://<node>:8443/v1/sandboxes/my-agent/http/
```

Keep the trailing slash to avoid a `307`. The `Authorization` header is required, and is stripped before the request reaches the sandbox, whichever credential you use.

A sandbox token opens only `/v1/sandboxes/<name>/http/...` for its own sandbox, and no other API route. Each sandbox has at most one:

- `cela token create <sandbox>` prints the token once. etcd stores only its SHA-256 hash, so a lost token cannot be recovered, only replaced.
- Running `create` again rotates the token, and `cela token revoke <sandbox>` removes it. Both immediately cut live streams opened with the old token.
- `cela delete` removes the sandbox's token too.

For local browsers, chat UIs, and MCP clients, forward a loopback port. The CLI adds the admin key and fails over between nodes:

```bash
cela port-forward my-agent --listen 127.0.0.1:8080
```

`--listen` accepts only loopback addresses and defaults to a random port. Any process on your machine can use the forwarded port while it runs.

Limits in this version:

- `Authorization` and `X-Cela-*` request headers never reach the sandbox, so apps cannot use them for their own auth.
- The API accepts only the `Authorization` header: no cookies and no `?token=`.
- Cookies set by the app are limited to `/v1/sandboxes/<name>/http/`, so other sandboxes never receive them. `cela port-forward` maps them back to `/` and does not isolate them: browsers share cookies across all ports on `127.0.0.1`, so other forwarded sandboxes and localhost apps can receive them.
- Paths containing `//` are redirected to the cleaned path, so apps never see double slashes.
- HTTP/1.1, SSE, and WebSockets work. gRPC does not.
- No sandbox-to-sandbox (A2A) calls: sandbox tokens are for callers outside the cluster, and there are no grants between sandboxes.
- No public ingress.

## Advanced demo

`cela demo` runs the same script as [demo/hello.yaml](demo/hello.yaml) and checks each step. It calls `postman-echo.com` and needs no API keys. It refuses to start if a secret named `demo-secret` already exists. At the end it deletes its sandbox and that secret, unless you pass `--keep`. The full 5-step demo uses [demo/researcher.yaml](demo/researcher.yaml) with an injected API key, on a 3-node cluster.

### Option A: real Anthropic key

```bash
cela secret set anthropic-key --host api.anthropic.com --header x-api-key
cela apply demo/researcher.yaml
```

### Option B: local mock LLM (`demo/mock_llm.py`)

1. Generate a temporary CA + leaf cert for `api.anthropic.com` using `openssl`.
2. Start `python3 demo/mock_llm.py --port 18443 --cert srv.pem --key srv.key --expected-key sk-ant-demo-secret-99999`.
3. Copy `ca.pem` to `/var/lib/cela/demo-ca.pem` on all 3 nodes and add a systemd drop-in `/etc/systemd/system/cela.service.d/demo-mock.conf` appending `--test-upstream api.anthropic.com:443=<host-ip>:18443 --test-upstream-ca /var/lib/cela/demo-ca.pem` to `ExecStart`, then `systemctl daemon-reload && systemctl restart cela.service cela-sandbox.service`.
4. Set the secret and apply [demo/researcher.yaml](demo/researcher.yaml):

```bash
printf 'sk-ant-demo-secret-99999\n' | cela secret set anthropic-key --host api.anthropic.com --header x-api-key
cela apply demo/researcher.yaml
```

### Observing all 5 demo behaviors

```bash
cela list                                   # owner node and box ID
cela logs -f researcher                     # works from any node via mTLS forwarding
cela events                                 # blocked example.org, state saves, failover
cela exec researcher env                    # secret value is absent
cela grant add researcher example.com       # live allow without restart
cela grant remove researcher example.com    # live revoke without restart
# Kill owner node (stop cancels Restart=on-failure so it stays down):
systemctl kill -s SIGKILL cela.service cela-sandbox.service; systemctl stop cela.service cela-sandbox.service
# Sandbox resumes from the last .commit save on another node, finishes exit 0
cela delete researcher
```

## Measured results (ARM64 CentOS Stream 10 PoC)

Recorded across 10 consecutive full demo runs (steps 1–5 with `cela delete` between runs) on 3 UTM VMs (`cela-1`, `cela-2`, `cela-3`) bridged on LAN with Docker MinIO on `192.168.7.100:9000`. Note: no Cela v1 comparison is shown here because Cela v1 was not measured on this hardware.

| Metric | Value |
|---|---|
| `apply` → first output (cold image pull, run 1) | `3.92 s` |
| `apply` → first output (cached image, runs 2–10) | `0.69–1.53 s` (median `0.91 s`, mean `0.95 s`) |
| `SIGKILL` owner → next saved item on new owner (10 runs) | `24.05–29.79 s` (median `28.77 s`, mean `27.41 s`) |
| Idle platform RSS per node (`0` sandboxes) | `120.4–120.5 MiB` (`cela server` ~75.4 MiB + `cela sandbox` ~45.0 MiB) |
| Separate components installed per node | `2` (`cela` binary + `bubblewrap`) |
| Consecutive full demo passes | `10 / 10` (`0` duplicate shims, `0` stale state dirs, `0` SELinux AVCs) |

Additional failover checks from Steps 3–4:

- **Partition (`nftables`, internet kept):** old node (`cela-3`) self-fenced at `18:59:18.521Z` (`rev=25`); peer (`cela-2`) started at `18:59:29.704Z` (`rev=40`) — **11.18 s strictly after** old copy stopped.
- **Crash during save (`docker pause cela-minio`):** stalled `.commit=item-3` / `.committed=item-2` recovered cleanly from save 2 on failover (`resuming from item 3`).
- **Freeze/unfreeze (`cgroup.freeze=1`) + late save:** stale owner immediately self-fenced on unfreeze via `CLOCK_BOOTTIME`, `0` shims remained, and `latest_state_key` was never overwritten.
- **`state:` limit:** `state: 1Mi` sandbox writing 2 MiB of zeros failed with `state.save_failed` (`state exceeds size limit`); `.committed` was not written.
- **Exit 0:** marks `desired_state=finished` / `exit_code=0`, auto-saves `/state` (excluding `.commit`/`.committed`), and does not restart.

## Honest limitations

- This is an experiment with no security review.
- Secrets and S3 credentials are sealed at rest in etcd with whole-record AES-256-GCM (`/etc/cela/secrets.key`), which protects etcd snapshots/WAL/backups if the key is stored separately. It does **not** protect against live root compromise of a node (the proxy must decrypt values in RAM to inject headers).
- Inbound access is one admin key plus at most one token per sandbox. Tokens do not expire and do not identify who is calling.
- Sandboxes on the same machine share `cela-sandbox`'s loopback and rely on per-sandbox random proxy tokens for identity.
- Each sandbox can have at most 256 egress connections open at once.
- `cela exec` returns at most 1 MiB each of stdout and stderr, and marks cut output.
- The `state:` limit is checked at save time, not enforced as a live guest disk quota.
- Two copies can overlap briefly in rare cases (such as a frozen VM waking up before its next check).
- Work completed since the last `.commit` save is repeated on failover.
- All nodes share one site, and the S3 endpoint must stay available (3 control nodes or any worker).
- With a single control node, workers depend on it: if it is down for more than about 8–11 s, all worker sandboxes stop (self-fence) until it returns. Use 3 control nodes to survive the loss of one.
- Workers do **not** hold `ca.key` or `admin.key`, use restricted etcd cert-CN roles (`worker:<name>`), and can be evicted with `cela nodes revoke <name>`. They still hold `/etc/cela/secrets.key` because the proxy decrypts values in RAM to inject headers, so revoking a compromised worker should be paired with rotating third-party secrets it could access.
- Every node that runs sandboxes pre-pulls the image of every running sandbox (with exponential backoff up to 5 minutes on failures), even while the node is full. It skips only sandboxes that need more RAM than its whole budget. Unreferenced bundles are garbage-collected after 24 hours (or immediately below 1 GiB free disk), and many nodes can still hit registry rate limits. Pin images by digest, because `:latest` can resolve differently per node.
- Each node that runs sandboxes enforces its own RAM budget of `max(MemTotal - 768 MiB, 512 MiB)`, charges every sandbox its `memory` + 64 MiB, and waits longer before a claim the fuller it is, so fuller nodes claim later (on large hosts running small sandboxes, the bias is small). There is no central scheduler, so placement is not optimal.
- Only memory is checked before a claim, not CPU or disk. A sandbox that does not fit stays `pending`, and `cela apply`, `cela run`, and `cela list` show the reason. Updating a running sandbox to a `memory` size that no node can fit stops the running box and leaves the sandbox `pending`.
- `--memory-budget-mib` on `cela server` overrides only this check, not the host cgroup cap. Re-running `cela init` or `cela join` overwrites hand-edited systemd units; put persistent overrides in `/etc/cela/cela.env` (`EnvironmentFile=-/etc/cela/cela.env`).
- Tested on ARM64 CentOS Stream 10 VMs; x86-64 and the local Lima setup (`demo/try-local.sh`) have not been tested yet.
- `demo/researcher.yaml` unlinks `/state/.committed` before writing `.commit` to avoid stale guest virtio-fs dentry caching.
- Similar projects exist: CubeSandbox, OpenShell, Agent Substrate, microsandbox, Matchlock, agentkernel, and Kubernetes Agent Sandbox.

## Non-Goals

To keep the platform small and focused on long-running, unattended agents on a small cluster of machines you own:

- No Kubernetes compatibility or CRD system
- No multi-user accounts, IdP/SSO, RBAC, or multi-tenant isolation (inbound tokens are scoped per sandbox, not per user)
- No sandbox-to-sandbox (A2A) grants
- No pools, warm VM caches, subagent trees, GPU scheduling, or web UI
- No public ingress, TLS/DNS management, or per-user auth
- No TPM2/KMS sealing or automated multi-key rotation machinery in core
- No runtime plugin framework (any future backend replaces BoxLite behind `internal/runtime.Runtime`)

## Tests

```bash
go test -v ./internal/... ./cmd/cela
go vet ./internal/... ./cmd/cela
```
