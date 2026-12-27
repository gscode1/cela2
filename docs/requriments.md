# Requirements

Status: draft, 26 December 2026. Nothing here has been built or tested yet.

## Goal

A small, self-hosted foundation for running agents across a group of machines, without Kubernetes. It provides isolation, authorization, observability and failover. Everything else is built on top.

## Principles

- **Primitives, not features.** If a sandbox with a port, state and grants can do it, it does not belong in the core.
- **No single point of failure.**
- **Any provider.** The platform needs a Linux machine, never a cloud API.
- **Nothing agent-specific in the core.** It runs any OCI image.

## Design at a glance

```
users, apps  →  3 servers (API, etcd inside)  ←  nodes  →  sandboxes
                                                   ↓
                                              S3 (/state)
```

One program, one API, four primitives. Nodes open the connection to the servers.

| Primitive | Meaning |
|---|---|
| **Sandbox** | An isolated, running OCI image |
| **Grant** | Permission for one holder to do one thing, for as long as it is valid |
| **Claim** | Which node owns a sandbox, and until when |
| **Event** | An append-only record of what happened |

| Grant | Allows |
|---|---|
| `host` | Reaching one host and port (443 by default), optionally with a secret or a signed identity |
| `sandbox` | Connecting to one sandbox |
| `create` | Creating sandboxes from one image, in one pool, up to `max` |
| `events` | Reading events and a read-only sandbox list from one pool |
| `node` | Joining one pool as a node (tokens only) |
| `admin` | Managing everything, including pools and nodes (never for sandboxes) |

Pools and tokens are configuration. A **pool** is a named group of nodes with one isolation type. A **token** identifies an app, script or node. Grants can be held by a sandbox, a token, or a user or group from the company's identity provider (IdP).

```yaml
sandbox: coordinator
pool: trusted
image: ghcr.io/me/coordinator:1.2
cpu: 1
memory: 1Gi
disk: 5Gi
port: 8080
grace: 30m
state: 1Gi
wake: true
env:
  LOG_LEVEL: info
grants:
  - host: api.anthropic.com
    secret: anthropic-key
    delegate: true
  - host: jira-gateway.corp.example
    identity: true
  - host: db.corp.example:5432
  - sandbox: writer
  - create: ghcr.io/me/worker
    pool: workers
    max: 10
```

```yaml
pool: workers
isolation: vm
otlp: https://otel.example.com:4318
s3: https://s3.example.com/workers-state
```

```yaml
token: ci-pipeline
expires: 2027-03-31
grants:
  - sandbox: coordinator
```

The `grants:` list is a short form. Each entry becomes its own record, which can also be written directly:

```yaml
grant: researcher-github
from: sandbox/researcher
to: host/api.github.com
secret: github-token
expires: 10m
delegate: false
```

```yaml
grant: research-access
from: group/research-team
to: sandbox/researcher
```

The IdP is set once for the whole installation:

```yaml
idp:
  issuer: https://sso.corp.example/realms/main
  audience: agents
```

## Requirements

Times and sizes are starting values, to be tuned.

### API

- **API-1** One API serves users, nodes, sandboxes and extensions: apply, delete, list, events and logs, plus the calls that nodes need. `apply`, `delete` and `list` work on sandboxes, grants and tokens. Admins also manage secrets, whose values can be written but never read.
- **API-2** Every write goes through this API, which checks it. etcd is internal and never exposed.
- **API-3** Sandboxes reach the API at `http://api.sandbox.internal`, through their node and without a credential.

### Isolation

- **ISO-1** A sandbox cannot access the host or other sandboxes unless granted.
- **ISO-2** The isolation type is set per pool: `vm` (default), or `container` as an explicit choice for trusted agents.
- **ISO-3** A node that cannot provide its pool's type must refuse to join, never fall back.
- **ISO-4** CPU, memory and disk are limited for every sandbox.
- **ISO-5** Runtimes sit behind one small Go interface. BoxLite comes first.

### Network

- **NET-1** A sandbox with no grants has no network access.
- **NET-2** Grants cannot be bypassed, for example by direct IP or custom DNS.
- **NET-3** The node adds secrets to outgoing HTTPS requests. They are never placed inside a sandbox. Other protocols work, but cannot use secrets.
- **NET-4** Each node has one enforcement point for all sandbox traffic: BoxLite if it passes the tests, otherwise our own proxy. The rules are never split between the two.
- **NET-5** For protocols other than HTTPS, the node looks up the host itself and allows only that address and port.
- **NET-6** Nodes can send all outgoing traffic, their own and that of sandboxes, through a company proxy.
- **NET-7** The company's own certificates can be installed on a node. The node and all its sandboxes then trust them.

### Secrets

- **SEC-1** An admin sets a secret with the CLI, for one pool and one host. The CLI asks for the value, so it never appears in shell history. The value is the full header value, including a prefix such as `Bearer`:

  ```bash
  cela secret set github-token --pool workers --host api.github.com --header Authorization
  ```

- **SEC-2** The CLI encrypts the secret with the pool's public key before sending it. The servers store it but cannot read it. Only the pool's nodes hold the private key.
- **SEC-3** The host and header are locked inside the encrypted secret. The node never sends the secret to another host, whatever the grant says.
- **SEC-4** Unencrypted values never appear in records, events, logs, backups or on disk. The node decrypts a secret in memory, only while one of its sandboxes needs it. No command or API call shows a value.
- **SEC-5** A changed secret is used for new requests, without restarting sandboxes. If a secret is removed or cannot be decrypted, requests that need it are refused and an event is recorded.
- **SEC-6** Other tools, such as a script that reads from Vault, can set secrets in the same way. The core has no Vault integration.
- **SEC-7** The S3 credentials of a pool are encrypted in the same way, but only the node uses them.

### Grants

- **GRANT-1** A grant is a separate record with a holder, a target and an optional expiry. It can be added or removed without restarting the sandbox.
- **GRANT-2** A holder can pass on a grant only if it is marked `delegate`, and never with more access or a later expiry. An admin can create any grant. `create` grants cannot be passed on in v1.
- **GRANT-3** Removing a grant also removes everything passed on from it.
- **GRANT-4** Removed and expired grants stop working at once and close their open connections. A cut-off node may keep using them for up to 60 s, until it stops its sandboxes.
- **GRANT-5** A grant is refused if its secret does not exist in the sandbox's pool, or belongs to another host.
- **GRANT-6** Deleting a sandbox removes every grant from it and to it, so a new sandbox with the same name inherits nothing.
- **GRANT-7** Applying a sandbox's YAML changes only the grants listed there, not grants added separately.

### Identity

- **ID-1** The servers accept logins (JWTs) from one OIDC identity provider, such as Keycloak or Entra. They check the signature, issuer, audience and expiry. Users and passwords are never stored.
- **ID-2** Grants can be held by `user/<name>` or `group/<name>`. Users are matched by the IdP's permanent ID, not by a name that could be reused. Group membership comes from the login. For a `create` grant held by a group, `max` counts per user.
- **ID-3** A sandbox created with a user's login belongs to that user, and so do its children. This cannot be changed. Sandboxes created with a token have no user and act as themselves.
- **ID-4** A sandbox that belongs to a user cannot be shared with other users, because they could then use that user's access.
- **ID-5** For a grant with `identity: true`, the node adds a signed JWT to outgoing HTTPS requests. It names the sandbox, pool and user, is valid for about 5 minutes, and is accepted only by that host. A grant has at most one way to add credentials: `secret`, `identity` or, later, `via`.
- **ID-6** The servers sign these JWTs, and only for the node that owns the sandbox. They publish the public keys in the standard OIDC way, and the signing key can be replaced without downtime.

### Authorization

- **AUTH-1** Tokens are for apps, scripts, nodes and setups without an IdP. They expire and can be revoked. Only their hash is stored. An expired token can no longer be used, but what it created or passed on stays. Deleting it also removes the grants it passed on; its sandboxes stay.
- **AUTH-2** Anyone who can pass on a grant can create a token to hold it.
- **AUTH-3** Only an admin or the creator can change or delete a sandbox. The creator also receives a `sandbox` grant to connect to it, which it can pass on.
- **AUTH-4** When one sandbox calls another, the node identifies the caller and checks its grants.
- **AUTH-5** The agent receives the caller's name in `X-Sandbox-Caller`. For users, this is their name from the IdP. The platform removes the token or login and any forged header.

### Connections and sessions

- **CON-1** The platform forwards connections to a sandbox's `port` without interpreting them, so streaming and WebSockets work.
- **CON-2** Users can connect through any server. Each sandbox has its own subdomain. The operator supplies DNS and certificates.
- **CON-3** Sandboxes call each other at `http://<name>.sandbox.internal`, including across pools.
- **CON-4** A sandbox accepts many connections at once, and the agent separates sessions. Users with different private data need separate sandboxes.

### Subagents

- **SUB-1** A sandbox with a `create` grant can create child sandboxes. Without a pool in the grant, the parent's pool is used. `max` counts children that exist at the same time.
- **SUB-2** A child is never larger than its parent. It gets only the grants its parent passes on.
- **SUB-3** Children survive a parent crash. They are removed when the parent finishes (exit code 0, without `wake`) or is deleted.

### Servers and failover

- **POOL-1** Three servers hold all shared records and serve every pool. They survive losing one.
- **POOL-2** Nodes only make outbound connections, so they work behind NAT. Each node stays connected to all three servers.
- **POOL-3** A node belongs to one pool, and its token covers only that pool.
- **POOL-4** There is no central scheduler. A node claims a sandbox from its pool if it has the CPU, memory, disk and architecture it needs.
- **POOL-5** A sandbox has one valid owner at a time. Only one node can win a claim, and each new claim gets a higher number. Requests with an older number are refused.
- **POOL-6** Nodes renew claims every 10 s and stop their sandboxes after 60 s without renewal, measured with a timer that clock changes cannot affect. Claims expire at 75 s. If the node program hangs, a watchdog stops its sandboxes.
- **POOL-7** A node that restarts or reconnects does not continue old sandboxes unless it still owns them.
- **POOL-8** If a node fails, another node with room in the same pool starts its sandboxes.
- **POOL-9** A sandbox runs until it exits with code 0 or is deleted. Any other exit is a crash. Repeated crashes are retried with growing delays.

### Sleep and wake

- **WAKE-1** With `wake: true`, a sandbox that exits with code 0 is asleep, not finished. It uses no CPU or memory and has no claim. Its grants and children stay.
- **WAKE-2** The next connection, from a user or another sandbox, starts it on any node with room in its pool. The connection waits until the port answers, or fails with a clear error after a time limit.
- **WAKE-3** The agent decides when to sleep. The platform never guesses whether it is idle. A connection that arrives while it is exiting starts it again.
- **WAKE-4** Target: a sandbox with 10 MB of `/state` answers within 3 s of the connection, not counting the agent's own startup. This assumes the image is already on the node.

### Storage

- **STO-1** Records are kept in etcd, built into the three servers. Users never install or manage it separately.
- **STO-2** The rest of the program uses etcd only through a small Go interface: get, list, commit if unchanged, and watch. It uses no etcd-only features, so Postgres stays possible later.
- **STO-3** etcd holds only small records. `/state` files are kept in S3-compatible storage, set per pool with `s3`.
- **STO-4** S3 is needed only for sandboxes that use `state`. Any S3-compatible service works, because it only stores files and never decides ownership.

### Images

- **IMG-1** An image tag is turned into a fixed digest when a sandbox is applied, so failover runs the same code. Applying the YAML again looks the tag up again.
- **IMG-2** Every node in a pool downloads every image its sandboxes and `create` grants use, so failover works when the registry is down. Unused images are deleted. Private registries are supported.

### Stopping and changing

- **STOP-1** To stop a sandbox, the node sends `SIGTERM`, waits for `grace`, then kills it and releases its claim.
- **STOP-2** Applying a changed sandbox stops the old version, then starts the new one with the same `/state`. If only its grants changed, it keeps running.
- **STOP-3** `drain` stops new claims on a node and stops its sandboxes. It has a time limit that the operator can change. After that, remaining sandboxes are killed.
- **STOP-4** A sandbox that exits because its node is draining is always started again elsewhere.

### State

- **STA-1** `/state` follows the sandbox to its new node. Its size is limited by `state` and counts towards `disk`.
- **STA-2** When a sandbox exits with code 0, the node saves `/state` automatically. After a crash or a forced kill it does not, because files may be half-written.
- **STA-3** To save while running, the agent writes a new value to `/state/.commit`, then leaves `/state` unchanged until the same value appears in `/state/.committed`. This is needed only to protect work against crashes.
- **STA-4** For every save, the node uploads a full copy under a new name. The API then marks it as the latest, but only if the node still owns the sandbox. The previous copy stays until this succeeds. A failed save is retried and recorded as an event.
- **STA-5** The latest saved copy is restored on every start. If S3 is down, the sandbox waits. It never starts with empty or older state.
- **STA-6** The agent is responsible for continuing its work, for making actions safe to repeat, and for reading state written by its older versions.

### Observability and recovery

- **OBS-1** Lifecycle and grant changes are recorded as events. Allowed and blocked connections are recorded as counts per sandbox and host. Connection content is never recorded.
- **OBS-2** Every event includes the sandbox's user, if it has one. The platform writes these events, so agents cannot forge them.
- **OBS-3** Events have a maximum age and size, so they cannot fill the servers.
- **OBS-4** Logs and metrics are never stored on the servers. If a pool has an `otlp` endpoint, its nodes send sandbox output, resource metrics and a copy of the events and the details of each connection there using OpenTelemetry.
- **OBS-5** The node adds the sandbox, pool and node name to everything it sends, so agents cannot forge the source.
- **OBS-6** If the endpoint is slow or down, the node keeps a small buffer, then drops data and counts what it dropped. Sandboxes are never blocked.
- **OBS-7** `logs` shows recent output from the node that currently runs the sandbox, and works without an `otlp` endpoint.
- **REC-1** Records and the servers' keys can be backed up and restored. Secrets in a backup stay encrypted, and the backup does not contain the key that opens them. The restore is tested, not assumed. Backing up S3 is the operator's job.

### Installation

- **INS-1** One program is the server, node and CLI. `install.sh` installs a fixed version and verifies its checksum. An RPM is also available. CentOS Stream 10 on x86-64 is the first supported platform for machines. The CLI also runs on macOS.
- **INS-2** `check` tests every host requirement and explains how to fix problems. `init` and `join` run it first.
- **INS-3** A single-machine mode, without failover, lets people try the platform quickly. It keeps `/state` on the local disk, so S3 is not needed.
- **INS-4** `cela init` sets up the three servers from the operator's laptop over SSH: it installs the program, creates the keys and certificates, and starts everything. Nobody copies files by hand.
- **INS-5** More machines join as nodes, not servers, with `cela join` over SSH. A machine without SSH access can use `install.sh` with a join token. It then waits until an admin approves it from the laptop, which sends it the pool's private key, encrypted for that machine only.
- **INS-6** Servers identify each other with certificates from a private certificate authority (CA) made by `init`. Nodes use their own token and never connect to etcd. `status` shows when certificates expire, and one command renews them.
- **INS-7** The CA key and each pool's private key stay with the operator, never in the API or etcd. They are needed to add machines. A lost pool key is replaced by creating a new one and setting its secrets again.
- **INS-8** The CLI reads one config file with the server addresses, CA certificate and credential. If a server is down, it tries the next one.

## Extension contract

An extension is an ordinary sandbox. It uses the same API as everyone else, limited by its grants.

| Call | Needs | Covers |
|---|---|---|
| `apply`, `delete`, `list`, `logs` for sandboxes | `create` | Only sandboxes it created |
| `apply`, `delete`, `list` for grants and tokens | Any grant marked `delegate` | Only what it passed on |
| `events` | `events` | One pool, as a live stream |
| `list` (read-only) | `events` | Name, status and node of each sandbox in that pool |

- **EXT-1** The `events` grant never includes logs, because they can contain private data.
- **EXT-2** An extension can sit in front of a sandbox. If the sandbox's only grant points to the extension, all its traffic must go through it.
- **EXT-3** An extension cannot access etcd, claims, secret values, the host or the runtime. It cannot change sandboxes it did not create, or grants it did not pass on.
- **EXT-4** Extensions choose placement only through the pool in their `create` grant.
- **EXT-5** A failed extension never stops the platform. Sandboxes that depend on it wait until it is back.
- **EXT-6** Deeper changes, such as a new runtime, are compiled into the program. There are no hooks inside the control plane.

## Built on top

These are ordinary sandboxes, not core features:

| Extension | How |
|---|---|
| Schedules | Keeps schedules in `/state`, starts jobs with a `create` grant |
| Human approval | Asks a person, then passes on a short-lived grant. To approve each request, it forwards them itself |
| A user's own access, such as Jira | A gateway receives the signed identity and swaps it for that user's access |
| Dashboards and alerts | Read events, or use any OpenTelemetry backend |
| Agent traces, such as LLM calls | The agent sends its own through a `host` grant to the collector |
| One sandbox per user | A web app calls the API with the user's own login. Their group holds the `create` grant |
| Browser login | A standard login proxy in front of the servers |
| Cost limits | A proxy in front of the LLM |
| Credential gateways, such as OneCLI | The agent's only grant points to the gateway, which adds the keys itself. Later, `via` does this better |
| Task queues | A queue running in a sandbox |
| Warm workers | Starts identical workers in advance with a `create` grant, passes on the grants each task needs, and deletes a worker after one use. Not for sandboxes that belong to a user or need saved `/state` |

## Out of scope

- Custom record types, webhooks and plugins
- Rollout automation, stored versions and rollback
- Detecting stuck agents, time limits, labels, priorities and autoscaling
- Live migration, and saving memory or running processes
- Waiting VMs on each node, to make starts faster. They can be added later without changing the API, if measurements show that booting the VM is most of the delay
- Creating machines, managing public certificates, or a custom Linux distribution. A bootc image can be an example, not a product.

## Known limits

- Three servers at one site still share its power and internet.
- Each pool needs at least two nodes with spare room, or failover will not work.
- Work since the last save is lost when a node or agent crashes.
- Two copies of a sandbox can overlap briefly, for example when a frozen machine wakes up. The old copy cannot save state or use the API, but it may still reach outside services until it stops.
- If two of the three servers are down for over a minute, sandboxes stop.
- If S3 is down, agents cannot save, and sandboxes with `state` cannot start. S3 must be highly available too.
- When a node dies, logs and metrics it had not sent yet are lost.
- Idle sandboxes keep using memory unless they use `wake` and exit. The first connection to a sleeping sandbox is slower. A sleeping sandbox cannot wake itself, so timers need a scheduler that stays awake.
- Nodes are trusted. A compromised node exposes its pool's secrets and saved state, and can fake events. It is outside the platform's guarantees.
- Anyone who can talk to an agent can indirectly use its access.
- In a chain of agents, only the direct caller is known, not the agents before it.
- When a user leaves the company, their sandboxes keep running until an admin deletes them and removes the user's grants.
- Anyone who steals the signing key can pretend to be any sandbox. The servers must be well protected.
- Behind a gateway, events show only the connection to the gateway, not the final host.

## Provider acceptance tests

1. No access to the host or other sandboxes.
2. Zero grants: nothing gets out.
3. One grant: only that host and port are reachable, over HTTPS and other protocols. A direct IP fails.
4. Blocked attempts are reported to the node.
5. The real secret is never visible inside, and common tools accept the HTTPS connection that adds it.
6. Streaming to the port works.
7. The stop signal reaches the agent.
8. CPU, memory and disk limits hold.
9. Grants can be added and removed while the sandbox runs, and removal closes open connections.
10. A changed secret is used for new requests while the sandbox runs. The same works for a signed identity that changes every few minutes.
11. Everything also works through a company proxy and with company certificates.

Each provider also states its isolation type, because tests cannot prove that escape is impossible.

## Build order

1. **Provider tests** for BoxLite on one machine, including CentOS Stream 10 with SELinux enforcing. Its empty allowlist means unrestricted access, so NET-1 needs special care. If it fails any network or secret test (2 to 5, or 9 to 11), our own node proxy is needed first. Also measure how long a start takes, step by step.
2. **Single machine:** a sandbox with grants, a port and events.
3. **Failover:** three machines, etcd, claims, `/state` in S3, `drain`, and sleep and wake.
4. **Access control:** tokens, IdP logins, signed identity, passing on grants, `create` grants and subagents. Until then, only the operator creates sandboxes.
5. **Later:** the `container` type, with a node proxy that enforces its grants, and more than one pool.
6. **Later, if needed:** `via` on a `host` grant. The node checks the grant, then sends the traffic through a gateway such as OneCLI, which adds the key. The agent never sees the gateway's token, and events show the real host. It needs our own proxy, the gateway's certificate in the sandbox, and a gateway that is not a single point of failure.

   ```yaml
   - host: api.github.com
     via: onecli
   ```

**First milestone (step 3):** three machines run one agent, and it survives each of these:

| Test | Expected result |
|---|---|
| Pull the power on its node | It comes back on another node |
| Cut the node off from the servers, but not from the internet | The old copy stops before the new one starts |
| Hang the node program | The watchdog stops the sandbox |
| Reconnect the old node after failover | Its old claim is refused |
| Crash the node during a save | The previous saved copy is restored |
| Stop one server | Nothing changes for running sandboxes |
