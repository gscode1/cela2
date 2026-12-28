# Cela 2.0

Kubernetes-free microVM agent sandbox platform on 1 or 3 control nodes + N worker nodes (`cmd/cela` runs `cela.service` on host net and `cela-sandbox.service` in `PrivateNetwork=yes` with BoxLite). Only control nodes run embedded etcd; `cela init --control-only` nodes run no `cela-sandbox.service`.

## Engineering rules
- Do not over-engineer. Keep code clean, simple, and easy for humans and coding agents to maintain.
- Keep scope tight around the 4 primitives (`Sandbox`, `Grant`, `Secret`, `Event`). No extra daemons, Envoy, IdP/RBAC, or abstractions with only one implementation.
- Match existing Go style. Comments explain *why*, not *what*.
- Never delete or skip a failing test. Keep code and docs (`README.md`, `docs/poc.md`) in sync in the same change.
- Never commit, print, or log secrets, keys, tokens, or `.env` files.
- Develop features and parallel subagents in isolated git worktrees (branch from fresh `origin/main`; never commit directly to `main`).

## Key invariants
- `CGO_ENABLED=0 go build ./cmd/cela` must stay pure Go with zero etcd or BoxLite dependencies.
- etcd listens on a local `0600` Unix socket and, for workers, on `:2379` with mTLS (cluster CA client certs required). Never expose it over plaintext TCP.
- Host/guest boundaries: use `os.OpenRoot` for `/state` files; never expose sandbox ports via `WithPort` on shared loopback; strip `Authorization` and `X-Cela-*` before proxying to sandboxes; enforce lease fencing (`isOwnedValid` / claim context).

## Verify
```bash
go test -race ./internal/... ./cmd/cela
go vet ./internal/... ./cmd/cela
CGO_ENABLED=0 go build -o /dev/null ./cmd/cela
```
