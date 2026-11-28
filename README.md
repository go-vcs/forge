# forge

<img src="https://raw.githubusercontent.com/go-vcs/brand/main/avatar/go-vcs-forge.png" width="96" alt="go-vcs forge" align="right">

[![Go Reference](https://pkg.go.dev/badge/github.com/go-vcs/forge.svg)](https://pkg.go.dev/github.com/go-vcs/forge)
[![License](https://img.shields.io/badge/license-BSD--3--Clause-blue.svg)](LICENSE)
[![CI](https://github.com/go-vcs/forge/actions/workflows/ci.yml/badge.svg)](https://github.com/go-vcs/forge/actions/workflows/ci.yml)
[![Landing](https://img.shields.io/badge/landing-go--vcs.github.io-0079A8.svg)](https://go-vcs.github.io) [![Docs](https://img.shields.io/badge/docs-go--vcs.github.io%2Fdocs-0079A8.svg)](https://go-vcs.github.io/docs/main/)

Light, secure Git forge: hosting, web UI, admin gRPC, Actions runners via GARM.

Status: milestone 4 (push over SSH; see below). The admin gRPC API and its CLI, read-only `git clone`
and `git fetch` over SSH and smart HTTP (protocol v2), OIDC sign-in through the
go-authn bridge, and a read-only web UI are implemented. With `--web-listen`
and `--repos-root` the web listener serves, for each repository the viewer may
read (owner, or exported with `git-daemon-export-ok`; anything else is a 404),
the tree, blob, raw file, commit log and commit diff pages; every git command
runs with a deadline, a bounded output and a bounded concurrency. `git push`
over SSH is served with an in-process policy (permission, protected refs,
atomic updates, size limits). Pull requests are still design only. Read [docs/design.md](docs/design.md)
for the goals, the security invariants, how the work is split between
`go-vcs/forge`, `go-vcs/gitproto` and `go-vcs/actions`, and the milestones.

[docs/agent-vcs.md](docs/agent-vcs.md) designs (not yet implemented) an
agent-oriented layer on top of git: writes and reads without a clone, change
ids stable across rebase, merges only on a CI verdict for the exact merged
commit, path-scoped leases, one local daemon per machine, and atomic changes
across repositories. Git stays the storage and interchange format. The first
milestone is the local daemon against GitHub, before the forge hosts anything.

## Administration with a FIDO2 key

Two binaries, both pure Go (`CGO_ENABLED=0`):

- `forge serve` runs the admin API (gRPC over TLS 1.3) and the local
  enrolment socket.
- `forgectl` administers it: `enrol`, `credentials list|revoke`,
  `users create|list|disable`, `identities bind|list|unbind`.

Every change is signed by the administrator's hardware key, one touch and one
user verification per call, bound to the TLS connection and to a single-use
server nonce. Reads open a short session with one touch. The byte layout and the
list of refusals are in [docs/admin-api.md](docs/admin-api.md).

```sh
forge serve --db forge.db --tls-cert cert.pem --enrol-socket /run/forge/enrol.sock \
    --rp-id forge.example --aaguid <model AAGUID> --mds-blob blob.jwt
forgectl enrol --socket /run/forge/enrol.sock --rp-id forge.example --name laptop-key
forgectl --server forge.example:8443 --rp-id forge.example --credential-id <hex> users create alice
```

The TLS key is read from `--tls-key` or the systemd credential `tls.key`; no
secret is accepted on the command line, in the environment or in a URL.
Enrolment is possible only over the Unix socket, and only for a key whose
attestation chains to the FIDO MDS3 blob (verified at start) and whose AAGUID is
on the allowlist; there is no switch to relax either.

## Clone and fetch over SSH

```sh
ssh-keygen -t ed25519 -N '' -f ssh_host_key        # the host key is never generated
forge serve ... --ssh-listen :2222 --ssh-host-key ssh_host_key --repos-root /srv/repos
git clone ssh://git@forge.example:2222/alice/project.git
```

Repositories are bare, at `<repos-root>/<owner>/<name>.git`. A user
authenticates with a public key registered through the admin API; only
`git-upload-pack` (protocol v2) and `git-receive-pack` run (no shell, pty,
forwarding or agent). A reader must own the repository, be one of its
collaborators, or the repository must contain a `git-daemon-export-ok` file; a
missing and a forbidden repository answer alike.

## Push over SSH

```sh
forgectl ... repo add-collaborator alice/project bob
forgectl ... repo protect alice/project refs/heads/main
forgectl ... repo protect alice/project 'refs/tags/*'
git push ssh://git@forge.example:2222/alice/project.git main
```

The owner and the collaborators may push; a reader who is neither gets
`permission denied`. The policy runs in the forge, with no hook: a protected
ref (an exact name, or a prefix ending in `/*`) cannot be deleted or rewritten,
only fast-forwarded; the branch `HEAD` points to cannot be deleted; a branch
must point to a commit; every object a new tip needs must be present
(connectivity is checked in a quarantine, so a refused push leaves no object
behind); an `atomic` push applies all its commands or none. Each ref update is
a compare-and-swap under a per-repository lock, so two pushes racing on one
ref cannot both win. Only `refs/heads/*` and `refs/tags/*` can be pushed, new
ref names must be ASCII, names that differ only by case or Unicode form from an
existing ref are refused, received objects are checked by git (`--strict`), and
an SSH connection lasts at most one hour and ends when its account is disabled.
Bounds, all refused cleanly: 100 commands, 1 KiB ref names
and 1 MiB of commands per push, `--push-max-pack-bytes` (512 MiB) and
`--push-max-objects` (1,000,000) per pack (a pack may not inflate to more than
1 GiB, nor an object or a delta result to more than 100 MiB), plus the session limits of the clone
path. `git-receive-pack` is not served over HTTP: HTTP here is anonymous and
read-only, and a push needs an account, so the answer names SSH. The access
data is administered through the admin API ([docs/admin-api.md](docs/admin-api.md)).
The host key is read from `--ssh-host-key` or the systemd credential
`ssh_host_key` (ed25519, no passphrase, owner-only permissions). Bounds:
`--git-timeout` per request, `--git-sessions` in total and
`--git-sessions-per-account`, plus fixed caps on authentication tries,
connections per host, request bytes and pkt-line count.

## Clone and fetch over HTTPS

```sh
forge serve ... --http-listen :8444 --repos-root /srv/repos
git clone https://forge.example:8444/alice/project.git
```

Anonymous and read-only: only repositories holding a `git-daemon-export-ok`
file are served, over TLS 1.3 with the admin certificate. A request needs
`Git-Protocol: version=2` (git 2.26 or later does that by default); protocol
versions 0 and 1, the dumb protocol and push (`git-receive-pack`, served over
SSH only) are refused with a message that says so. A private and a missing repository
both answer 404. Bounds: `--git-timeout` per request, `--git-sessions` in
total and `--git-sessions-per-account` (per client address here), plus fixed
caps on header size, body size (as sent and once decompressed), request
bytes and pkt-line count. No credential is accepted in a URL.

## Sign-in with OIDC

Web sign-in goes only through the go-authn bridge (OIDC); the forge has no
passwords. The administrator registers the forge as a client of the bridge:

```sh
forgectl --server forge.example:8443 --rp-id forge.example --credential-id <hex> \
    oidc set-client --issuer https://login.example --client-id forge \
    --redirect-uri https://forge.example:8445/callback   # secret: no-echo prompt
forgectl ... oidc show                                        # never prints the secret
forge serve ... --web-listen :8445 --secrets-key secrets.key
```

- **Who may sign in.** Only an account that the administrator has bound to an
  identity with `forgectl identities bind <issuer> <subject> <login>`. The key
  is the pair `(iss, sub)`: a sign-in never creates an account, never links an
  identity to a session that exists, and never reads an e-mail address or a
  username. Every refusal is the same 403 page. `--public` registers a client
  without a secret (PKCE only).
- **The client secret** is sealed with AES-256-GCM before it is stored, with a
  key from `--secrets-key` (mode 0600) or the systemd credential `secrets.key`;
  without a key a secret is refused, never stored in clear. It is read from a
  no-echo prompt or `--secret-fd`, never from argv, the environment or a URL,
  and it is never returned.
- **The flow** is the authorization code with PKCE S256, state, nonce and the
  RFC 9207 issuer check, over TLS 1.3 only.
- **Sessions** are server side. The cookie is `__Host-` prefixed, Secure,
  HttpOnly and SameSite=Lax, and only its SHA-256 is stored. A session ends
  after 30 minutes idle or 12 hours of age, and with the account or its binding.

## Read-only web UI

With `--web-listen` and `--repos-root`, the web listener shows, for each
repository the viewer may read, the home page, the tree, a blob, the raw file,
the commit log and a commit with its diff. A repository is visible to its
owner, or to anyone when it holds `git-daemon-export-ok`; any other repository,
and any missing one, answers 404. Nothing can be changed from the web. Every
response carries a strict CSP (no inline script or style), `nosniff`,
`no-referrer` and HSTS; names, paths, refs, commit text and diff lines are
escaped, and raw files are never served as a renderable type. Every git command
runs with a deadline, a bounded output and bounded concurrency, and the path,
ref and page parsers are fuzzed.
