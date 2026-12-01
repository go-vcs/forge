# go-vcs design

Status: draft, 2026-11-26. Milestones 2 (admin gRPC API and CLI, see
[admin-api.md](admin-api.md); clone and fetch over SSH and smart HTTP) and 3
(OIDC sign-in and the read-only web UI: tree, blob, raw, commits, commit
diff, behind `--web-listen` and `--repos-root`) are implemented; the rest is
not.

## Why

go-vcs is a light Git forge (hosting, a GitHub-like web UI, CI) written to
replace a Forgejo install whose security design conflicts with ours. The
conflicts, each read in Forgejo v17.0.2's source:

- an OAuth2 client secret can only be given on a command line
  (`forgejo admin auth add-oauth --secret`, `cmd/admin_auth_oauth.go:36`) or a
  web form, and is stored in clear (`services/auth/source/oauth2/source.go:17`);
- `app.ini` holds every server secret inline, and git hooks run outside the
  service with `INTERNAL_TOKEN`, so per-service secret isolation cannot cover it;
- OAuth2 auto-registration ignores `DISABLE_REGISTRATION`
  (`routers/web/auth/oauth.go:1110`), and an already signed-in user gets an
  external identity linked silently (`routers/web/auth/oauth.go:1100`).

go-vcs is designed from its own stated semantics, not for compatibility with
Gitea/Forgejo. The one deliberate compatibility is with existing runners and
runner managers (see Actions), because that saves building them.

## Invariants

These hold for every component and are tested, not documented only.

1. **No secret in argv, environment or URL.** Secrets come from systemd
   credentials, a file descriptor or a no-echo prompt, and travel only in
   request bodies.
2. **Nobody gets an account by signing in.** Accounts exist only through the
   admin API, against an allowlist; there is no switch to accept every account.
3. **Identities are never linked by e-mail.** An external identity is bound to
   an account by an explicit admin act, keyed on the issuer and subject.
4. **Every parser of untrusted input is fuzzed** (git protocol, pack files,
   protobuf, workflow YAML, webhooks), with its corpus committed, and every
   input has a size, depth and time bound that a test proves is refused.
5. **No component trusts another through a shared static token.** In
   particular there are no git hooks calling back into the server.
6. **Performance is measured against git itself**, single core; slower is a
   defect.

## Repositories

| Repository | Holds |
|---|---|
| `go-vcs/gitproto` | Git wire protocol v2 (upload-pack, receive-pack), pkt-line, pack files and indexes. A library with no forge knowledge, fuzzed and benchmarked against `git`. |
| `go-vcs/actions` | Workflow parsing and planning (matrix, `needs`, expressions) and the server side of the gitea-runner protocol. Reusable without the forge. |
| `go-vcs/forge` | The server: storage, accounts, permissions, SSH and smart HTTP transports, web UI, admin gRPC API and its CLI, webhooks, the GARM-facing API. |

## Identity and sign-in

- Web sign-in goes only through the go-authn bridge (OIDC,
  `https://login.mesocentre.plateau-de-saclay.net`), with a client restricted to
  bridge local accounts (passkeys). The forge does not implement passwords.
- A sign-in whose `(iss, sub)` is not bound to an existing account is refused.
  It never creates an account and never links to a signed-in session.
- SSH push and pull use per-user SSH keys, preferably `sk-` keys
  (FIDO-backed), with a policy setting to require them.

## Administration: gRPC API and CLI

Everything administrative (users, identity bindings, repositories,
organisations, settings, OAuth clients, runners) goes through one gRPC API.
The web UI has no admin pages that the API lacks.

Authentication is a FIDO2 credential on a hardware key with user verification
(the target is a YubiKey Bio, AAGUID `9dd8d593-2213-438a-97f8-d6b813d51c27`,
which has no PIV applet, so there is no X.509 client-certificate path):

- **Enrolment:** the attestation is verified against FIDO MDS3 with
  go-authn/fido; only allowlisted AAGUIDs are accepted, with no opt-out, and the
  attestation leaf must carry the AAGUID extension (stricter than WebAuthn's "if
  present") equal to the AAGUID in the authenticator data.
- **Each mutating call** carries a fresh assertion with UV set, over a challenge
  that combines a server nonce, the hash of the exact request message, and a
  TLS exporter value of the connection (RFC 9266-style channel binding). An
  assertion is therefore valid for one request on one connection: it cannot be
  replayed, reordered or relayed.
- Read-only calls may use a short session established by one assertion.
- Secrets given to the API (an OAuth client secret, a webhook secret) are read
  by the CLI from a no-echo prompt or an inherited file descriptor, are sent in
  the request body only, and are stored encrypted at rest.

## Git transport

- SSH (in-process, `x/crypto/ssh`) and smart HTTP, protocol v2 only for fetch.
- Push policy (branch protection, permission, size limits) is decided in-process
  by parsing the receive-pack command list and pack with `gitproto` before any
  ref moves. There are no server-side hooks and no internal callback token.
- Whether objects are stored by `gitproto` itself or by invoking `git` behind a
  narrow interface is decided by measurement in `gitproto`, not up front.

## Actions

### Runner protocol

The forge serves the gitea-runner protocol so that the existing runner
(gitea-runner, built on nektos/act) runs our jobs unchanged: connect-rpc under
`<forge>/api/actions`, `RunnerService` with `Register`, `Declare`,
`FetchTask`, `UpdateTask` and `UpdateLog`, plus `PingService`
(gitea `actions-proto-def`, `proto/runner/v1/services.proto`). After
registration the runner authenticates each call with its UUID and token headers.

What the forge does differently from Gitea:

- a registration token is **single-use**, short-lived and scoped to one
  repository or organization. It is not bound to a runner name: the runner
  chooses its name when it registers, and a different name on an
  already-used token is refused. An administrator can revoke an unused token.
- a lost Register response can be retried with the same token and the same
  name within a retry window (60 s by default). The retry returns the same
  runner (id, uuid, name) and a **new** runner token. The first runner token
  then fails closed. Labels, version, the ephemeral flag and the caps are
  ignored on a retry, and the first request's values are kept; malformed
  fields are still refused. The retry is refused once the runner has declared,
  after it is revoked or reclaimed, after an ephemeral runner ends its task,
  after the registration token itself expires, and after the retry window;
- runners are **ephemeral** unless an administrator opts in to persistent ones.
  A runner that registers but never declares is reclaimed after a pending
  timeout (one hour by default). A task end removes only an ephemeral runner;
- Register is rate-limited per scope. A request is charged only once its
  token, fields and single use have been checked, so a client without a valid
  token is never charged and cannot starve any scope's registrations. The
  runner cap, name-in-use and pending-cap checks run after the charge, so a
  holder of a valid token can spend its own scope's budget, never another's;
- a job's token (task context `token`) is scoped to its repository and job and
  revoked when the job ends;
- secrets are never sent to runs triggered from forks;
- log rows and outputs are bounded in size and count.

### Runner orchestration: GARM

Runners are created by GARM, which already serves our GitHub organisations.

- **Phase 1:** the forge implements what GARM's `gitea` forge type calls:
  org/repo webhooks, runner list and removal, registration tokens, and
  `workflow_job` webhooks signed with `X-Hub-Signature-256` (GARM v0.2.1
  `util/github/client.go`, `util/github/gitea.go`). GARM's gitea userdata
  template is replaced by a hardened one: the runner binary is pinned and its
  checksum verified (the stock template downloads without verification,
  `internal/templates/userdata/gitea_linux_userdata.tmpl:122`, and may fall back
  to an unpinned nightly, `workers/cache/gitea_tools.go:198`), and the
  registration token is not passed on the command line.
- **Phase 2:** a `govcs` forge type contributed to GARM, to get what the
  `gitea` type lacks: just-in-time runner configuration
  (`runner/pool/pool.go:953`) and a pull-based job queue instead of inbound
  webhooks (`runner/pool/util.go:274`).

### Artifacts and cache

The cache is served by the runner itself. Artifacts (`ACTIONS_RUNTIME_URL` =
`<forge>/api/actions_pipeline/`, `ACTIONS_RESULTS_URL` = `<forge>`) are a later
milestone.

## Milestones

1. `gitproto`: pkt-line, protocol v2 capability advertisement and `ls-refs`,
   `fetch` serving from an existing repository; fuzzers; benchmark vs
   `git upload-pack`.
2. `forge`: storage layout, accounts, admin gRPC API with FIDO2 assertions and
   its CLI; SSH and HTTP clone. Done for both: fetch is protocol v2 only, read only
   (`git-upload-pack`); push is refused with a message naming milestone 4.
   Repositories live at `<repos-root>/<owner>/<name>.git`; a reader must be the
   owner, or the repository must hold a `git-daemon-export-ok` file (anonymous
   read over HTTP is public repositories only). A missing and a forbidden
   repository give the same answer, so existence is not an oracle (this departs
   from the 403 that gitprotocol-http asks for). There is no ACL yet.
   SSH: public-key authentication through the per-user keys of the admin API,
   `git-upload-pack` exec only (no shell, pty, forwarding or agent), a host key
   read from a file and never generated.
   HTTP: smart HTTP over TLS 1.3 (the admin certificate), anonymous and for
   public repositories only; `GET info/refs?service=git-upload-pack` and `POST
   git-upload-pack`, gzip request bodies accepted. A request without
   `Git-Protocol: version=2`, the dumb protocol and `git-receive-pack` are
   refused with a message that says why (400, 403). Once the reply is a pkt-line
   stream the status is already 200, so a body over the bounds or a read cut at
   the deadline is reported as a pkt-line `ERR`. Sessions are keyed by client
   address. Each transport bounds the request size (the body as sent, and once
   decompressed), the pkt-line count, the time per request, and the concurrent
   sessions per account (per address over HTTP) and in total.
3. `forge`: OIDC sign-in through the bridge, read-only web UI (tree, blob,
   commits, diff).
4. `gitproto` + `forge`: receive-pack with in-process push policy. Done in
   `forge` for SSH (`internal/gitpush`): the command list is parsed with bounds
   (commands, ref-name length, bytes); the pack is ingested by git into a
   quarantine directory (`unpack-objects` below 100 objects, `index-pack
   --fix-thin` above), with a size and object-count ceiling; permission,
   protected refs, current-branch deletion, branch-must-be-a-commit and
   connectivity are decided in the forge before anything becomes visible; the
   objects are then moved in and every ref is updated by compare-and-swap
   (`update-ref --stdin`, one transaction for an `atomic` push), under a
   per-repository lock, so a push racing another on the same ref loses
   cleanly. There are no hooks and the client's hooks never run. The protocol
   half (`Wire`) and the object half (`Objects`) are two narrow interfaces so
   that `gitproto/receivepack` replaces the git-backed pieces without touching
   the policy. Push is not offered over HTTP: HTTP is anonymous and read-only
   here, so the refusal names SSH. Access data (collaborators, protected refs)
   is administered through the signed admin API.
   Hardening after the security review of #26: (1) ref names are compared on
   a folded form (NFD of casefold of NFD, `store.FoldRef`), so a protected
   ref cannot be reached through `refs/heads/MAIN` on a case-insensitive file
   system, nor through a Unicode variant; a command whose name folds onto a
   different existing ref, or onto another command of the same push, is
   refused, a new ref name must be ASCII, and deleting an exactly-named
   ref stays possible. Decided against reftable alone because it changes the
   storage of new repositories only and does not stop a client on a
   case-insensitive file system from seeing two refs collide; the policy is
   the same on every file system and is tested on APFS. (2) Only
   `refs/heads/` and `refs/tags/` are accepted (`Limits.Namespaces`), and
   every git child runs with `GIT_NO_REPLACE_OBJECTS=1`. (3) The pack is
   walked while it is received: each object, each delta result and the
   whole pack are bounded by what they inflate to (`MaxObjectBytes`,
   `MaxInflatedBytes`) before git builds anything; git runs single-threaded
   with an allocation limit and a deadline. (4) Access and protection are
   read again under the repository lock, just before the update. (5) A
   disabled owner freezes the repository; `DisableUser` closes the account's
   SSH connections and every connection ends after one hour. (6) git
   verifies the received objects (`--strict`: `.git` entries, hostile
   `.gitmodules`, malformed objects); the client sees only "pack rejected"
   and the detail goes to the server log. Not done: an OS memory limit on
   the git child (use the service manager's `MemoryMax`).
   - **A1** (agent-oriented layer, [agent-vcs.md](agent-vcs.md)): read and
     write without a clone (`CreateChange`, trees, blobs, diffs at any
     revision), stable change ids and immutable revision refs, server-signed
     commits, compare-and-swap ref updates, idempotent writes, agent-session
     identities.
5. `actions`: workflow planning; runner protocol server; GARM `gitea` type.
   - **A2**: CI verdicts bound to the exact commit, server-side merge gated on
     them and on a FIDO2-signed human approval for protected refs, event
     stream. **A3**: path-scoped leases, path permissions. **A4**: the forge
     backend of `forge-agentd`. **A5**: atomic multi-repository change sets
     (at most 64 repositories).

**A0**, the local daemon `forge-agentd` with a GitHub backend (shared object
cache, one poller and event stream per machine), does not depend on the
milestones above and comes first ([agent-vcs.md](agent-vcs.md#milestones)).
6. Pull requests and reviews in the web UI.
7. GARM `govcs` forge type; artifacts.

## Sources read for this document

- Forgejo v17.0.2 source, as cited above (read by the go-authn session).
- GARM v0.2.1 source (`github.com/cloudbase/garm`), files cited above.
- `gitea.com/gitea/actions-proto-def`, `proto/runner/v1/*.proto`.
- `gitea.com/gitea/runner` v6.0.1, `internal/pkg/client/http.go`,
  `internal/app/run/runner.go`, `internal/app/cmd/cmd.go`.

To be read before the matching milestone: `gitprotocol-v2`,
`gitprotocol-pack`, `gitformat-pack` (Git documentation); WebAuthn Level 3 and
CTAP 2.2; RFC 9266 and RFC 5705 (TLS exporters); the Connect protocol
specification.
