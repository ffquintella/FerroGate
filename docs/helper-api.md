# Local Helper API

Applications on the host do not interact with the TPM or CMIS directly.
Instead, they talk to the MIA over a local IPC channel and receive
short-lived, sender-constrained tokens for a specific audience.

## Transport

The helper API is on by default; the addresses below are the defaults the agent
uses when `helper.socket` is unset (a named environment `mia-<env>.toml` gets an
`-<env>` suffix), and `helper.enable = false` switches it off — see
[mia.md](mia.md#helper-listener-default-and-off-switch).

The unsuffixed address below is the **well-known** one callers dial without
configuration. `mia.toml` serves it unless the host selects another
environment as its default (`default_environment` in `environments.toml`, or
`FERROGATE_DEFAULT_ENVIRONMENT`). That environment then serves it instead of
its `mia-<env>` address, and `mia.toml` moves to `mia.default.sock`
(`\\.\pipe\ferrogate-mia.default`). No other environment may claim the
well-known address with an explicit `helper.socket`. See
[mia.md](mia.md#default-environment-who-serves-the-well-known-address).

- **Linux:** Unix Domain Socket at `/run/ferrogate/mia.sock`, mode `0660`,
  group `ferrogate-clients`.
- **macOS:** Unix Domain Socket at
  `/Library/Application Support/FerroGate/run/mia.sock`, mode `0660`, group
  `ferrogate-status` — the config directory's group, re-applied to `run/` on
  every start — unless `helper.socket_gid` sets another (see
  [mia.md](mia.md#helper-listener-default-and-off-switch)).
- **Windows:** Named pipe `\\.\pipe\ferrogate-mia`, ACL grants only members
  of the `FerroGateClients` local group — and only `FILE_GENERIC_READ |
  FILE_WRITE_DATA` (`0x0012008B`), never `FILE_CREATE_PIPE_INSTANCE`, so a
  group member cannot stand up a rogue server instance. Clients must open the
  pipe with desired access `GENERIC_READ | FILE_WRITE_DATA` (requesting
  `GENERIC_WRITE` is denied) and should set `SECURITY_SQOS_PRESENT |
  SECURITY_IDENTIFICATION`. See [Windows pipe clients](#windows-pipe-clients).

The wire encoding is CBOR (`ciborium`). The protocol is request/response, one
exchange per connection.

### Separate status endpoint (F18)

Read-only status for the `mia-tray` companion and `mia status` is served on a
**different** endpoint — `/run/ferrogate/mia-status.sock` (Linux),
`/var/run/ferrogate/mia-status.sock` (macOS), `\\.\pipe\ferrogate-mia-status`
(Windows) — with its own access group (`ferrogate-status` /
`FerroGateStatus`). It reuses this API's framing and frame bound but none of
its trust: no caller allowlist applies (the payload is non-sensitive by
construction), only `StatusReq` / `LogTailReq` are accepted, and a `HelperReq`
sent there is refused (`unsupported_request`). Conversely the helper socket
never answers status requests, so status polling never touches the
token-minting path. See [mia.md](mia.md#status-endpoint-and-mia-status).

## Caller authentication

The MIA does not trust the caller's claimed identity. It establishes the
caller's identity from kernel-attested sources:

### Linux

1. `SO_PEERCRED` on the connected socket yields `(pid, uid, gid)`.
2. The MIA computes `bin_sha = SHA-384(/proc/<pid>/exe)` from disk.
3. It cross-checks `bin_sha` against the IMA runtime measurement log at
   `/sys/kernel/security/ima/binary_runtime_measurements`. IMA is
   kernel-enforced and cannot be forged from userspace.
4. `bin_sha` is looked up in the host allowlist: the caller is permitted when
   its binary is listed and the entry either pins this `uid` or is a wildcard
   (any user — see [ADR-0002](adr/0002-allowlist-optional-uid.md)). The allowlist
   is signed and served by CMIS, keyed by the host's EK-derived UUID (the
   `GetAllowlist` RPC; provisioned with `ferrogate allowlist set` — see
   [allowlist-provisioning.md](allowlist-provisioning.md)); the MIA verifies the
   signature before each access and **fails closed** — any decode, signature,
   or freshness failure leaves no usable allowlist, so every caller is denied.
   The body is read from `allowlist.path`, by default `allowlist.cbor`
   (`allowlist-<env>.cbor` for a named environment) beside the system
   `mia.toml`; the verification key `allowlist.key` has no default, and
   without it every caller is denied — see
   [mia.md](mia.md#allowlist-default-location). To learn why a given caller
   is refused, run `mia allowlist-diagnose --exe <path> --uid <uid>` (see
   [allowlist-provisioning.md](allowlist-provisioning.md#diagnosing-a-refused-caller-mia-allowlist-diagnose)).

   The on-disk artefact is a CBOR `SignedAllowlist`: a canonical-CBOR
   `AllowlistDoc` body (`trust_domain`, `issued_at`, `not_after`, `entries`)
   plus a detached composite signature over those exact body bytes under the
   domain-separation context `ferrogate-allowlist-v1`. CBOR (rather than the
   TOML this doc originally sketched) gives an unambiguous canonical byte
   string to sign and matches FerroGate's other signed artefacts. Freshness is
   enforced on load: `now` must lie in `[issued_at, not_after]` and
   `now - issued_at` must not exceed a configured max age.

### Windows

`GetNamedPipeClientProcessId` gives the caller PID;
`QueryFullProcessImageNameW` gives its image path (hashed to `bin_sha`,
`SHA-384`); the process token's user SID RID serves as the allowlist `uid`; and
`WinVerifyTrust` (Authenticode / Code Integrity) provides the equivalent of the
IMA cross-check. The allowlist format is identical.

All Windows FFI lives in the `ferro-winauth` crate, so `mia` itself remains
`#![forbid(unsafe_code)]`. `mia`'s `WindowsCallerAuth` composes those
primitives into the same `CallerIdentity` the Unix path produces.

Any step failing terminates the request with `permission_denied` and
appends a `LocalDenied` audit event.

#### Windows pipe clients

The pipe DACL grants SYSTEM, Administrators and the pipe's owner (the account
running `mia`) `GENERIC_READ | GENERIC_WRITE`; the client group gets only
`FILE_GENERIC_READ | FILE_WRITE_DATA`. On a named pipe `GENERIC_WRITE` maps to
`FILE_GENERIC_WRITE`, which includes `FILE_APPEND_DATA` — the same bit as
`FILE_CREATE_PIPE_INSTANCE` — so withholding it is what stops one client from
creating an extra server instance and answering other users' connections.

A client therefore opens the pipe with exactly:

| `CreateFileW` argument | Value |
|---|---|
| `dwDesiredAccess` | `GENERIC_READ \| FILE_WRITE_DATA` (`0x80000002`) |
| `dwFlagsAndAttributes` | `SECURITY_SQOS_PRESENT \| SECURITY_IDENTIFICATION` (plus `FILE_FLAG_OVERLAPPED` for async I/O) |

`GENERIC_READ | GENERIC_WRITE` (e.g. tokio's `ClientOptions`, .NET
`NamedPipeClientStream` with `PipeDirection.InOut`) fails with
`ERROR_ACCESS_DENIED` for a non-administrator; .NET clients use the
`PipeAccessRights.Read | PipeAccessRights.WriteData` constructor overload with
`TokenImpersonationLevel.Identification` instead.
`SECURITY_IDENTIFICATION` keeps a server squatting the name from impersonating
the client. In Rust, `ferro_winauth::open_client_pipe` does all of this.

Blocking clients (no async runtime) open the pipe with `std::fs::OpenOptions`
and `std::os::windows::fs::OpenOptionsExt`: `access_mode(0x8000_0002)` and
`security_qos_flags(0x0001_0000)` (std adds `SECURITY_SQOS_PRESENT`).
`ferro_winauth::open_client_pipe_blocking`, `ferrogate_sdk_rust::helper::HelperClient`,
`mia app` and `mia status` do exactly this, and also:

- accept only a **local** pipe name, `\\.\pipe\<name>` with no `\`, `/`, NUL,
  `.` or `..` in `<name>`, and refuse anything else (a file path, `\\?\…`,
  a remote `\\host\pipe\…`) before opening it, so a mistyped
  `FERROGATE_HELPER_SOCKET` can never make a client write its request into a
  file or send it to another machine
  (`ferro_winauth::pipe_client::is_local_pipe_name`);
- retry `ERROR_PIPE_BUSY` (231) for about a second — the agent creates the
  next pipe instance right after each connect, so the window is short;
- bound the whole exchange with a helper thread
  (`ferro_winauth::pipe_client::with_deadline`), because a synchronous pipe
  handle has no read timeout and a hung or squatting server would otherwise
  block the caller forever.

The agent creates every instance with remote clients rejected
(`PIPE_REJECT_REMOTE_CLIENTS`, tokio's default) and the first one with
`FILE_FLAG_FIRST_PIPE_INSTANCE`, so it refuses to start rather than share a
name someone else created first.

There is no handshake, token or session: the request is the same
length-prefixed CBOR frame as on Unix, and the caller's identity comes from
the kernel (`GetNamedPipeClientProcessId`), never from the frame.

#### Why a named pipe and not loopback TCP

A loopback TCP listener was considered for Windows and rejected. TCP has no
peer credentials, so the agent could not learn *which binary* is calling, and
the per-binary allowlist above would collapse. The usual patch — a random
secret in an owner-only file that clients present — authenticates "can read
that file", i.e. every process of that user (and every administrator), not a
vetted binary; and the agent runs as `LocalSystem` for all users, so there is
no single owner for that file. Mapping a loopback connection back to a PID
(`GetExtendedTcpTable`) races port reuse. The named pipe gives the client PID
from the kernel, takes a DACL, and is never reachable from the network.

Residual risks on Windows, same as Unix: a process running as an allowlisted
user *and* image can obtain tokens (that is the grant); an administrator or
`SYSTEM` can do anything the agent can; a member of `FerroGateClients` can
connect and be refused (one `LocalDenied` audit event per attempt), and can
hold connections open up to the agent's concurrency limit (64) and 5 s read
deadline.

### `mia` self-trust

`mia` ships as a single binary that is simultaneously the daemon, the CLI, and
the `mia test` self-test. The daemon computes the `SHA-384` of its own
executable once at startup (before any hardening sandbox closes off access to
it) and **always permits a caller whose `bin_sha` equals that hash**, regardless
of the signed allowlist or the caller's `uid`. This guarantees `mia` never loses
the ability to reach its own daemon — `mia test` and any helper-token needs of
the binary itself keep working even on a host whose allowlist has not yet been
provisioned.

Self-trust substitutes **only** for the allowlist membership check (step 4); the
host-SVID requirement and the CRL freshness/revocation gate (F11) still apply, so
a revoked host cannot mint even for `mia`'s own binary. Because the trusted hash
is the on-disk digest of the running daemon, a modified or swapped `mia` binary
does not inherit the trust: on Linux its IMA-attested hash would no longer match
(and would be caught at the cross-check step anyway), and on any platform the
hash simply differs.

## Request / response

```rust
struct HelperReq {
    audience:   String,            // e.g. "https://api.example.com"
    dpop_jkt:   String,            // base64url SHA-256 of caller's DPoP pubkey JWK
    ttl_secs:   u32,               // requested TTL, clamped to <= 600
}

enum HelperResp {
    Token(ChildToken),
    Error { code: ErrorCode, retry_after: Option<u32> },
}
```

The MIA mints a compact JWS (`typ = "ferrogate-child+jwt"`,
`alg = "MLDSA65+Ed25519"`) signed by the host's composite SVID key under the
domain-separation context `ferrogate-child-token-v1` — distinct from the SVID
and allowlist contexts, so a signature can never be reinterpreted across
artefacts. The requested `ttl_secs` is clamped to ≤ 600 s server-side:

```jsonc
{
  "iss":  "spiffe://ferrogate.prod/host/<uuid>",
  "sub":  "spiffe://ferrogate.prod/host/<uuid>#app:<bin_sha[:16]>",
  "aud":  "https://api.example.com",
  "exp":  ...,
  "iat":  ...,
  "jti":  "<128-bit random>",
  "cnf":  { "jkt": "<dpop_jkt>" },
  "ferrogate": {
     "parent_svid": "<sha384 of host SVID>",
     "actor_pid":   1234,
     "actor_uid":   1001,
     "actor_bin":   "<sha384 of /usr/bin/foo>"
  }
}
```

A self-contained Rust reference verifier ships as `crates/ferro-child-verify`
(`verify` for the token; `verify_bound` for the full DPoP sender constraint).

The third-party verifier (an API gateway, sidecar, …) validates:

1. The composite signature against the CMIS JWKS endpoint.
2. The `parent_svid` reference is current (CRL check).
3. The `cnf.jkt` matches the DPoP proof presented alongside.
4. Application-level policy on `actor_bin` and `actor_uid`.

## Trusted publishers (ADR-0006)

A caller that no allowlist entry admits may still get a token when its
executable is signed by a **trusted publisher** that an administrator added in
CMIS (`ferrogate admin publishers add`, or the tray admin client's *Trusted
publishers* view; `publisher.manage` plus a fresh second factor). The list
reaches the MIA inside the signed allowlist (format 3, only to agents that ask
for it), never from a file or a caller.

The check runs after the host SVID and CRL gates, only when the allowlist
carries publishers and no entry admits the caller:

1. The OS verifies the code signature of the caller the kernel identified, bound
   to the `SHA-384` the helper hashed: on **Windows** `WinVerifyTrust` on the
   image opened with `FILE_SHARE_READ` only, with whole-chain revocation checks;
   on **macOS** the dynamic validity of the running process's code
   (`SecCodeCheckValidity`, `anchor apple generic`). **Linux** has no verifier:
   publishers never admit there.
2. A publisher admits when the chain contains its pinned CA (SHA-256) and the
   leaf matches its pin (SHA-256 of the certificate, its key or its subject
   DER), the rule is unexpired, and a required timestamp is present. An expired
   leaf admits only with a verified timestamp.

Any failure (unsigned, untrusted, revoked, revocation unknown, image changed,
no match) is the ordinary `permission_denied` with `LocalDenied
not-allowlisted`; the specific reason is logged locally
(`helper.publisher.refused`). A match mints the token and records
`LocalGrantByPublisher` in place of `LocalGrant`, with the publisher id and the
leaf thumbprint. No request goes to CMIS and nobody is asked.

## Protocol v2: app registration (F19)

Since 0.29 the socket also carries a v2 envelope, `{v: 2, op}` (types in
`crates/mia-helper-proto`, shared with the Rust SDK's `helper-client`
feature). A frame without `v` is still read as the v1 `HelperReq` above, so
old clients keep working; an agent older than v2 drops a v2 frame without a
reply (clients report "agent too old").

```rust
struct HelperFrame { v: u8 /* 2 */, op: HelperOp }      // deny_unknown_fields
enum HelperOp {                                          // tagged by "kind"
    Token { audience, dpop_jkt, ttl_secs },              // v1 semantics → HelperResp
    RegisterSelf  { client_request_id: [u8; 16], reason: Option<String> },
    RegisterFile  { client_request_id: [u8; 16], path: String,
                    for_user: Option<UserSel>, reason: Option<String> },
    RequestStatus { request_ids: Vec<[u8; 16]> },        // ≤ 50; empty = all own
}
enum RegistrationResp {
    Submitted { request_id, local_id, state, revision, approval_id, retry_after },
    AlreadyApproved { approval_id },
    Status(Vec<LocalRequestStatus>),
    Error { code: RegErrorCode, retry_after },
}
// LocalState: queued | pending | approved | auto_approved | denied | expired | refused
```

- **Caller identity** is established exactly as for tokens (kernel peer
  credentials, IMA on Linux); `CallerIdentity` now also carries the
  kernel-resolved canonical `exe_path` and, on Windows, the full `user_sid`.
  On Unix `exe_path` is set only when it is bound to the hashed image: it
  names that very file (same device and inode) in the daemon's mount
  namespace, and on Linux the caller shares the daemon's mount namespace and
  root. A path faked with a bind mount in another namespace is no path, so
  path-constrained v2 entries admit nobody (fail closed); the same rule
  applies to the path a registration reports.
- **`RegisterSelf`** identifies the caller's running image from one open file
  (Linux `/proc/<pid>/exe`) with `ferro-appid` — never executed — and refuses
  it unless its SHA-384 equals the authenticated caller hash. A caller whose
  path does not bind is refused (`file_not_eligible`, `path_unresolved` in the
  log), unless it runs outside the daemon's mount namespace and root and
  `registration.accept_container_callers` is on (Linux, off by default): it
  is then registered as origin 5, "self, path unbound", with the same hash
  check, a display-only path `(container) <path>`, no path-derived flag and
  optional unverified labels (container id, namespace inodes, `uid_map`).
  The answer is the usual `Submitted { state }`, and `RequestStatus` shows the
  display path; nothing in the wire protocol changes. See
  [mia.md](mia.md#container-callers-accept_container_callers-linux-opt-in).
- **`RegisterFile`** (`mia app register --exe`, the tray): the client opens the
  file itself and passes the descriptor with `SCM_RIGHTS`; the daemon refuses
  an `O_PATH` or write-only descriptor and anything that is not a regular file
  with an execute bit, and hashes only that descriptor, so it is no hash
  oracle for files the user cannot read. `for_user` needs root. Not offered on
  Windows yet (it needs the impersonated open in `ferro-winauth`).
- **Limits:** 10 requests per uid and 60 per host per hour, at most
  `registration.max_open_per_uid` (50) open requests per requester, two
  concurrent hashes, `registration.max_file_size_mib`, frames ≤ 64 KiB,
  reason ≤ 200 characters, unknown fields rejected. A full ledger drops the
  oldest closed request of the requester holding the most closed requests.
- **`RequestStatus`** answers only the caller's own requests (all for root).
  Requests are keyed by uid on Unix and by the full user SID on Windows.
  A token refusal stays non-informative.

The daemon signs each request with the host machine key
(`ferrogate-app-request-v1`) and submits it to CMIS `SubmitAppRequest` with a
daemon-generated `client_request_id` (never the caller's). What cannot be
submitted — CMIS unreachable, no host SVID yet, CMIS still in legacy allowlist
mode (`mode_legacy`), `rate_limited` — stays `queued` in the local ledger
(`app-requests.cbor`, `0600`, terminal entries kept 30 days) and is retried on
every allowlist-sync tick, which also polls pending requests. An approval that
names a newer allowlist generation wakes the sync at once, so the app can
retry its token after `retry_after` seconds. CMIS audits every request
(`AppRequestSubmitted`, …); registration operations emit no
`LocalGrant`/`LocalDenied`.

## Why DPoP

A pure bearer token can be stolen and replayed by anyone who reads it once.
DPoP (RFC 9449) requires the caller to attach a signed proof of possession of
the key referenced in `cnf.jkt`. A token captured on the wire cannot be used
by an adversary without the corresponding private key, which the caller holds
in memory only.

## Audit

Every helper interaction appends one of:

- `LocalGrant { pid, uid, bin_sha, jti }`
- `LocalDenied { pid, uid, bin_sha, reason }`

The full local audit stream is folded into the host's append-only audit feed
and synchronised opportunistically to CMIS for inclusion in the global STH.
