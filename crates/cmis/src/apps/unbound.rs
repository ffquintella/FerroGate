//! Origin-5 requests, "self, path unbound" (F19 container callers): an
//! application's own image whose path its host could not bind, such as a
//! process in a container reaching the bind-mounted helper socket. The
//! host checked the image hash against the caller; the path is display
//! text only.

//! CMIS never derives anything from that path. Such a request lives in a
//! per-hash placeholder lineage, like a pre-F19 proposal
//! ([`super::proposals`]) but under its own `path_key` prefix; the ledger
//! records it as `self`. An approval of it must be any-path and manual
//! (enforced by the admin handlers), and its allowlist entry is the host,
//! the uid and the SHA-384 only.

use ferro_appid::version::clean;
use ferro_appid::RiskFlags;
use ferro_raft::apps::LineageRow;
use ferro_svid::app_docs::CallerContext;

/// Prefix of the display path CMIS stores for an unbound lineage. Real
/// lineage paths are absolute, so none starts with it.
pub const UNBOUND_PATH_PREFIX: &str = "(container, path unverified) ";

/// Prefix of the placeholder `path_key`; the NUL byte keeps it apart from
/// every real `ferro_appid::path_key`, and it differs from the pre-F19
/// placeholder.
const UNBOUND_PATH_KEY_PREFIX: &[u8] = b"\0ferrogate-unbound-path-v1\0";

/// The prefix MIA puts on the display path: replaced, never trusted.
const AGENT_PREFIX: &str = "(container) ";

/// Longest shown part of the display path, in characters.
const MAX_DISPLAY_CHARS: usize = 512;

/// Longest stored request note (the ledger's `reason` limit).
const MAX_REASON_CHARS: usize = 200;

/// Host-settable flags that describe the file a path names on the host:
/// meaningless for a path that names nothing there, so cleared. Above all
/// `path_protected`, which would widen auto-update and `any_user` rules.
pub const PATH_DERIVED_FLAGS: u32 = RiskFlags::PATH_PROTECTED
    | RiskFlags::USER_WRITABLE_PATH
    | RiskFlags::WORLD_WRITABLE
    | RiskFlags::TEMP_DIR
    | RiskFlags::NETWORK_PATH
    | RiskFlags::DELETED_ON_DISK;

/// What the approver is told first, in the request's note.
pub const APPROVER_HINT: &str =
    "Container caller, path unverified: verify SHA-384 against the image.";

/// The placeholder `path_key` of `bin_sha`'s unbound lineage on a host.
#[must_use]
pub fn unbound_path_key(bin_sha: &str) -> Vec<u8> {
    let mut key = UNBOUND_PATH_KEY_PREFIX.to_vec();
    key.extend_from_slice(bin_sha.as_bytes());
    key
}

/// Whether `lineage` is the placeholder of an unbound (container) caller.
#[must_use]
pub fn is_unbound_path(lineage: &LineageRow) -> bool {
    lineage.path_key.starts_with(UNBOUND_PATH_KEY_PREFIX)
}

/// The display path stored for a submitted one: [`UNBOUND_PATH_PREFIX`] and
/// the host's rendering, without MIA's own prefix, cleaned and bounded.
#[must_use]
pub fn display_path(submitted: &str) -> String {
    let shown = submitted.strip_prefix(AGENT_PREFIX).unwrap_or(submitted);
    let shown = clean(shown, MAX_DISPLAY_CHARS).unwrap_or_else(|| "(unresolved)".into());
    format!("{UNBOUND_PATH_PREFIX}{shown}")
}

/// The labels of `c` for the approver, e.g. `container 3f2a9c1b7d4e;
/// mnt_ns 4026532513; pid_ns 4026532516; uid_map 0 100000 65536` (the
/// container id shortened to 12 digits as `docker ps` shows it).
#[must_use]
pub fn labels(c: &CallerContext) -> Option<String> {
    let mut parts = Vec::with_capacity(4);
    if let Some(id) = &c.container_id {
        parts.push(format!("container {}", id.get(..12).unwrap_or(id)));
    }
    if let Some(n) = c.mnt_ns {
        parts.push(format!("mnt_ns {n}"));
    }
    if let Some(n) = c.pid_ns {
        parts.push(format!("pid_ns {n}"));
    }
    if let Some(m) = &c.uid_map {
        parts.push(format!("uid_map {m}"));
    }
    (!parts.is_empty()).then(|| parts.join("; "))
}

/// The note stored on an unbound request: the [`APPROVER_HINT`], the host's
/// unverified labels in brackets and the requester's own note, cleaned and
/// cut to the ledger's 200 characters (the requester's note is cut first).
#[must_use]
pub fn reason(context: Option<&CallerContext>, note: Option<&str>) -> String {
    let mut text = APPROVER_HINT.to_string();
    if let Some(l) = context.and_then(labels) {
        text.push_str(" [");
        text.push_str(&l);
        text.push(']');
    }
    if let Some(n) = note.and_then(|n| clean(n, MAX_REASON_CHARS)) {
        text.push_str(" Note: ");
        text.push_str(&n);
    }
    clean(&text, MAX_REASON_CHARS).unwrap_or_else(|| APPROVER_HINT.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lineage(path_key: Vec<u8>) -> LineageRow {
        LineageRow {
            lineage_id: "l".into(),
            host_uuid: "h".into(),
            platform: 1,
            canonical_path: display_path("(container) /app/api"),
            path_key,
            next_revision: 2,
            auto_update_frozen: false,
            created_at: 0,
        }
    }

    #[test]
    fn placeholder_keys_never_meet_real_or_pre_f19_paths() {
        let sha = "ab".repeat(48);
        let key = unbound_path_key(&sha);
        assert_eq!(key[0], 0, "a NUL byte no real path_key has");
        assert!(key.ends_with(sha.as_bytes()));
        assert_ne!(key, super::super::proposals::unknown_path_key(&sha));
        assert!(is_unbound_path(&lineage(key)));
        assert!(!is_unbound_path(&lineage(b"/app/api".to_vec())));
        assert!(!is_unbound_path(&lineage(
            super::super::proposals::unknown_path_key(&sha)
        )));
    }

    #[test]
    fn the_display_path_is_marked_cleaned_and_bounded() {
        assert_eq!(
            display_path("(container) /app/api"),
            "(container, path unverified) /app/api"
        );
        // A host that left out (or forged) the prefix gets CMIS's own.
        assert_eq!(
            display_path("/usr/bin/sudo\u{202e}"),
            "(container, path unverified) /usr/bin/sudo"
        );
        assert_eq!(
            display_path("(container) \u{1b}"),
            "(container, path unverified) (unresolved)"
        );
        assert!(display_path(&"/a".repeat(5000)).chars().count() <= 512 + 30);
        assert!(ferro_appid::path_key(ferro_appid::Platform::Linux, &display_path("/x")).is_err());
    }

    #[test]
    fn the_note_carries_the_hint_labels_and_requester_note_within_200() {
        let ctx = CallerContext {
            container_id: Some("3f2a9c1b7d4e".repeat(5) + "0123"),
            mnt_ns: Some(4_026_532_513),
            pid_ns: Some(4_026_532_516),
            uid_map: Some("0 100000 65536".into()),
        };
        let r = reason(Some(&ctx), Some("nightly\u{7} job"));
        assert!(r.starts_with(APPROVER_HINT));
        assert!(r.contains("[container 3f2a9c1b7d4e; mnt_ns 4026532513;"));
        assert!(r.contains("uid_map 0 100000 65536"));
        assert!(r.contains("Note: nightly job"));
        assert!(r.chars().count() <= MAX_REASON_CHARS);
        assert_eq!(reason(None, None), APPROVER_HINT);
        let long = reason(Some(&ctx), Some(&"x".repeat(300)));
        assert_eq!(long.chars().count(), MAX_REASON_CHARS);
        assert!(long.starts_with(APPROVER_HINT));
    }
}
