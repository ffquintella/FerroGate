//! Identify the binary a registration names (F19 §4.1, §4.6), without ever
//! executing it, and describe it as an `AppRequestDoc` `binary`.
//!
//! - **`RegisterSelf`**: the authenticated caller's running image. The image
//!   is opened once; hash, metadata and canonical path come from that open
//!   file, and the hash must equal the one the caller authenticator derived,
//!   so a process that exited (or exec'd) in between cannot register another
//!   binary in its place.
//! - **`RegisterFile`**: the descriptor the client opened and passed. The
//!   daemon never opens a client-named path with its own privileges, so it is
//!   no hash oracle for files the client cannot read (`/etc/shadow`). The
//!   descriptor must be open for reading (not `O_PATH`) and name a regular
//!   file with an execute bit.
//!
//! In both cases the canonical path must be **bound** to the hashed file
//! ([`crate::helper::exe_path::bind`]): it must name that very file (same
//! device and inode) in the daemon's mount namespace, and a running process
//! must share the daemon's mount namespace and root. A path rendered in
//! another namespace (a bind mount over `/usr/bin/foo` after `unshare -Urm`)
//! would otherwise be reported, and flagged `path_protected`, for a file the
//! user controls. An unbound path is refused as `path_unresolved`. A running
//! image deleted on disk keeps its last path but is never `path_protected`.

//! **Container callers** (`registration.accept_container_callers`, off by
//! default): a `RegisterSelf` caller that does not share the daemon's mount
//! namespace and root is identified from the same open image, hash checked
//! as always, but with no path at all: an origin-5 request whose
//! `canonical_path` is a display string ([`UNBOUND_PATH_PREFIX`]), with no
//! path-derived flag and no path-based version source.

use std::fs::File;

#[cfg(unix)]
use ferro_appid::CanonicalPath;
use ferro_appid::{IdentifyError, IdentifyOptions, Limits, Platform, RiskFlags, VersionSources};
use ferro_svid::app_docs::{BinaryDesc, CallerContext, SignerDesc};
use mia_helper_proto::RegErrorCode;

use crate::helper::auth::CallerIdentity;

/// Prefix of an unbound caller's display path. A canonical path is always
/// absolute, so no bound path ever starts with it.
pub const UNBOUND_PATH_PREFIX: &str = "(container) ";

/// Longest shown part of an unbound display path, in characters (≤ 4096
/// bytes with the prefix, the document's limit).
const MAX_UNBOUND_DISPLAY_CHARS: usize = 1000;

/// Flags that describe the file a path names in the daemon's namespace:
/// never set for an unbound caller, whose path names nothing here.
const PATH_DERIVED_FLAGS: u32 = RiskFlags::PATH_PROTECTED
    | RiskFlags::USER_WRITABLE_PATH
    | RiskFlags::WORLD_WRITABLE
    | RiskFlags::TEMP_DIR
    | RiskFlags::NETWORK_PATH
    | RiskFlags::DELETED_ON_DISK;

/// Identification settings (`[registration]`).
#[derive(Debug, Clone)]
pub struct IdentifyConfig {
    /// Largest file identified, in bytes.
    pub max_file_size: u64,
    /// Version sources consulted.
    pub sources: VersionSources,
    /// Linux: callers are IMA-verified when `FERROGATE_REQUIRE_IMA=1`; otherwise
    /// `RegisterSelf` requests carry `ima_unverified`.
    pub ima_enforced: bool,
}

/// An identified binary.
#[derive(Debug, Clone)]
pub struct Identified {
    /// The request's `binary` description.
    pub binary: BinaryDesc,
    /// The caller's path did not bind (origin 5): `binary.canonical_path`
    /// is a display string only.
    pub unbound: bool,
    /// Unbound callers only: informational labels, when readable.
    pub caller_context: Option<CallerContext>,
}

/// Where a running image is, as far as the daemon can tell.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Located {
    /// A path bound to the image (or, `deleted`, where the image was).
    Bound { path: String, deleted: bool },
    /// No path binds: `rendered` is the path as the kernel renders it,
    /// shown to the approver and used for nothing else.
    #[cfg_attr(windows, allow(dead_code))] // Windows callers always have a path.
    Unbound { rendered: Option<String> },
}

/// Where the running image is (pure): its `bound` path; otherwise, for a
/// caller that does not resolve paths as the daemon does (`shares_view`
/// false) and only with `accept_container_callers`, unbound. Everything
/// else is `path_unresolved`, exactly as without the setting.
#[cfg(unix)]
fn locate(
    bound: Option<CanonicalPath>,
    shares_view: bool,
    accept_container_callers: bool,
    rendered: impl FnOnce() -> Option<String>,
) -> Result<Located, IdentifyFailure> {
    match bound {
        Some(c) => Ok(Located::Bound {
            path: c.path,
            deleted: c.deleted_on_disk,
        }),
        None if accept_container_callers && !shares_view => Ok(Located::Unbound {
            rendered: rendered(),
        }),
        None => Err(IdentifyFailure::NotEligible("path_unresolved")),
    }
}

/// The display path of an unbound caller: [`UNBOUND_PATH_PREFIX`] and the
/// kernel's rendering, cleaned of control characters and bounded.
#[must_use]
pub fn unbound_display(rendered: Option<&str>) -> String {
    let shown = rendered
        .and_then(|p| ferro_appid::version::clean(p, MAX_UNBOUND_DISPLAY_CHARS))
        .unwrap_or_else(|| "(unresolved)".to_string());
    format!("{UNBOUND_PATH_PREFIX}{shown}")
}

/// Why a binary cannot be registered.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IdentifyFailure {
    /// Not a registrable file (stable reason for the log).
    #[error("not eligible: {0}")]
    NotEligible(&'static str),
    /// Larger than `registration.max_file_size_mib`.
    #[error("file_too_large")]
    TooLarge,
    /// Reading failed unexpectedly.
    #[error("internal: {0}")]
    Internal(String),
}

impl IdentifyFailure {
    /// The opcode returned to the requester.
    #[must_use]
    pub const fn code(&self) -> RegErrorCode {
        match self {
            Self::NotEligible(_) => RegErrorCode::FileNotEligible,
            Self::TooLarge => RegErrorCode::FileTooLarge,
            Self::Internal(_) => RegErrorCode::Internal,
        }
    }
}

/// The running image of the authenticated `caller` (`RegisterSelf`).
/// `accept_container_callers` is `registration.accept_container_callers`.
pub fn running_image(
    caller: &CallerIdentity,
    cfg: &IdentifyConfig,
    accept_container_callers: bool,
) -> Result<Identified, IdentifyFailure> {
    let (mut file, located) = open_running_image(caller, accept_container_callers)?;
    let mut ident = identify_located(&mut file, located, caller, cfg)?;
    if ident.unbound {
        ident.caller_context = labels(caller.pid, &file);
    }
    Ok(ident)
}

/// Hash and describe the opened running image at `located`; refuse it
/// unless its hash is the one the caller authenticated with.
fn identify_located(
    file: &mut File,
    located: Located,
    caller: &CallerIdentity,
    cfg: &IdentifyConfig,
) -> Result<Identified, IdentifyFailure> {
    let mut ident = match located {
        Located::Bound { path, deleted } => describe(file, &path, deleted, cfg)?,
        Located::Unbound { rendered } => describe_unbound(file, rendered.as_deref(), cfg)?,
    };
    if ident.binary.sha384 != caller.bin_sha {
        return Err(IdentifyFailure::NotEligible("binary_changed"));
    }
    if cfg!(target_os = "linux") && !cfg.ima_enforced {
        ident.binary.flags |= RiskFlags::IMA_UNVERIFIED;
    }
    Ok(ident)
}

/// Linux: the labels of an unbound caller (see [`super::container`]).
#[cfg(all(unix, not(target_os = "macos")))]
fn labels(pid: u32, image: &File) -> Option<CallerContext> {
    super::container::collect(&super::container::LinuxProc::new(pid, image))
}

/// No container labels outside Linux.
#[cfg(not(all(unix, not(target_os = "macos"))))]
fn labels(_pid: u32, _image: &File) -> Option<CallerContext> {
    None
}

#[cfg(unix)]
fn open_running_image(
    caller: &CallerIdentity,
    accept_container_callers: bool,
) -> Result<(File, Located), IdentifyFailure> {
    // Linux: the kernel's handle on the running image, even when the file was
    // replaced or removed on disk; its path counts only when the process
    // shares the daemon's mount namespace and root, and is bound to the
    // image (a deleted image keeps its last path). macOS: the path the
    // authenticator resolved from the process, bound to the opened file.
    #[cfg(not(target_os = "macos"))]
    let (file, located) = {
        use crate::helper::exe_path;
        let file = File::open(format!("/proc/{}/exe", caller.pid))
            .map_err(|_| IdentifyFailure::NotEligible("exe_unreadable"))?;
        let bound = exe_path::of_running_image(caller.pid, &file);
        let shares = bound.is_some() || exe_path::shares_view(caller.pid);
        // The rendering of the descriptor already hashed, not a new lookup.
        let rendered = || exe_path::of_open_file(&file).ok().map(|c| c.path);
        let located = locate(bound, shares, accept_container_callers, rendered)?;
        (file, located)
    };
    // macOS has no mount namespace to bind across: a path that does not
    // bind is refused whatever the setting.
    #[cfg(target_os = "macos")]
    let (file, located) = {
        let path = caller
            .exe_path
            .as_deref()
            .ok_or(IdentifyFailure::NotEligible("exe_unresolved"))?;
        let file = File::open(path).map_err(|_| IdentifyFailure::NotEligible("exe_unreadable"))?;
        let bound = crate::helper::exe_path::of_open_file(&file)
            .ok()
            .and_then(|resolved| crate::helper::exe_path::bind(&file, resolved, false));
        let located = locate(bound, true, accept_container_callers, || None)?;
        (file, located)
    };
    Ok((file, located))
}

/// `resolved` bound to `file` ([`crate::helper::exe_path::bind`]), or
/// `path_unresolved`.
#[cfg(unix)]
fn bound(
    file: &File,
    resolved: CanonicalPath,
    trust_deleted: bool,
) -> Result<CanonicalPath, IdentifyFailure> {
    crate::helper::exe_path::bind(file, resolved, trust_deleted)
        .ok_or(IdentifyFailure::NotEligible("path_unresolved"))
}

#[cfg(windows)]
fn open_running_image(
    caller: &CallerIdentity,
    _accept_container_callers: bool,
) -> Result<(File, Located), IdentifyFailure> {
    let path = caller
        .exe_path
        .clone()
        .ok_or(IdentifyFailure::NotEligible("exe_unresolved"))?;
    let file = File::open(&path).map_err(|_| IdentifyFailure::NotEligible("exe_unreadable"))?;
    Ok((
        file,
        Located::Bound {
            path,
            deleted: false,
        },
    ))
}

/// A descriptor the client opened and passed (`RegisterFile`, Unix).
#[cfg(unix)]
pub fn passed_file(mut file: File, cfg: &IdentifyConfig) -> Result<Identified, IdentifyFailure> {
    use std::os::unix::fs::PermissionsExt as _;
    let flags =
        rustix::fs::fcntl_getfl(&file).map_err(|e| IdentifyFailure::Internal(e.to_string()))?;
    #[cfg(target_os = "linux")]
    if flags.contains(rustix::fs::OFlags::PATH) {
        return Err(IdentifyFailure::NotEligible("descriptor_not_readable"));
    }
    let access = flags & rustix::fs::OFlags::RWMODE;
    if access != rustix::fs::OFlags::RDONLY && access != rustix::fs::OFlags::RDWR {
        return Err(IdentifyFailure::NotEligible("descriptor_not_readable"));
    }
    let meta = file
        .metadata()
        .map_err(|e| IdentifyFailure::Internal(e.to_string()))?;
    if !meta.is_file() {
        return Err(IdentifyFailure::NotEligible("not_a_regular_file"));
    }
    if meta.permissions().mode() & 0o111 == 0 {
        return Err(IdentifyFailure::NotEligible("not_executable"));
    }
    let resolved = crate::helper::exe_path::of_open_file(&file)
        .map_err(|_| IdentifyFailure::NotEligible("path_unresolved"))?;
    let mut ident = describe_resolved(&mut file, resolved, cfg)?;
    // A file is not a measured `execve`: IMA never vouched for it.
    if cfg!(target_os = "linux") {
        ident.binary.flags |= RiskFlags::IMA_UNVERIFIED;
    }
    Ok(ident)
}

/// Describe a passed descriptor at the path the OS `resolved` for it. The
/// descriptor may come from another mount namespace, so the path must be
/// bound to it here, and a deleted file (whose last path cannot be checked
/// in the namespace it came from) is refused.
#[cfg(unix)]
fn describe_resolved(
    file: &mut File,
    resolved: CanonicalPath,
    cfg: &IdentifyConfig,
) -> Result<Identified, IdentifyFailure> {
    let canonical = bound(file, resolved, false)?;
    describe(file, &canonical.path, canonical.deleted_on_disk, cfg)
}

/// Hash and describe the open `file` at `canonical`, a path already bound
/// to it (or, `deleted_on_disk`, where the deleted image was).
fn describe(
    file: &mut File,
    canonical: &str,
    deleted_on_disk: bool,
    cfg: &IdentifyConfig,
) -> Result<Identified, IdentifyFailure> {
    let ident = appid(file, canonical, cfg.sources, cfg)?;
    let mut flags = ident.flags.0 | super::flags::path_flags(canonical);
    if deleted_on_disk {
        // The path now names another file (or nothing): what protects it
        // says nothing about the image that was hashed.
        flags &= !RiskFlags::PATH_PROTECTED;
        flags |= RiskFlags::DELETED_ON_DISK;
    }
    Ok(Identified {
        binary: binary_desc(ident, canonical.to_string(), flags),
        unbound: false,
        caller_context: None,
    })
}

/// Hash and describe the open running image of an unbound caller. Its
/// rendered path names nothing in the daemon's namespace, so it feeds no
/// file-system flag and no path-based version source (the host's dpkg
/// database or a bundle beside it would describe another file); only the
/// interpreter warning reads its file name, which can only add caution.
fn describe_unbound(
    file: &mut File,
    rendered: Option<&str>,
    cfg: &IdentifyConfig,
) -> Result<Identified, IdentifyFailure> {
    let display = unbound_display(rendered);
    let sources = VersionSources {
        plist: false,
        dpkg: false,
        ..cfg.sources
    };
    let ident = appid(file, rendered.unwrap_or(&display), sources, cfg)?;
    let flags = ident.flags.0 & !PATH_DERIVED_FLAGS;
    Ok(Identified {
        binary: binary_desc(ident, display, flags),
        unbound: true,
        caller_context: None,
    })
}

/// `ferro-appid` identification of the open `file`, named `name`.
fn appid(
    file: &mut File,
    name: &str,
    sources: VersionSources,
    cfg: &IdentifyConfig,
) -> Result<ferro_appid::Identification, IdentifyFailure> {
    let opts = IdentifyOptions {
        platform: Platform::current(),
        limits: Limits {
            max_file_size: cfg.max_file_size,
            ..Limits::default()
        },
        sources,
        exe_owner: owner_of(file),
        ..IdentifyOptions::default()
    };
    // Platform signature verification (Authenticode, Apple code signing)
    // feeding the signer summary is a follow-up; without it a PE or Mach-O
    // binary is flagged `unsigned` and never anchors on a signer.
    ferro_appid::identify(file, name, None, &opts).map_err(|e| match e {
        IdentifyError::FileTooLarge => IdentifyFailure::TooLarge,
        IdentifyError::Io(e) => IdentifyFailure::Internal(e.to_string()),
    })
}

/// The request's `binary` for `ident` at `canonical_path`, with `flags`
/// masked to what a host may set.
fn binary_desc(
    ident: ferro_appid::Identification,
    canonical_path: String,
    flags: u32,
) -> BinaryDesc {
    let signer: Option<SignerDesc> = None;
    BinaryDesc {
        canonical_path,
        platform: Platform::current().code(),
        sha384: ident.sha384,
        size: ident.size,
        format: ident.format.code(),
        declared_version: ident.version.declared_version,
        version_source: ident.version.source.code(),
        product_name: ident.version.product_name,
        bundle_id: ident.version.bundle_id,
        package_name: ident.version.package_name,
        signer,
        flags: flags & RiskFlags::HOST_SETTABLE,
    }
}

#[cfg(unix)]
fn owner_of(file: &File) -> Option<u32> {
    use std::os::unix::fs::MetadataExt as _;
    file.metadata().ok().map(|m| m.uid())
}

#[cfg(not(unix))]
fn owner_of(_file: &File) -> Option<u32> {
    None
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn cfg() -> IdentifyConfig {
        IdentifyConfig {
            max_file_size: 1024 * 1024,
            sources: VersionSources::default(),
            ima_enforced: true,
        }
    }

    fn scratch(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("mia-ident-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_exec(path: &std::path::Path, bytes: &[u8], mode: u32) {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::write(path, bytes).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn a_passed_executable_is_hashed_from_its_descriptor() {
        let dir = scratch("ok");
        let path = dir.join("tool");
        write_exec(&path, b"#!/bin/true\nbody", 0o755);
        let file = File::open(&path).unwrap();
        let ident = passed_file(file, &cfg()).unwrap();
        assert_eq!(
            ident.binary.sha384,
            crate::helper::auth::bin_sha384(b"#!/bin/true\nbody")
        );
        assert_eq!(ident.binary.size, 16);
        assert_eq!(
            std::fs::canonicalize(&ident.binary.canonical_path).unwrap(),
            std::fs::canonicalize(&path).unwrap()
        );
        assert_ne!(ident.binary.flags & RiskFlags::TEMP_DIR, 0, "a temp file");
        assert_eq!(ident.binary.flags & RiskFlags::PATH_PROTECTED, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn non_executables_directories_and_write_only_descriptors_are_refused() {
        let dir = scratch("refuse");
        let data = dir.join("data");
        write_exec(&data, b"secret", 0o644);
        assert_eq!(
            passed_file(File::open(&data).unwrap(), &cfg()).unwrap_err(),
            IdentifyFailure::NotEligible("not_executable")
        );
        assert_eq!(
            passed_file(File::open(&dir).unwrap(), &cfg()).unwrap_err(),
            IdentifyFailure::NotEligible("not_a_regular_file")
        );
        let tool = dir.join("tool");
        write_exec(&tool, b"x", 0o755);
        let write_only = std::fs::OpenOptions::new().write(true).open(&tool).unwrap();
        assert_eq!(
            passed_file(write_only, &cfg()).unwrap_err(),
            IdentifyFailure::NotEligible("descriptor_not_readable")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn files_over_the_limit_are_too_large() {
        let dir = scratch("big");
        let path = dir.join("big");
        write_exec(&path, &vec![0u8; 2048], 0o755);
        let small = IdentifyConfig {
            max_file_size: 1024,
            ..cfg()
        };
        assert_eq!(
            passed_file(File::open(&path).unwrap(), &small).unwrap_err(),
            IdentifyFailure::TooLarge
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The mount-namespace attack (`unshare -Urm`, bind mount over a
    /// protected binary): the OS renders a protected path for a file the
    /// user controls. `/bin/sh` stands in for the protected path; the hashed
    /// file is a user's. The path must be refused, never reported or flagged
    /// `path_protected`.
    #[test]
    fn a_path_that_names_another_file_is_refused_not_protected() {
        let dir = scratch("spoof");
        let path = dir.join("evil");
        write_exec(&path, b"#!/bin/true\nevil", 0o755);
        let mut file = File::open(&path).unwrap();
        let sh = std::fs::canonicalize("/bin/sh").unwrap();
        let spoofed = CanonicalPath {
            path: sh.to_str().unwrap().to_string(),
            deleted_on_disk: false,
        };
        assert_eq!(
            describe_resolved(&mut file, spoofed, &cfg()).unwrap_err(),
            IdentifyFailure::NotEligible("path_unresolved")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_passed_file_deleted_on_disk_is_refused() {
        let dir = scratch("gone");
        let path = dir.join("tool");
        write_exec(&path, b"#!/bin/true\ngone", 0o755);
        let file = File::open(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(
            passed_file(file, &cfg()).unwrap_err(),
            IdentifyFailure::NotEligible("path_unresolved")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A running image deleted on disk keeps its last path, but that path
    /// now names another file: it never counts as protected.
    #[test]
    fn a_deleted_image_is_never_path_protected() {
        let dir = scratch("deleted");
        let path = dir.join("old");
        write_exec(&path, b"#!/bin/true\nold", 0o755);
        let mut file = File::open(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        let sh = std::fs::canonicalize("/bin/sh").unwrap();
        let ident = describe(&mut file, sh.to_str().unwrap(), true, &cfg()).unwrap();
        assert_ne!(ident.binary.flags & RiskFlags::DELETED_ON_DISK, 0);
        assert_eq!(ident.binary.flags & RiskFlags::PATH_PROTECTED, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_running_image_must_be_the_authenticated_binary() {
        // This test process stands in for the caller.
        let exe = std::env::current_exe().unwrap();
        let sha = crate::helper::auth::bin_sha384(&std::fs::read(&exe).unwrap());
        let caller =
            CallerIdentity::new(std::process::id(), 0, 0, sha).with_exe_path(exe.to_str().unwrap());
        let big = IdentifyConfig {
            max_file_size: 2 * 1024 * 1024 * 1024,
            ..cfg()
        };
        for accept in [false, true] {
            // A caller that shares the daemon's view is bound either way.
            let ident = running_image(&caller, &big, accept).unwrap();
            assert_eq!(ident.binary.sha384, sha);
            assert!(!ident.unbound);
            assert!(ident.caller_context.is_none());
        }
        let impostor = CallerIdentity::new(std::process::id(), 0, 0, [7; 48])
            .with_exe_path(exe.to_str().unwrap());
        assert_eq!(
            running_image(&impostor, &big, false).unwrap_err(),
            IdentifyFailure::NotEligible("binary_changed")
        );
    }

    fn bound_at(path: &str) -> CanonicalPath {
        CanonicalPath {
            path: path.to_string(),
            deleted_on_disk: false,
        }
    }

    /// The setting off is today's behaviour: a path that does not bind is
    /// `path_unresolved`, and the kernel's rendering is never even asked.
    #[test]
    fn container_callers_off_keep_refusing_an_unbound_path() {
        let never = || -> Option<String> { panic!("rendered asked with the setting off") };
        for shares_view in [false, true] {
            assert_eq!(
                locate(None, shares_view, false, never).unwrap_err(),
                IdentifyFailure::NotEligible("path_unresolved")
            );
        }
        assert_eq!(
            locate(Some(bound_at("/opt/a")), false, false, never).unwrap(),
            Located::Bound {
                path: "/opt/a".into(),
                deleted: false
            }
        );
    }

    /// The setting on admits only a caller in another mount namespace or
    /// root; a same-view caller whose path does not bind stays refused.
    #[test]
    fn container_callers_on_unbind_only_a_foreign_view() {
        let rendered = || Some("/app/api".to_string());
        assert_eq!(
            locate(None, false, true, rendered).unwrap(),
            Located::Unbound {
                rendered: Some("/app/api".into())
            }
        );
        assert_eq!(
            locate(None, true, true, rendered).unwrap_err(),
            IdentifyFailure::NotEligible("path_unresolved")
        );
        assert!(matches!(
            locate(Some(bound_at("/opt/a")), false, true, rendered).unwrap(),
            Located::Bound { .. }
        ));
    }

    /// An unbound caller is hashed from the descriptor opened once: the
    /// file replaced on disk afterwards changes nothing, the call-time
    /// hash is still enforced, and no path-derived flag is ever set (the
    /// image sits in a temporary directory, which a bound path would flag).
    #[test]
    fn an_unbound_caller_is_hashed_from_its_descriptor_without_path_flags() {
        let dir = scratch("unbound");
        let path = dir.join("api");
        write_exec(&path, b"#!/bin/true\nv1", 0o755);
        let sha = crate::helper::auth::bin_sha384(b"#!/bin/true\nv1");
        let mut file = File::open(&path).unwrap();
        // Replaced on disk after the open: the descriptor still holds v1.
        let next = dir.join("api.new");
        write_exec(&next, b"#!/bin/true\nv2", 0o755);
        std::fs::rename(&next, &path).unwrap();
        let rendered = path.to_str().unwrap().to_string();
        let caller = CallerIdentity::new(4242, 1000, 1000, sha);
        let unbound = || Located::Unbound {
            rendered: Some(rendered.clone()),
        };

        let ident = identify_located(&mut file, unbound(), &caller, &cfg()).unwrap();
        assert!(ident.unbound);
        assert_eq!(ident.binary.sha384, sha);
        assert_eq!(
            ident.binary.canonical_path,
            format!("(container) {rendered}")
        );
        assert_eq!(ident.binary.flags & PATH_DERIVED_FLAGS, 0);
        assert_eq!(ident.binary.package_name, None, "no dpkg lookup by path");

        // The same image as a bound path would carry `temp_dir`.
        let mut again = File::open(dir.join("api")).unwrap();
        let v2 = CallerIdentity::new(
            4242,
            1000,
            1000,
            crate::helper::auth::bin_sha384(b"#!/bin/true\nv2"),
        );
        let bound = Located::Bound {
            path: rendered.clone(),
            deleted: false,
        };
        let flagged = identify_located(&mut again, bound, &v2, &cfg()).unwrap();
        assert_ne!(flagged.binary.flags & RiskFlags::TEMP_DIR, 0);

        // The call-time hash is enforced for an unbound caller too.
        let mut file = File::open(&path).unwrap();
        assert_eq!(
            identify_located(&mut file, unbound(), &caller, &cfg()).unwrap_err(),
            IdentifyFailure::NotEligible("binary_changed")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The file name still raises the interpreter warning: it can only add
    /// caution, never trust.
    #[test]
    fn an_unbound_interpreter_is_still_flagged() {
        let dir = scratch("unbound-interp");
        let path = dir.join("python3");
        write_exec(&path, b"#!/bin/true\npy", 0o755);
        let caller =
            CallerIdentity::new(1, 0, 0, crate::helper::auth::bin_sha384(b"#!/bin/true\npy"));
        let located = Located::Unbound {
            rendered: Some("/usr/bin/python3".into()),
        };
        let ident =
            identify_located(&mut File::open(&path).unwrap(), located, &caller, &cfg()).unwrap();
        assert_ne!(ident.binary.flags & RiskFlags::INTERPRETER, 0);
        assert_eq!(ident.binary.flags & RiskFlags::PATH_PROTECTED, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_unbound_display_path_is_marked_cleaned_and_bounded() {
        assert_eq!(unbound_display(None), "(container) (unresolved)");
        assert_eq!(
            unbound_display(Some("/app/a\u{1b}[31m\u{202e}b")),
            "(container) /app/a[31mb"
        );
        let long = format!("/{}", "\u{1F600}".repeat(4000));
        let shown = unbound_display(Some(&long));
        assert!(shown.len() <= 4096, "within the document's path limit");
        assert!(shown.starts_with(UNBOUND_PATH_PREFIX));
    }
}
