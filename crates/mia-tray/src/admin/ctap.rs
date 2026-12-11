//! CTAP2 over USB HID: the admin client's security-key backend on macOS and
//! Linux (F22 §3a), through the `ctap-hid-fido2` crate (hidapi: IOKit on
//! macOS, hidraw + libudev on Linux; `ring` for the PIN protocol).

//! [`HidKey`] implements `ferrogate_admin_client::webauthn::Authenticator`.
//! Each call checks the request again (the admin RP ID, its own origin and
//! `clientDataJSON` hash, user verification, the `MAX_*` bounds) before any
//! device is opened, then waits for a key (the one touched when several are
//! connected) and verifies the user with the key's PIN, typed in the admin
//! window through [`KeyPrompt`], or its fingerprint reader (PIN as fallback).

//! The answer becomes the client's types, which the client checks once
//! more. User presence (a touch) and user verification are always required.

//! The library blocks until the key answers and has no deadline or cancel of
//! its own: each library call runs on its own thread while the ceremony's
//! thread follows the window's cancel and the request's deadline. A call
//! given up on is sent `CTAPHID_CANCEL` from another thread (the key stops
//! blinking), and whatever it answers later is dropped. The library does not
//! say when the key waits for a touch: the window asks for one as soon as a
//! command goes to the key.

//! A new credential's attestation is reduced to `none` (statement dropped,
//! AAGUID zeroed) before it leaves, as the request promises. Failures are
//! [`AuthenticatorError`]s with fixed wording: a key's CTAP status, which
//! the library reports only inside its error text, is read out and the text
//! dropped ([`Fault::of`]); no PIN, credential id, key data or library text
//! reaches them. This module logs nothing, and the library prints nothing
//! (its debug and keep-alive output is switched off).

use std::ops::Range;
use std::panic::{self, AssertUnwindSafe};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, TryRecvError};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ctap_hid_fido2::fidokey::get_assertion::get_assertion_params::GetAssertionArgs;
use ctap_hid_fido2::fidokey::make_credential::{CredentialSupportedKeyType, MakeCredentialArgs};
use ctap_hid_fido2::public_key_credential_user_entity::PublicKeyCredentialUserEntity;
use ctap_hid_fido2::{FidoKeyHid, HidParam, LibCfg};
use ferrogate_admin_client::webauthn::{
    AssertionRequest, Authenticator, AuthenticatorAssertion, AuthenticatorAttestation,
    AuthenticatorError, CreationRequest, MAX_CREDENTIAL_ID_LEN, SUPPORTED_ALGORITHMS,
};
use sha2::{Digest as _, Sha256};

use super::keycheck::{check_assertion, check_creation};
use super::keyprompt::{Ceremony, KeyAsk, KeyPrompt, PinAnswer};
use super::secret::Secret;

/// How often a ceremony looks at its library call, the window's cancel and
/// the deadline.
const POLL: Duration = Duration::from_millis(50);
/// How often to look again while no key is plugged in.
const RESCAN: Duration = Duration::from_millis(250);
/// A call given up on is sent `CTAPHID_CANCEL` this often …
const CANCEL_EVERY: Duration = Duration::from_millis(200);
/// … at most this many times, until it ends.
const CANCEL_TRIES: u32 = 10;
/// Most keys opened for one ceremony.
const MAX_KEYS: usize = 8;

// Fixed descriptions for `AuthenticatorError::Failed` (logged, never shown:
// the window words every key failure generically).
const FAILURE: &str = "security key failure";
const MALFORMED: &str = "malformed answer";
const NO_ACCESS: &str = "no access to USB security keys";
const EXCLUDED: &str = "this key is already registered";
const WRONG_PIN: &str = "wrong PIN";
const PIN_BLOCKED: &str = "the key's PIN is blocked";
const PIN_AUTH_BLOCKED: &str = "too many wrong PINs: unplug the key and try again";
const PIN_NOT_SET: &str = "the key has no PIN";
const PIN_RULES: &str = "the PIN does not meet the key's rules";
const NO_UV: &str = "the key cannot verify its user";
const UNSUPPORTED: &str = "the key does not support this request";
const WRONG_SITE: &str = "answer for another site or without verification";
const WRONG_ALGORITHM: &str = "answer with an algorithm not asked for";
const UNEXPECTED: &str = "answer for a credential not asked for";
const SEVERAL_ACCOUNTS: &str = "the key holds several accounts for this site";
const CHOOSE_FAILED: &str =
    "several keys are connected and none can be chosen: keep one plugged in";

fn failed(why: &str) -> AuthenticatorError {
    AuthenticatorError::Failed(why.to_string())
}

/// CTAP status codes this backend tells apart (CTAP 2.1 §8.2).
mod status {
    pub(super) const CREDENTIAL_EXCLUDED: u8 = 0x19;
    pub(super) const INVALID_CREDENTIAL: u8 = 0x22;
    pub(super) const UNSUPPORTED_ALGORITHM: u8 = 0x26;
    pub(super) const OPERATION_DENIED: u8 = 0x27;
    pub(super) const UNSUPPORTED_OPTION: u8 = 0x2B;
    pub(super) const INVALID_OPTION: u8 = 0x2C;
    pub(super) const KEEPALIVE_CANCEL: u8 = 0x2D;
    pub(super) const NO_CREDENTIALS: u8 = 0x2E;
    pub(super) const USER_ACTION_TIMEOUT: u8 = 0x2F;
    pub(super) const PIN_INVALID: u8 = 0x31;
    pub(super) const PIN_BLOCKED: u8 = 0x32;
    pub(super) const PIN_AUTH_INVALID: u8 = 0x33;
    pub(super) const PIN_AUTH_BLOCKED: u8 = 0x34;
    pub(super) const PIN_NOT_SET: u8 = 0x35;
    pub(super) const PIN_REQUIRED: u8 = 0x36;
    pub(super) const PIN_POLICY_VIOLATION: u8 = 0x37;
    pub(super) const ACTION_TIMEOUT: u8 = 0x3A;
    pub(super) const UV_BLOCKED: u8 = 0x3C;
    pub(super) const UV_INVALID: u8 = 0x3F;
}

// authenticatorData (WebAuthn §6.1): rpIdHash (32) ‖ flags (1) ‖
// signCount (4) ‖ [AAGUID (16) ‖ credentialIdLength (2) ‖ credentialId ‖
// credentialPublicKey] ‖ [extensions].
const FLAGS: usize = 32;
const HEAD: usize = 37;
const AAGUID: Range<usize> = 37..53;
const CREDENTIAL_ID_LEN: Range<usize> = 53..55;
const UP: u8 = 0x01;
const UV: u8 = 0x04;
const AT: u8 = 0x40;
const ED: u8 = 0x80;

// ── The library seam ────────────────────────────────────────────────────

/// How a library call failed, without its text: the CTAP status the key
/// answered, or anything else (I/O, a malformed frame, a library panic).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Fault {
    /// The key's CTAP status byte.
    Status(u8),
    /// Anything else.
    Other,
}

impl Fault {
    /// The CTAP status in one of the library's errors. `ctap-hid-fido2`
    /// 3.6.1 (pinned for this reason) words a key's error status only as
    /// `response_status err = 0xNN …`; every other error is
    /// [`Fault::Other`], and the text goes no further than this function.
    fn of(error: &impl std::fmt::Display) -> Self {
        let text = error.to_string();
        text.strip_prefix("response_status err = 0x")
            .and_then(|rest| rest.split(|c: char| !c.is_ascii_hexdigit()).next())
            .filter(|hex| (1..=2).contains(&hex.len()))
            .and_then(|hex| u8::from_str_radix(hex, 16).ok())
            .map_or(Self::Other, Self::Status)
    }
}

/// How a key verifies its user, from its `authenticatorGetInfo` options.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Verification {
    /// `clientPin`: a PIN is set (`Some(true)`), or supported but not set
    /// (`Some(false)`).
    pin: Option<bool>,
    /// `uv`: built-in verification (a fingerprint reader) is set up
    /// (`Some(true)`).
    built_in: Option<bool>,
}

/// How this ceremony verifies the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// The key's own fingerprint reader (`uv` option).
    BuiltIn,
    /// The key's PIN, typed in the window (a PIN token).
    Pin,
}

impl Verification {
    /// The built-in method when one is set up, else the PIN; a key with
    /// neither cannot verify its user and is refused.
    fn mode(self) -> Result<Mode, AuthenticatorError> {
        match (self.built_in, self.pin) {
            (Some(true), _) => Ok(Mode::BuiltIn),
            (_, Some(true)) => Ok(Mode::Pin),
            (_, Some(false)) => Err(failed(PIN_NOT_SET)),
            _ => Err(failed(NO_UV)),
        }
    }
}

/// One assertion as the key gave it.
pub(crate) struct Signed {
    /// The credential that signed (empty: the key left it out).
    credential_id: Vec<u8>,
    /// `authenticatorData`, exactly as signed.
    auth_data: Vec<u8>,
    signature: Vec<u8>,
    /// The user handle (empty for a non-resident credential).
    user_handle: Vec<u8>,
}

/// One connected key, as the CTAP library drives it (or a test double).
/// Calls block until the key answers; [`Key::cancel`] comes from another
/// thread and ends the call in flight.
pub(crate) trait Key: Send + Sync {
    /// How the key verifies its user (read when it was opened).
    fn verification(&self) -> Verification;

    /// PIN attempts left (`authenticatorClientPIN` `getPINRetries`).
    fn pin_retries(&self) -> Result<u8, Fault>;

    /// `authenticatorSelection` (CTAP 2.1): blink until touched.
    fn select(&self) -> Result<(), Fault>;

    /// `authenticatorGetAssertion` (and `getNextAssertion` for every further
    /// account the key names).
    fn get_assertion(&self, args: &GetAssertionArgs<'_>) -> Result<Vec<Signed>, Fault>;

    /// `authenticatorMakeCredential`: the new credential's
    /// `authenticatorData` (the key's attestation statement is not kept).
    fn make_credential(&self, args: &MakeCredentialArgs<'_>) -> Result<Vec<u8>, Fault>;

    /// `CTAPHID_CANCEL`: end the call in flight.
    fn cancel(&self);
}

/// Opens every connected key; `Err` when USB HID cannot be used at all.
type Open = Arc<dyn Fn() -> Result<Vec<Arc<dyn Key>>, AuthenticatorError> + Send + Sync>;

/// One command on a key, given the PIN when the key verifies its user with
/// one.
type Op<T> = Arc<dyn Fn(&dyn Key, Option<&str>) -> Result<T, Fault> + Send + Sync>;

/// A key opened through `ctap-hid-fido2`.
struct UsbKey {
    device: FidoKeyHid,
    verification: Verification,
    /// `maxCredentialIdLength` (0: the key does not say).
    max_id_len: usize,
}

/// The ids a key whose credential ids are at most `max_len` bytes (0: it
/// does not say) can have made: it never made a longer one, and some keys
/// refuse a whole request over one.
fn fitting(ids: &[Vec<u8>], max_len: usize) -> Vec<Vec<u8>> {
    ids.iter()
        .filter(|id| max_len == 0 || id.len() <= max_len)
        .cloned()
        .collect()
}

/// [`fitting`] for an allow list, `None` when nothing is left: a non-empty
/// list never becomes empty, which would ask for any discoverable credential.
fn fit_allow_list(ids: &[Vec<u8>], max_len: usize) -> Option<Vec<Vec<u8>>> {
    let fit = fitting(ids, max_len);
    (fit.is_empty() == ids.is_empty()).then_some(fit)
}

impl UsbKey {
    /// Open the key at `param` and read how it verifies its user; `None` for
    /// a key that cannot be opened (busy, no permission) or does not speak
    /// CTAP2.
    fn open(param: &HidParam, cfg: &LibCfg) -> Option<Self> {
        let mut device = FidoKeyHid::new(std::slice::from_ref(param), cfg).ok()?;
        let info = device.get_info().ok()?;
        let option = |name: &str| {
            info.options
                .iter()
                .find(|(n, _)| n == name)
                .map(|&(_, on)| on)
        };
        let verification = Verification {
            pin: option("clientPin"),
            built_in: option("uv"),
        };
        // PIN/UV auth protocol two (HKDF keys, random IVs, full HMAC) where
        // the key has it; one otherwise.
        if info.pin_uv_auth_protocols.contains(&2) {
            device.pin_protocol_version = 2;
        }
        Some(Self {
            device,
            verification,
            max_id_len: usize::try_from(info.max_credential_id_length).unwrap_or(0),
        })
    }
}

impl Key for UsbKey {
    fn verification(&self) -> Verification {
        self.verification
    }

    fn pin_retries(&self) -> Result<u8, Fault> {
        let left = self.device.get_pin_retries().map_err(|e| Fault::of(&e))?;
        u8::try_from(left).map_err(|_| Fault::Other)
    }

    fn select(&self) -> Result<(), Fault> {
        self.device.selection().map_err(|e| Fault::of(&e))
    }

    fn get_assertion(&self, args: &GetAssertionArgs<'_>) -> Result<Vec<Signed>, Fault> {
        let ids = fit_allow_list(&args.credential_ids, self.max_id_len)
            .ok_or(Fault::Status(status::NO_CREDENTIALS))?;
        let args = GetAssertionArgs {
            rpid: args.rpid.clone(),
            challenge: args.challenge.clone(),
            pin: args.pin,
            credential_ids: ids,
            up: args.up,
            uv: args.uv,
            extensions: args.extensions.clone(),
        };
        let answers = self
            .device
            .get_assertion_with_args(&args)
            .map_err(|e| Fault::of(&e))?;
        Ok(answers
            .into_iter()
            .map(|a| Signed {
                // A key may leave out the one credential it was sent.
                credential_id: match (a.credential_id.is_empty(), args.credential_ids.as_slice()) {
                    (true, [only]) => only.clone(),
                    _ => a.credential_id,
                },
                auth_data: a.auth_data,
                signature: a.signature,
                user_handle: a.user.id,
            })
            .collect())
    }

    fn make_credential(&self, args: &MakeCredentialArgs<'_>) -> Result<Vec<u8>, Fault> {
        let args = MakeCredentialArgs {
            rpid: args.rpid.clone(),
            challenge: args.challenge.clone(),
            pin: args.pin,
            key_types: args.key_types.clone(),
            uv: args.uv,
            exclude_list: fitting(&args.exclude_list, self.max_id_len),
            user_entity: args.user_entity.clone(),
            rk: args.rk,
            extensions: args.extensions.clone(),
        };
        self.device
            .make_credential_with_args(&args)
            .map(|a| a.auth_data)
            .map_err(|e| Fault::of(&e))
    }

    fn cancel(&self) {
        // `cancel_selection` sends CTAPHID_CANCEL on the key's channel, which
        // ends whatever request is in flight there, not only a selection.
        let _ = self.device.cancel_selection();
    }
}

/// The library's settings: no hex dumps and no keep-alive text on stdout.
fn library_config() -> LibCfg {
    let mut cfg = LibCfg::init();
    cfg.enable_log = false;
    cfg.enable_keep_alive_msg = false;
    cfg.keep_alive_msg = String::new();
    cfg
}

/// Every connected FIDO key (HID usage page `0xF1D0`), opened. The library
/// panics where hidapi cannot start: that is no access to USB keys here; a
/// key whose opening panics is skipped.
fn open_usb() -> Result<Vec<Arc<dyn Key>>, AuthenticatorError> {
    let cfg = library_config();
    let found =
        panic::catch_unwind(ctap_hid_fido2::get_fidokey_devices).map_err(|_| failed(NO_ACCESS))?;
    Ok(found
        .iter()
        .take(MAX_KEYS)
        .filter_map(|d| {
            panic::catch_unwind(AssertUnwindSafe(|| UsbKey::open(&d.param, &cfg)))
                .ok()
                .flatten()
        })
        .map(|key| Arc::new(key) as Arc<dyn Key>)
        .collect())
}

// ── The backend ─────────────────────────────────────────────────────────

/// The USB HID security-key backend (see the module documentation).
pub(crate) struct HidKey {
    prompt: Arc<KeyPrompt>,
    open: Open,
}

static_assertions::assert_not_impl_any!(HidKey: std::fmt::Debug, Clone);

impl HidKey {
    /// The backend over this machine's USB HID keys, asking through `prompt`.
    pub(crate) fn new(prompt: Arc<KeyPrompt>) -> Self {
        Self::with(prompt, Arc::new(open_usb))
    }

    fn with(prompt: Arc<KeyPrompt>, open: Open) -> Self {
        Self { prompt, open }
    }

    /// Run one ceremony of `op`, with the prompt the window armed.
    fn ceremony<T: Send + 'static>(
        &self,
        timeout: Duration,
        op: &Op<T>,
    ) -> Result<T, AuthenticatorError> {
        // Nothing armed: the window gave the command up (or never sent one).
        let ceremony = self.prompt.begin().ok_or(AuthenticatorError::Cancelled)?;
        let run = Run {
            prompt: &self.prompt,
            ceremony: &ceremony,
            deadline: Instant::now() + timeout,
        };
        let result = run.ceremony(&self.open, op);
        self.prompt.finish(ceremony);
        result
    }
}

impl Authenticator for HidKey {
    fn get_assertion(
        &self,
        request: &AssertionRequest,
    ) -> Result<AuthenticatorAssertion, AuthenticatorError> {
        check_assertion(request)?;
        let asked = request.clone();
        let op: Op<Vec<Signed>> = Arc::new(move |key: &dyn Key, pin: Option<&str>| {
            key.get_assertion(&assertion_args(&asked, pin))
        });
        let answers = self.ceremony(request.timeout, &op)?;
        assertion_from(request, answers)
    }

    fn make_credential(
        &self,
        request: &CreationRequest,
    ) -> Result<AuthenticatorAttestation, AuthenticatorError> {
        check_creation(request)?;
        let key_types = key_types(request)?;
        let asked = request.clone();
        let op: Op<Vec<u8>> = Arc::new(move |key: &dyn Key, pin: Option<&str>| {
            key.make_credential(&creation_args(&asked, &key_types, pin))
        });
        let auth_data = self.ceremony(request.timeout, &op)?;
        attestation_from(request, auth_data)
    }
}

// ── Requests ────────────────────────────────────────────────────────────

/// The COSE algorithm this client accepts, by its COSE number.
fn key_type(alg: i32) -> Option<CredentialSupportedKeyType> {
    match alg {
        -7 => Some(CredentialSupportedKeyType::Ecdsa256),
        -8 => Some(CredentialSupportedKeyType::Ed25519),
        _ => None,
    }
}

/// The request's algorithms, in its order, as the library names them.
fn key_types(r: &CreationRequest) -> Result<Vec<CredentialSupportedKeyType>, AuthenticatorError> {
    r.algorithms
        .iter()
        .map(|a| {
            key_type(*a)
                .filter(|_| SUPPORTED_ALGORITHMS.contains(a))
                .ok_or(AuthenticatorError::BadRequest)
        })
        .collect()
}

/// The library's arguments for an assertion. The library signs SHA-256 of
/// `challenge`, so it gets the request's own `clientDataJSON` (whose hash
/// `check_assertion` matched). User presence always; user verification
/// always, by a PIN token when there is a PIN, else by the key's built-in
/// method (`uv`). No extensions.
fn assertion_args<'a>(r: &AssertionRequest, pin: Option<&'a str>) -> GetAssertionArgs<'a> {
    GetAssertionArgs {
        rpid: r.rp_id.clone(),
        challenge: r.client_data_json.clone(),
        pin,
        credential_ids: r.allow_credential_ids.clone(),
        up: true,
        uv: if pin.is_some() { None } else { Some(true) },
        extensions: None,
    }
}

/// The library's arguments for a registration: client data and user
/// verification as in [`assertion_args`] (presence is always tested), a
/// non-resident credential (sign-in always names its credentials), the
/// request's algorithms in its order, its exclude list and user. The
/// library has no field for the RP's display name: it is sent empty.
fn creation_args<'a>(
    r: &CreationRequest,
    key_types: &[CredentialSupportedKeyType],
    pin: Option<&'a str>,
) -> MakeCredentialArgs<'a> {
    MakeCredentialArgs {
        rpid: r.rp_id.clone(),
        challenge: r.client_data_json.clone(),
        pin,
        key_types: key_types.to_vec(),
        uv: if pin.is_some() { None } else { Some(true) },
        exclude_list: r.exclude_credential_ids.clone(),
        user_entity: Some(PublicKeyCredentialUserEntity::new(
            Some(&r.user_id),
            Some(&r.user_name),
            Some(&r.display_name),
        )),
        rk: Some(false),
        extensions: None,
    }
}

// ── The ceremony ────────────────────────────────────────────────────────

/// Run `f` (a blocking library call) on its own thread. Its answer comes on
/// the receiver, which disconnects instead when the call panics or the
/// thread cannot start.
fn spawn<R: Send + 'static>(f: impl FnOnce() -> R + Send + 'static) -> Receiver<R> {
    let (tx, rx) = mpsc::sync_channel(1);
    let _ = std::thread::Builder::new()
        .name("ctap-call".into())
        .spawn(move || {
            let _ = tx.send(f());
        });
    rx
}

/// Send `CTAPHID_CANCEL` to `keys` until the call they run ends (again if a
/// cancel raced the call's next command; at most [`CANCEL_TRIES`] times),
/// off the ceremony's thread so the window gets its answer at once; the
/// call's answer is dropped.
fn release<R: Send + 'static>(keys: Vec<Arc<dyn Key>>, call: Receiver<R>) {
    if keys.is_empty() {
        return;
    }
    let _ = std::thread::Builder::new()
        .name("ctap-cancel".into())
        .spawn(move || {
            for _ in 0..CANCEL_TRIES {
                for key in &keys {
                    key.cancel();
                }
                if !matches!(
                    call.recv_timeout(CANCEL_EVERY),
                    Err(RecvTimeoutError::Timeout)
                ) {
                    return;
                }
            }
        });
}

/// One ceremony under way: the window's prompt and the request's deadline.
struct Run<'a> {
    prompt: &'a KeyPrompt,
    ceremony: &'a Ceremony,
    deadline: Instant,
}

impl Run<'_> {
    /// Why the ceremony must end now, if it must.
    fn stop(&self) -> Option<AuthenticatorError> {
        if self.prompt.cancelled(self.ceremony) {
            Some(AuthenticatorError::Cancelled)
        } else if Instant::now() >= self.deadline {
            Some(AuthenticatorError::Timeout)
        } else {
            None
        }
    }

    /// Sleep `pause` (not past the deadline), then [`Run::stop`].
    fn pause(&self, pause: Duration) -> Result<(), AuthenticatorError> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        std::thread::sleep(pause.min(left));
        self.stop().map_or(Ok(()), Err)
    }

    /// Wait for a library call running on `keys`. The window's cancel or the
    /// deadline end the ceremony and stop the call ([`release`]); an answer
    /// that comes after the window cancelled is dropped.
    fn wait<R: Send + 'static>(
        &self,
        call: Receiver<R>,
        keys: &[Arc<dyn Key>],
    ) -> Result<R, AuthenticatorError> {
        loop {
            match call.recv_timeout(POLL) {
                Ok(answer) => {
                    return if self.prompt.cancelled(self.ceremony) {
                        Err(AuthenticatorError::Cancelled)
                    } else {
                        Ok(answer)
                    };
                }
                // The call's thread died (a library panic): fail closed.
                Err(RecvTimeoutError::Disconnected) => return Err(failed(FAILURE)),
                Err(RecvTimeoutError::Timeout) => {
                    if let Some(e) = self.stop() {
                        release(keys.to_vec(), call);
                        return Err(e);
                    }
                }
            }
        }
    }

    /// Run `op` to its end: wait for a key, choose it, verify the user (a
    /// wrong PIN is asked again; when the key's built-in method fails or is
    /// refused, its PIN instead, still verifying the user), send the command.
    fn ceremony<T: Send + 'static>(
        &self,
        open: &Open,
        op: &Op<T>,
    ) -> Result<T, AuthenticatorError> {
        let keys = self.connect(open)?;
        let key = self.choose(keys)?;
        let verification = key.verification();
        let mut mode = verification.mode()?;
        let (mut again, mut retries) = (false, None);
        loop {
            let pin = match mode {
                Mode::BuiltIn => None,
                Mode::Pin => {
                    match self
                        .prompt
                        .wait_pin(self.ceremony, again, retries, self.deadline)
                    {
                        PinAnswer::Pin(pin) => Some(pin),
                        PinAnswer::Cancelled => return Err(AuthenticatorError::Cancelled),
                        PinAnswer::TimedOut => return Err(AuthenticatorError::Timeout),
                    }
                }
            };
            self.prompt.show(self.ceremony, KeyAsk::Touch);
            let call = spawn({
                let (key, op) = (Arc::clone(&key), Arc::clone(op));
                // The PIN moves into the call and is wiped when the call ends;
                // the library only borrows it.
                move || op(key.as_ref(), pin.as_ref().map(Secret::expose))
            });
            match self.wait(call, std::slice::from_ref(&key))? {
                Ok(answer) => return Ok(answer),
                Err(Fault::Status(status::PIN_INVALID)) if mode == Mode::Pin => {
                    again = true;
                    retries = self.retries(&key)?;
                }
                Err(Fault::Status(code))
                    if mode == Mode::BuiltIn
                        && verification.pin == Some(true)
                        && falls_back_to_pin(code) =>
                {
                    (mode, again, retries) = (Mode::Pin, false, None);
                }
                Err(fault) => return Err(map_fault(fault)),
            }
        }
    }

    /// The connected keys, once there is at least one: while none is plugged
    /// in (or none can be opened), look again every [`RESCAN`].
    fn connect(&self, open: &Open) -> Result<Vec<Arc<dyn Key>>, AuthenticatorError> {
        loop {
            let open = Arc::clone(open);
            let keys = self.wait(spawn(move || open()), &[])??;
            if !keys.is_empty() {
                return Ok(keys);
            }
            self.pause(RESCAN)?;
        }
    }

    /// The key to use: the only one, or, when several are connected, the one
    /// the administrator touches (CTAP 2.1 `authenticatorSelection`; a key
    /// without it cannot be chosen). The others are told to stop blinking.
    fn choose(&self, keys: Vec<Arc<dyn Key>>) -> Result<Arc<dyn Key>, AuthenticatorError> {
        if keys.len() == 1 {
            return keys.into_iter().next().ok_or_else(|| failed(FAILURE));
        }
        self.prompt.show(self.ceremony, KeyAsk::ChooseKey);
        let mut pending: Vec<_> = keys
            .into_iter()
            .map(|key| {
                let k = Arc::clone(&key);
                (key, spawn(move || k.select()))
            })
            .collect();
        let mut ended = None;
        loop {
            let mut i = 0;
            while i < pending.len() {
                match pending[i].1.try_recv() {
                    Err(TryRecvError::Empty) => i += 1,
                    Ok(Ok(())) => {
                        let (chosen, _) = pending.swap_remove(i);
                        for (key, call) in pending {
                            release(vec![key], call);
                        }
                        return Ok(chosen);
                    }
                    Ok(Err(fault)) => {
                        let e = map_fault(fault);
                        if matches!(
                            e,
                            AuthenticatorError::Timeout | AuthenticatorError::Cancelled
                        ) {
                            ended = Some(e);
                        }
                        pending.swap_remove(i);
                    }
                    Err(TryRecvError::Disconnected) => {
                        pending.swap_remove(i);
                    }
                }
            }
            if pending.is_empty() {
                return Err(ended.unwrap_or_else(|| failed(CHOOSE_FAILED)));
            }
            if let Err(e) = self.pause(POLL) {
                for (key, call) in pending {
                    release(vec![key], call);
                }
                return Err(e);
            }
        }
    }

    /// The PIN attempts the key says are left (`None` when it does not say).
    fn retries(&self, key: &Arc<dyn Key>) -> Result<Option<u8>, AuthenticatorError> {
        let k = Arc::clone(key);
        let call = spawn(move || k.pin_retries());
        Ok(self.wait(call, std::slice::from_ref(key))?.ok())
    }
}

/// Whether a key that refused its built-in verification with `code` is
/// asked for its PIN instead: the print was not recognised or is blocked,
/// or the key wants a PIN token or will not take the `uv` option.
fn falls_back_to_pin(code: u8) -> bool {
    matches!(
        code,
        status::UV_INVALID
            | status::UV_BLOCKED
            | status::PIN_REQUIRED
            | status::UNSUPPORTED_OPTION
            | status::INVALID_OPTION
    )
}

/// A key's failure, worded generically (never the library's text: it may
/// carry device paths or data).
fn map_fault(fault: Fault) -> AuthenticatorError {
    let Fault::Status(code) = fault else {
        return failed(FAILURE);
    };
    match code {
        status::NO_CREDENTIALS | status::INVALID_CREDENTIAL => AuthenticatorError::NoCredential,
        status::CREDENTIAL_EXCLUDED => failed(EXCLUDED),
        status::KEEPALIVE_CANCEL | status::OPERATION_DENIED => AuthenticatorError::Cancelled,
        status::USER_ACTION_TIMEOUT | status::ACTION_TIMEOUT => AuthenticatorError::Timeout,
        status::PIN_INVALID | status::PIN_AUTH_INVALID | status::UV_INVALID => failed(WRONG_PIN),
        status::PIN_BLOCKED | status::UV_BLOCKED => failed(PIN_BLOCKED),
        status::PIN_AUTH_BLOCKED => failed(PIN_AUTH_BLOCKED),
        status::PIN_NOT_SET => failed(PIN_NOT_SET),
        status::PIN_POLICY_VIOLATION => failed(PIN_RULES),
        status::UNSUPPORTED_ALGORITHM | status::UNSUPPORTED_OPTION | status::INVALID_OPTION => {
            failed(UNSUPPORTED)
        }
        _ => failed(FAILURE),
    }
}

// ── Answers ─────────────────────────────────────────────────────────────

/// Whether `auth` (`authenticatorData`) is for `rp_id`, with user presence
/// and user verification.
fn for_this_site(auth: &[u8], rp_id: &str) -> bool {
    let rp_hash: [u8; 32] = Sha256::digest(rp_id.as_bytes()).into();
    auth.get(..HEAD)
        .is_some_and(|head| head[..FLAGS] == rp_hash && head[FLAGS] & (UP | UV) == UP | UV)
}

/// An assertion as the client takes it: exactly one, for this RP ID, with
/// user presence and verification, by a credential the request allowed. A
/// key may leave the credential out when the allow list named exactly one
/// (CTAP 2.0): that one signed.
fn assertion_from(
    request: &AssertionRequest,
    answers: Vec<Signed>,
) -> Result<AuthenticatorAssertion, AuthenticatorError> {
    let a = match <[Signed; 1]>::try_from(answers) {
        Ok([a]) => a,
        Err(answers) if answers.is_empty() => return Err(failed(MALFORMED)),
        // Several accounts on one key for an empty allow list: CMIS names
        // the account's credentials, so this client never picks one.
        Err(_) => return Err(failed(SEVERAL_ACCOUNTS)),
    };
    let allowed = request.allow_credential_ids.as_slice();
    let credential_id = match (a.credential_id.is_empty(), allowed) {
        (false, _) => a.credential_id,
        (true, [only]) => only.clone(),
        (true, _) => return Err(failed(MALFORMED)),
    };
    if !allowed.is_empty() && !allowed.contains(&credential_id) {
        return Err(failed(UNEXPECTED));
    }
    if !for_this_site(&a.auth_data, &request.rp_id) {
        return Err(failed(WRONG_SITE));
    }
    Ok(AuthenticatorAssertion {
        credential_id,
        authenticator_data: a.auth_data,
        signature: a.signature,
        user_handle: a.user_handle,
    })
}

/// What [`attested`] found in a new credential's `authenticatorData`.
struct Attested {
    /// Where the credential id lies.
    credential_id: Range<usize>,
    /// Its public key's COSE algorithm.
    alg: i32,
}

/// The attested credential data of a new credential's `authenticatorData`
/// (WebAuthn §6.5.1), consuming it exactly: the AT flag, a credential id
/// within the client's bound, a COSE key with exactly one algorithm, and
/// nothing after it but the extensions map the ED flag announces.
fn attested(auth: &[u8]) -> Option<Attested> {
    let flags = *auth.get(FLAGS)?;
    if flags & AT == 0 {
        return None;
    }
    let len = usize::from(u16::from_be_bytes(
        auth.get(CREDENTIAL_ID_LEN)?.try_into().ok()?,
    ));
    if len == 0 || len > MAX_CREDENTIAL_ID_LEN {
        return None;
    }
    let credential_id = CREDENTIAL_ID_LEN.end..CREDENTIAL_ID_LEN.end + len;
    let mut rest = auth.get(credential_id.end..)?;
    let key: ciborium::Value = ciborium::from_reader(&mut rest).ok()?;
    let mut algs = key
        .as_map()?
        .iter()
        .filter(|(label, _)| label.as_integer().map(i128::from) == Some(3))
        .map(|(_, alg)| alg.as_integer().and_then(|a| i32::try_from(a).ok()));
    let alg = algs.next()??;
    if algs.next().is_some() {
        return None;
    }
    if flags & ED != 0 {
        let extensions: ciborium::Value = ciborium::from_reader(&mut rest).ok()?;
        extensions.as_map()?;
    }
    rest.is_empty().then_some(Attested { credential_id, alg })
}

/// A new credential as the client takes it: for this RP ID, with user
/// presence and verification, an algorithm the request asked for, and its
/// attestation reduced to `none` (the key's statement is never kept, the
/// AAGUID naming the key's model is zeroed).
fn attestation_from(
    request: &CreationRequest,
    mut auth_data: Vec<u8>,
) -> Result<AuthenticatorAttestation, AuthenticatorError> {
    if !for_this_site(&auth_data, &request.rp_id) {
        return Err(failed(WRONG_SITE));
    }
    let found = attested(&auth_data).ok_or_else(|| failed(MALFORMED))?;
    if !request.algorithms.contains(&found.alg) {
        return Err(failed(WRONG_ALGORITHM));
    }
    let credential_id = auth_data[found.credential_id].to_vec();
    auth_data[AAGUID].fill(0);
    let text = |s: &str| ciborium::Value::Text(s.to_string());
    let object = ciborium::Value::Map(vec![
        (text("fmt"), text("none")),
        (text("attStmt"), ciborium::Value::Map(Vec::new())),
        (text("authData"), ciborium::Value::Bytes(auth_data)),
    ]);
    let mut attestation_object = Vec::new();
    ciborium::into_writer(&object, &mut attestation_object).map_err(|_| failed(MALFORMED))?;
    Ok(AuthenticatorAttestation {
        credential_id,
        attestation_object,
        transports: vec!["usb".to_string()],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Condvar, Mutex};

    use ferrogate_admin_client::webauthn::{
        attestation_into_proto, client_data_get, creation_request, into_proto, CreationOptions,
        MAX_ALLOW_CREDENTIALS, MAX_EXCLUDE_CREDENTIALS, MAX_NAME_LEN, MAX_USER_HANDLE_LEN,
        TIMEOUT_RANGE,
    };

    const RP: &str = "ferrogate-admin.ferrogate.test";
    const PIN: &str = "4711";

    /// An assertion request as `assertion_request` builds it.
    fn request() -> AssertionRequest {
        let origin = format!("https://{RP}");
        let client_data_json = client_data_get(&[7; 32], &origin);
        AssertionRequest {
            rp_id: RP.into(),
            client_data_hash: Sha256::digest(&client_data_json).into(),
            origin,
            client_data_json,
            allow_credential_ids: vec![vec![1; 32]],
            user_verification_required: true,
            timeout: Duration::from_secs(60),
        }
    }

    fn creation() -> CreationRequest {
        creation_request(&CreationOptions {
            challenge: vec![3; 32],
            rp_id: RP.into(),
            rp_name: "FerroGate".into(),
            user_id: vec![4; 32],
            user_name: "alice".into(),
            display_name: "Alice".into(),
            pub_key_cred_params: vec![-8, -7],
            exclude_credential_ids: vec![vec![1; 32]],
            user_verification: 1,
            attestation: 1,
        })
        .unwrap()
    }

    /// rpIdHash ‖ flags ‖ signCount.
    fn head(rp_id: &str, flags: u8) -> Vec<u8> {
        let mut auth = Sha256::digest(rp_id.as_bytes()).to_vec();
        auth.push(flags);
        auth.extend_from_slice(&7u32.to_be_bytes());
        auth
    }

    fn signed(credential: Option<Vec<u8>>) -> Signed {
        Signed {
            credential_id: credential.unwrap_or_default(),
            auth_data: head(RP, UP | UV),
            signature: vec![9; 70],
            user_handle: Vec::new(),
        }
    }

    fn cbor(value: &ciborium::Value) -> Vec<u8> {
        let mut out = Vec::new();
        ciborium::into_writer(value, &mut out).unwrap();
        out
    }

    fn int(i: i64) -> ciborium::Value {
        ciborium::Value::Integer(i.into())
    }

    /// A COSE EC2 P-256 key with algorithm `alg`.
    fn cose_key(alg: i64) -> Vec<u8> {
        cbor(&ciborium::Value::Map(vec![
            (int(1), int(2)),
            (int(3), int(alg)),
            (int(-1), int(1)),
            (int(-2), ciborium::Value::Bytes(vec![1; 32])),
            (int(-3), ciborium::Value::Bytes(vec![2; 32])),
        ]))
    }

    /// A new credential's `authenticatorData`: AAGUID `0xaa…`, credential
    /// `[2; 32]`, a COSE key with `alg`.
    fn registered(rp_id: &str, flags: u8, alg: i64) -> Vec<u8> {
        let mut auth = head(rp_id, flags | AT);
        auth.extend_from_slice(&[0xaa; 16]);
        auth.extend_from_slice(&32u16.to_be_bytes());
        auth.extend_from_slice(&[2; 32]);
        auth.extend_from_slice(&cose_key(alg));
        auth
    }

    /// What the fake key does with a command.
    #[derive(Clone, Copy)]
    enum Script {
        /// A wrong PIN is refused (2 attempts left); the right one signs.
        Pin,
        /// The built-in method fails with this status; the right PIN signs.
        Fingerprint(u8),
        /// Wait for a touch that never comes, until cancelled.
        NoTouch,
        /// The window cancels while the key works; then it signs anyway.
        AnswerAfterCancel,
        /// Fail at once.
        Fail(Fault),
        /// The library panics.
        Panic,
    }

    /// What the fake key does with `authenticatorSelection`.
    #[derive(Clone, Copy)]
    enum Select {
        /// Touched after this long.
        After(Duration),
        /// Never touched: blink until cancelled.
        Never,
        /// A CTAP 2.0 key: `CTAP1_ERR_INVALID_COMMAND`.
        Unsupported,
    }

    /// What every fake key of a rig saw.
    #[derive(Default)]
    struct Log {
        /// The PIN of every command (`None`: the built-in method).
        pins: Mutex<Vec<Option<String>>>,
        cancels: AtomicUsize,
        opened: AtomicUsize,
    }

    /// A key behind the `Key` seam; its calls block like the library's.
    struct FakeKey {
        script: Script,
        select: Select,
        verification: Verification,
        log: Arc<Log>,
        prompt: Arc<KeyPrompt>,
        /// Set by `cancel`, which wakes a blocked call.
        cancelled: (Mutex<bool>, Condvar),
    }

    impl FakeKey {
        fn new(
            script: Script,
            verification: Verification,
            log: &Arc<Log>,
            prompt: &Arc<KeyPrompt>,
        ) -> Self {
            Self {
                script,
                select: Select::After(Duration::ZERO),
                verification,
                log: Arc::clone(log),
                prompt: Arc::clone(prompt),
                cancelled: (Mutex::new(false), Condvar::new()),
            }
        }

        /// Block until cancelled, then answer as a key does.
        fn block(&self) -> Fault {
            let (flag, woken) = &self.cancelled;
            let mut cancelled = flag.lock().unwrap();
            while !*cancelled {
                cancelled = woken.wait(cancelled).unwrap();
            }
            Fault::Status(status::KEEPALIVE_CANCEL)
        }

        /// Both commands: presence and verification are always asked for;
        /// record the PIN, follow the script.
        fn command<T>(
            &self,
            up: bool,
            uv: Option<bool>,
            pin: Option<&str>,
            answer: impl FnOnce() -> T,
        ) -> Result<T, Fault> {
            assert!(up, "user presence is always required");
            assert_eq!(uv, if pin.is_some() { None } else { Some(true) });
            self.log.pins.lock().unwrap().push(pin.map(str::to_owned));
            match (self.script, pin) {
                (Script::Fail(f), _) => Err(f),
                (Script::Panic, _) => panic!("library bug"),
                (Script::NoTouch, _) => Err(self.block()),
                (Script::AnswerAfterCancel, _) => {
                    self.prompt.cancel();
                    Ok(answer())
                }
                (Script::Fingerprint(code), None) => Err(Fault::Status(code)),
                (Script::Pin, None) => Err(Fault::Status(status::PIN_REQUIRED)),
                (Script::Pin | Script::Fingerprint(_), Some(p)) if p == PIN => Ok(answer()),
                (Script::Pin | Script::Fingerprint(_), Some(_)) => {
                    Err(Fault::Status(status::PIN_INVALID))
                }
            }
        }
    }

    impl Key for FakeKey {
        fn verification(&self) -> Verification {
            self.verification
        }

        fn pin_retries(&self) -> Result<u8, Fault> {
            Ok(2)
        }

        fn select(&self) -> Result<(), Fault> {
            match self.select {
                Select::After(d) => {
                    std::thread::sleep(d);
                    Ok(())
                }
                Select::Never => Err(self.block()),
                Select::Unsupported => Err(Fault::Status(0x01)),
            }
        }

        fn get_assertion(&self, args: &GetAssertionArgs<'_>) -> Result<Vec<Signed>, Fault> {
            assert!(args.extensions.is_none());
            self.command(args.up, args.uv, args.pin, || {
                vec![signed(Some(vec![1; 32]))]
            })
        }

        fn make_credential(&self, args: &MakeCredentialArgs<'_>) -> Result<Vec<u8>, Fault> {
            assert_eq!(args.rk, Some(false));
            self.command(true, args.uv, args.pin, || registered(RP, UP | UV, -7))
        }

        fn cancel(&self) {
            self.log.cancels.fetch_add(1, Ordering::SeqCst);
            let (flag, woken) = &self.cancelled;
            *flag.lock().unwrap() = true;
            woken.notify_all();
        }
    }

    const WITH_PIN: Verification = Verification {
        pin: Some(true),
        built_in: None,
    };
    const WITH_FINGERPRINT: Verification = Verification {
        pin: Some(true),
        built_in: Some(true),
    };

    #[derive(Clone)]
    struct Rig {
        key: Arc<HidKey>,
        prompt: Arc<KeyPrompt>,
        log: Arc<Log>,
    }

    /// A backend over the keys `make` builds afresh on every open.
    fn rig_with(
        make: impl Fn(&Arc<Log>, &Arc<KeyPrompt>) -> Vec<FakeKey> + Send + Sync + 'static,
    ) -> Rig {
        let prompt = KeyPrompt::new();
        let log = Arc::new(Log::default());
        let (l, p) = (Arc::clone(&log), Arc::clone(&prompt));
        let open: Open = Arc::new(move || {
            l.opened.fetch_add(1, Ordering::SeqCst);
            Ok(make(&l, &p)
                .into_iter()
                .map(|k| Arc::new(k) as Arc<dyn Key>)
                .collect())
        });
        Rig {
            key: Arc::new(HidKey::with(Arc::clone(&prompt), open)),
            prompt,
            log,
        }
    }

    fn rig(script: Script, verification: Verification) -> Rig {
        rig_with(move |log, prompt| vec![FakeKey::new(script, verification, log, prompt)])
    }

    fn pin(text: &str) -> Secret {
        let mut s = Secret::new();
        s.push_str(text);
        s
    }

    /// Wait until `done` holds (the backend runs on other threads).
    fn eventually(what: &str, done: impl Fn() -> bool) {
        for _ in 0..1000 {
            if done() {
                return;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        panic!("never: {what}");
    }

    /// Wait until the key asks for `ask`.
    fn until(prompt: &KeyPrompt, ask: KeyAsk) {
        eventually(&format!("asked for {ask:?}"), || {
            prompt.asking() == Some(ask)
        });
    }

    const FIRST_PIN: KeyAsk = KeyAsk::Pin {
        again: false,
        retries: None,
    };

    #[test]
    fn requests_outside_the_bounds_are_refused_before_any_key_is_opened() {
        type EditA = fn(&mut AssertionRequest);
        type EditC = fn(&mut CreationRequest);
        let r = rig(Script::Pin, WITH_PIN);
        r.prompt.arm();
        let assertions: Vec<(&str, EditA)> = vec![
            ("foreign rp", |q| {
                q.rp_id = "accounts.example.com".into();
                q.origin = "https://accounts.example.com".into();
            }),
            ("other origin", |q| q.origin = "https://evil.test".into()),
            ("other client data", |q| q.client_data_json.push(b' ')),
            ("no uv", |q| q.user_verification_required = false),
            ("long allow list", |q| {
                q.allow_credential_ids = vec![vec![1; 4]; MAX_ALLOW_CREDENTIALS + 1];
            }),
            ("empty id", |q| q.allow_credential_ids = vec![Vec::new()]),
            ("long id", |q| {
                q.allow_credential_ids = vec![vec![1; MAX_CREDENTIAL_ID_LEN + 1]];
            }),
            ("long timeout", |q| q.timeout = TIMEOUT_RANGE.1 * 2),
        ];
        for (what, edit) in assertions {
            let mut q = request();
            edit(&mut q);
            assert!(
                matches!(r.key.get_assertion(&q), Err(AuthenticatorError::BadRequest)),
                "{what}"
            );
        }
        let creations: Vec<(&str, EditC)> = vec![
            ("edited rp", |q| {
                q.rp_id = "ferrogate-admin.elsewhere.test".into();
            }),
            ("no uv", |q| q.user_verification_required = false),
            ("long user handle", |q| {
                q.user_id = vec![1; MAX_USER_HANDLE_LEN + 1];
            }),
            ("long name", |q| {
                q.display_name = "x".repeat(MAX_NAME_LEN + 1);
            }),
            ("rs256", |q| q.algorithms = vec![-257]),
            ("long exclude list", |q| {
                q.exclude_credential_ids = vec![vec![1; 4]; MAX_EXCLUDE_CREDENTIALS + 1];
            }),
        ];
        for (what, edit) in creations {
            let mut q = creation();
            edit(&mut q);
            assert!(
                matches!(
                    r.key.make_credential(&q),
                    Err(AuthenticatorError::BadRequest)
                ),
                "{what}"
            );
        }
        assert_eq!(r.log.opened.load(Ordering::SeqCst), 0, "no key was opened");
    }

    #[test]
    fn requests_become_library_arguments_that_always_require_presence_and_verification() {
        let q = request();
        let s = assertion_args(&q, None);
        assert_eq!(s.rpid, RP);
        // The library signs SHA-256 of `challenge`: the request's own hash.
        let signed_hash: [u8; 32] = Sha256::digest(&s.challenge).into();
        assert_eq!(signed_hash, q.client_data_hash);
        assert_eq!(s.credential_ids, vec![vec![1; 32]]);
        assert!(s.up && s.uv == Some(true) && s.pin.is_none() && s.extensions.is_none());
        let s = assertion_args(&q, Some(PIN));
        assert!(s.up && s.uv.is_none() && s.pin == Some(PIN), "a PIN token");

        let c = creation();
        let types = key_types(&c).unwrap();
        let a = creation_args(&c, &types, None);
        assert_eq!(a.rpid, RP);
        let signed_hash: [u8; 32] = Sha256::digest(&a.challenge).into();
        assert_eq!(signed_hash, c.client_data_hash);
        let algs: Vec<i32> = a.key_types.iter().map(|k| *k as i32).collect();
        assert_eq!(algs, vec![-8, -7], "server order");
        assert_eq!(a.exclude_list, vec![vec![1; 32]]);
        let user = a.user_entity.as_ref().unwrap();
        assert_eq!(user.id, vec![4; 32]);
        assert_eq!(
            (user.name.as_str(), user.display_name.as_str()),
            ("alice", "Alice")
        );
        assert_eq!(a.rk, Some(false), "non-resident");
        assert!(a.uv == Some(true) && a.pin.is_none() && a.extensions.is_none());
        let a = creation_args(&c, &types, Some(PIN));
        assert!(a.uv.is_none() && a.pin == Some(PIN));

        let mut rs256 = creation();
        rs256.algorithms = vec![-7, -257];
        assert_eq!(
            key_types(&rs256).err(),
            Some(AuthenticatorError::BadRequest)
        );
    }

    #[test]
    fn ids_too_long_for_the_key_are_dropped_but_the_list_never_empties() {
        let ids = vec![vec![1; 64], vec![2; 300], vec![3; 128]];
        assert_eq!(
            fit_allow_list(&ids, 128),
            Some(vec![vec![1; 64], vec![3; 128]])
        );
        assert_eq!(fit_allow_list(&ids, 0), Some(ids.clone()), "no limit said");
        assert_eq!(fit_allow_list(&[vec![2; 300]], 128), None, "never empty");
        assert_eq!(fit_allow_list(&[], 128), Some(Vec::new()));
        // An exclude list may empty: no id left is one this key made.
        assert_eq!(fitting(&[vec![2; 300]], 128), Vec::<Vec<u8>>::new());
    }

    #[test]
    fn a_pin_typed_in_the_window_reaches_the_key_and_a_wrong_one_is_asked_again() {
        let r = rig(Script::Pin, WITH_PIN);
        r.prompt.arm();
        let key = Arc::clone(&r.key);
        let q = request();
        let asked = q.clone();
        let call = std::thread::spawn(move || key.get_assertion(&asked));
        until(&r.prompt, FIRST_PIN);
        assert!(r.prompt.answer(pin("0000")));
        until(
            &r.prompt,
            KeyAsk::Pin {
                again: true,
                retries: Some(2),
            },
        );
        assert!(r.prompt.answer(pin(PIN)));
        let answer = call.join().unwrap().expect("signed");
        assert_eq!(
            *r.log.pins.lock().unwrap(),
            vec![Some("0000".to_string()), Some(PIN.into())]
        );
        assert_eq!(r.prompt.asking(), None, "nothing left on screen");
        // The client's own checks accept the translated answer.
        let proto = into_proto(&q, answer).expect("for this RP, with UP and UV");
        assert_eq!(proto.credential_id, vec![1; 32]);
        assert_eq!(
            &proto.authenticator_data[..32],
            &Sha256::digest(RP.as_bytes())[..]
        );
    }

    #[test]
    fn a_fingerprint_key_is_used_without_the_pin_and_falls_back_to_it() {
        for code in [
            status::UV_INVALID,
            status::UV_BLOCKED,
            status::PIN_REQUIRED,
            status::UNSUPPORTED_OPTION,
            status::INVALID_OPTION,
        ] {
            let r = rig(Script::Fingerprint(code), WITH_FINGERPRINT);
            r.prompt.arm();
            let key = Arc::clone(&r.key);
            let call = std::thread::spawn(move || key.get_assertion(&request()));
            until(&r.prompt, FIRST_PIN);
            assert!(r.prompt.answer(pin(PIN)));
            call.join().unwrap().expect("signed");
            assert_eq!(
                *r.log.pins.lock().unwrap(),
                vec![None, Some(PIN.to_string())],
                "the reader first, then the PIN ({code:#04x})"
            );
        }
        // Without a PIN on the key there is nothing to fall back to.
        let reader_only = Verification {
            pin: None,
            built_in: Some(true),
        };
        let r = rig(Script::Fingerprint(status::UV_BLOCKED), reader_only);
        r.prompt.arm();
        assert_eq!(
            r.key.get_assertion(&request()).err(),
            Some(failed(PIN_BLOCKED))
        );
        assert_eq!(r.log.pins.lock().unwrap().len(), 1, "no PIN asked");
        // Nor for a failure that is not about verification.
        let r = rig(
            Script::Fingerprint(status::NO_CREDENTIALS),
            WITH_FINGERPRINT,
        );
        r.prompt.arm();
        assert_eq!(
            r.key.get_assertion(&request()).err(),
            Some(AuthenticatorError::NoCredential)
        );
    }

    #[test]
    fn a_key_that_cannot_verify_its_user_is_refused_unused() {
        let no_pin = Verification {
            pin: Some(false),
            built_in: None,
        };
        let reader_not_set_up = Verification {
            pin: None,
            built_in: Some(false),
        };
        for (v, want) in [
            (no_pin, failed(PIN_NOT_SET)),
            (Verification::default(), failed(NO_UV)),
            (reader_not_set_up, failed(NO_UV)),
        ] {
            let r = rig(Script::Pin, v);
            r.prompt.arm();
            assert_eq!(r.key.get_assertion(&request()).err(), Some(want));
            assert!(r.log.pins.lock().unwrap().is_empty(), "no command sent");
        }
    }

    #[test]
    fn a_cancel_while_the_pin_is_asked_sends_nothing_to_the_key() {
        let r = rig(Script::Pin, WITH_PIN);
        r.prompt.arm();
        let key = Arc::clone(&r.key);
        let call = std::thread::spawn(move || key.get_assertion(&request()));
        until(&r.prompt, FIRST_PIN);
        r.prompt.cancel();
        assert!(matches!(
            call.join().unwrap(),
            Err(AuthenticatorError::Cancelled)
        ));
        assert!(
            r.log.pins.lock().unwrap().is_empty(),
            "no PIN reached the key"
        );
        assert_eq!(r.prompt.asking(), None);
    }

    #[test]
    fn a_cancel_while_the_key_waits_for_a_touch_stops_the_key() {
        let r = rig(Script::NoTouch, WITH_FINGERPRINT);
        r.prompt.arm();
        let key = Arc::clone(&r.key);
        let call = std::thread::spawn(move || key.get_assertion(&request()));
        until(&r.prompt, KeyAsk::Touch);
        r.prompt.cancel();
        assert!(matches!(
            call.join().unwrap(),
            Err(AuthenticatorError::Cancelled)
        ));
        eventually("the key was told", || {
            r.log.cancels.load(Ordering::SeqCst) >= 1
        });
        assert_eq!(r.prompt.asking(), None);
    }

    #[test]
    fn an_answer_that_comes_after_the_window_cancelled_is_dropped() {
        let r = rig(Script::AnswerAfterCancel, WITH_FINGERPRINT);
        r.prompt.arm();
        assert_eq!(
            r.key.get_assertion(&request()).err(),
            Some(AuthenticatorError::Cancelled)
        );
    }

    #[test]
    fn without_an_armed_prompt_no_key_is_opened() {
        let r = rig(Script::Pin, WITH_PIN);
        assert!(matches!(
            r.key.get_assertion(&request()),
            Err(AuthenticatorError::Cancelled)
        ));
        r.prompt.arm();
        r.prompt.cancel();
        assert!(matches!(
            r.key.make_credential(&creation()),
            Err(AuthenticatorError::Cancelled)
        ));
        assert_eq!(r.log.opened.load(Ordering::SeqCst), 0);
    }

    /// Run an assertion's ceremony on `r`'s keys with a short deadline.
    fn run_briefly(r: &Rig, deadline: Duration) -> Result<Vec<Signed>, AuthenticatorError> {
        r.prompt.arm();
        let ceremony = r.prompt.begin().unwrap();
        let op: Op<Vec<Signed>> = Arc::new(|key: &dyn Key, pin: Option<&str>| {
            key.get_assertion(&assertion_args(&request(), pin))
        });
        let run = Run {
            prompt: &r.prompt,
            ceremony: &ceremony,
            deadline: Instant::now() + deadline,
        };
        let result = run.ceremony(&r.key.open, &op);
        r.prompt.finish(ceremony);
        result
    }

    #[test]
    fn the_deadline_ends_a_ceremony_nobody_answers() {
        let short = Duration::from_millis(150);
        // Nobody types the PIN.
        let r = rig(Script::Pin, WITH_PIN);
        let started = Instant::now();
        assert_eq!(
            run_briefly(&r, short).err(),
            Some(AuthenticatorError::Timeout)
        );
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!(
            r.prompt.asking(),
            None,
            "the PIN prompt went with the deadline"
        );
        // Nobody touches the key: it is told to stop.
        let r = rig(Script::NoTouch, WITH_FINGERPRINT);
        assert_eq!(
            run_briefly(&r, short).err(),
            Some(AuthenticatorError::Timeout)
        );
        eventually("the key was told", || {
            r.log.cancels.load(Ordering::SeqCst) >= 1
        });
        // No key is ever plugged in.
        let r = rig_with(|_, _| Vec::new());
        assert_eq!(
            run_briefly(&r, Duration::from_millis(600)).err(),
            Some(AuthenticatorError::Timeout)
        );
        assert!(r.log.opened.load(Ordering::SeqCst) >= 2, "looked again");
    }

    #[test]
    fn a_key_plugged_in_late_is_used() {
        let opens = Arc::new(AtomicUsize::new(0));
        let n = Arc::clone(&opens);
        let r = rig_with(move |log, prompt| {
            if n.fetch_add(1, Ordering::SeqCst) < 2 {
                Vec::new()
            } else {
                vec![FakeKey::new(Script::Pin, WITH_PIN, log, prompt)]
            }
        });
        let rr = r.clone();
        let call = std::thread::spawn(move || run_briefly(&rr, Duration::from_secs(10)).err());
        until(&r.prompt, FIRST_PIN);
        assert_eq!(opens.load(Ordering::SeqCst), 3);
        r.prompt.cancel();
        assert_eq!(call.join().unwrap(), Some(AuthenticatorError::Cancelled));
    }

    #[test]
    fn of_several_keys_the_one_touched_is_used_and_the_others_stop() {
        let r = rig_with(|log, prompt| {
            let mut idle = FakeKey::new(Script::Fail(Fault::Other), WITH_PIN, log, prompt);
            idle.select = Select::Never;
            let mut touched = FakeKey::new(Script::Pin, WITH_PIN, log, prompt);
            touched.select = Select::After(Duration::from_millis(100));
            vec![idle, touched]
        });
        r.prompt.arm();
        let key = Arc::clone(&r.key);
        let call = std::thread::spawn(move || key.get_assertion(&request()));
        until(&r.prompt, KeyAsk::ChooseKey);
        until(&r.prompt, FIRST_PIN);
        assert!(r.prompt.answer(pin(PIN)));
        call.join().unwrap().expect("the touched key signed");
        eventually("the other key was told", || {
            r.log.cancels.load(Ordering::SeqCst) >= 1
        });

        // CTAP 2.0 keys cannot be chosen.
        let r = rig_with(|log, prompt| {
            (0..2)
                .map(|_| {
                    let mut k = FakeKey::new(Script::Pin, WITH_PIN, log, prompt);
                    k.select = Select::Unsupported;
                    k
                })
                .collect()
        });
        r.prompt.arm();
        assert_eq!(
            r.key.get_assertion(&request()).err(),
            Some(failed(CHOOSE_FAILED))
        );
    }

    #[test]
    fn a_registration_runs_through_the_same_pin_prompt() {
        let r = rig(Script::Pin, WITH_PIN);
        r.prompt.arm();
        let key = Arc::clone(&r.key);
        let c = creation();
        let asked = c.clone();
        let call = std::thread::spawn(move || key.make_credential(&asked));
        until(&r.prompt, FIRST_PIN);
        assert!(r.prompt.answer(pin(PIN)));
        let made = call.join().unwrap().expect("registered");
        assert_eq!(made.credential_id, vec![2; 32]);
        assert!(attestation_into_proto(&c, made, "Desk key").is_ok());
    }

    #[test]
    fn a_library_failure_ends_the_ceremony_with_its_generic_error() {
        let blocked = Script::Fail(Fault::Status(status::PIN_BLOCKED));
        let r = rig(blocked, WITH_FINGERPRINT);
        r.prompt.arm();
        assert_eq!(
            r.key.get_assertion(&request()).err(),
            Some(failed(PIN_BLOCKED))
        );
        assert_eq!(r.prompt.asking(), None);
        // A panic in the library fails closed.
        let r = rig(Script::Panic, WITH_FINGERPRINT);
        r.prompt.arm();
        assert_eq!(r.key.get_assertion(&request()).err(), Some(failed(FAILURE)));
    }

    #[test]
    fn the_ctap_status_is_read_from_the_library_text_and_nothing_else() {
        // ctap-hid-fido2 3.6.1 (ctaphid.rs): `format!("response_status err =
        // {}", get_status_message(st))`, the message opening with `0xNN`.
        let cases = [
            (
                "response_status err = 0x31 CTAP2_ERR_PIN_INVALID   PIN Invalid.",
                Fault::Status(0x31),
            ),
            (
                "response_status err = 0x2F CTAP2_ERR_USER_ACTION_TIMEOUT   Timeout.",
                Fault::Status(0x2F),
            ),
            ("response_status err = 0x7", Fault::Status(0x07)),
            ("response_status err = 0xFE", Fault::Status(0xFE)),
            ("response_status err = 0x123 x", Fault::Other),
            ("response_status err = 0x", Fault::Other),
            ("response_status err = 0xZZ", Fault::Other),
            ("read err = 0xFE", Fault::Other),
            ("FIDO device not found.", Fault::Other),
            ("pin not set", Fault::Other),
            (" response_status err = 0x31", Fault::Other),
        ];
        for (text, want) in cases {
            assert_eq!(Fault::of(&text), want, "{text}");
        }
    }

    #[test]
    fn key_failures_are_worded_generically() {
        let s = Fault::Status;
        let cases = [
            (s(status::KEEPALIVE_CANCEL), AuthenticatorError::Cancelled),
            (s(status::OPERATION_DENIED), AuthenticatorError::Cancelled),
            (s(status::USER_ACTION_TIMEOUT), AuthenticatorError::Timeout),
            (s(status::ACTION_TIMEOUT), AuthenticatorError::Timeout),
            (s(status::NO_CREDENTIALS), AuthenticatorError::NoCredential),
            (
                s(status::INVALID_CREDENTIAL),
                AuthenticatorError::NoCredential,
            ),
            (s(status::CREDENTIAL_EXCLUDED), failed(EXCLUDED)),
            (s(status::PIN_INVALID), failed(WRONG_PIN)),
            (s(status::PIN_AUTH_INVALID), failed(WRONG_PIN)),
            (s(status::UV_INVALID), failed(WRONG_PIN)),
            (s(status::PIN_BLOCKED), failed(PIN_BLOCKED)),
            (s(status::UV_BLOCKED), failed(PIN_BLOCKED)),
            (s(status::PIN_AUTH_BLOCKED), failed(PIN_AUTH_BLOCKED)),
            (s(status::PIN_NOT_SET), failed(PIN_NOT_SET)),
            (s(status::PIN_POLICY_VIOLATION), failed(PIN_RULES)),
            (s(status::UNSUPPORTED_OPTION), failed(UNSUPPORTED)),
            (s(status::INVALID_OPTION), failed(UNSUPPORTED)),
            (s(status::UNSUPPORTED_ALGORITHM), failed(UNSUPPORTED)),
            (s(0x7F), failed(FAILURE)),
            (Fault::Other, failed(FAILURE)),
        ];
        for (fault, want) in cases {
            assert_eq!(map_fault(fault), want, "{fault:?}");
        }
        // Library text never comes through: it may carry paths or data.
        let shown = map_fault(Fault::of(&"cred 0xdeadbeef /dev/hidraw3")).to_string();
        assert_eq!(shown, format!("security key failure: {FAILURE}"));
    }

    #[test]
    fn an_assertion_is_one_for_this_site_by_an_allowed_credential() {
        let q = request();
        let a = assertion_from(&q, vec![signed(None)]).expect("one credential allowed");
        assert_eq!(a.credential_id, vec![1; 32]);
        let mut two = request();
        two.allow_credential_ids.push(vec![2; 32]);
        assert!(assertion_from(&two, vec![signed(None)]).is_err());
        assert_eq!(
            assertion_from(&q, vec![signed(Some(vec![3; 32]))]).err(),
            Some(failed(UNEXPECTED))
        );
        assert_eq!(
            assertion_from(&q, Vec::new()).err(),
            Some(failed(MALFORMED))
        );
        let mut any = request();
        any.allow_credential_ids.clear();
        let several = vec![signed(Some(vec![1; 32])), signed(Some(vec![2; 32]))];
        assert_eq!(
            assertion_from(&any, several).err(),
            Some(failed(SEVERAL_ACCOUNTS))
        );
        for auth in [
            head("ferrogate-admin.elsewhere.test", UP | UV),
            head(RP, UP),
            head(RP, UV),
            vec![0; 20],
        ] {
            let mut bad = signed(None);
            bad.auth_data = auth;
            assert_eq!(
                assertion_from(&q, vec![bad]).err(),
                Some(failed(WRONG_SITE))
            );
        }
        // An oversized answer is refused by the client's checks.
        let mut big = assertion_from(&q, vec![signed(Some(vec![1; 32]))]).unwrap();
        big.signature = vec![0; 5000];
        assert!(into_proto(&q, big).is_err());
    }

    #[test]
    fn a_new_credential_leaves_with_none_attestation_for_this_site_only() {
        let c = creation();
        let a = attestation_from(&c, registered(RP, UP | UV, -7)).unwrap();
        assert_eq!(a.credential_id, vec![2; 32]);
        assert_eq!(a.transports, vec!["usb".to_string()]);
        let doc: ciborium::Value = ciborium::from_reader(a.attestation_object.as_slice()).unwrap();
        let map = doc.into_map().unwrap();
        let get = |k: &str| {
            map.iter()
                .find(|(key, _)| key.as_text() == Some(k))
                .map(|(_, v)| v.clone())
                .unwrap()
        };
        assert_eq!(get("fmt").as_text(), Some("none"));
        assert_eq!(
            get("attStmt").into_map().unwrap().len(),
            0,
            "statement dropped"
        );
        let auth = get("authData").into_bytes().unwrap();
        assert_eq!(&auth[..32], &Sha256::digest(RP.as_bytes())[..]);
        assert_eq!(&auth[AAGUID], &[0; 16], "AAGUID zeroed");
        let sent = registered(RP, UP | UV, -7);
        assert_eq!(auth[AAGUID.end..], sent[AAGUID.end..], "the rest as signed");
        // The client's checks accept it.
        assert!(attestation_into_proto(&c, a, "Desk key").is_ok());

        // Extensions the ED flag announces are kept.
        let mut with_ext = registered(RP, UP | UV | ED, -8);
        with_ext.extend(cbor(&ciborium::Value::Map(vec![(
            ciborium::Value::Text("credProtect".into()),
            int(2),
        )])));
        assert!(attestation_from(&c, with_ext).is_ok());

        let mut trailing = registered(RP, UP | UV, -7);
        trailing.push(0);
        let mut no_at = registered(RP, UP | UV, -7);
        no_at[FLAGS] &= !AT;
        let mut long_id = registered(RP, UP | UV, -7);
        long_id[CREDENTIAL_ID_LEN].copy_from_slice(&500u16.to_be_bytes());
        let mut two_algs = head(RP, UP | UV | AT);
        two_algs.extend_from_slice(&[0xaa; 16]);
        two_algs.extend_from_slice(&1u16.to_be_bytes());
        two_algs.push(2);
        two_algs.extend(cbor(&ciborium::Value::Map(vec![
            (int(3), int(-7)),
            (int(3), int(-257)),
        ])));
        let other_site = registered("ferrogate-admin.elsewhere.test", UP | UV, -7);
        let refused = [
            ("other rp", other_site, WRONG_SITE),
            ("no uv", registered(RP, UP, -7), WRONG_SITE),
            ("no up", registered(RP, UV, -7), WRONG_SITE),
            ("rs256", registered(RP, UP | UV, -257), WRONG_ALGORITHM),
            ("trailing bytes", trailing, MALFORMED),
            ("no AT flag", no_at, MALFORMED),
            ("id past the end", long_id, MALFORMED),
            (
                "ED, no extensions",
                registered(RP, UP | UV | ED, -7),
                MALFORMED,
            ),
            ("two algorithms", two_algs, MALFORMED),
            ("truncated", head(RP, UP | UV | AT), MALFORMED),
        ];
        for (what, auth, why) in refused {
            assert_eq!(
                attestation_from(&c, auth).err(),
                Some(failed(why)),
                "{what}"
            );
        }
    }
}
