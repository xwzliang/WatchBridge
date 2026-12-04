//! Saved phone and paired Watch renewal through reusable account sessions.
use super::{
    Backend, Clock, Decision, Enrollment, Failure, Trigger, archive,
    journal::FileJournal,
    session_diagnostic::{Observer, StoragePolicy},
};
use crate::{
    manual_wifi::{self, PhoneConnection},
    renewal_report::RenewalReport,
    secure_storage::background_keyring_enabled,
    sideload::{SideloaderGuard, SideloaderMutex},
};
use isideload::{
    auth::apple_account::AppleAccount,
    dev::{
        developer_session::DeveloperSession,
        teams::{DeveloperTeam, TeamsApi},
    },
    sideload::{
        SideloaderBuilder,
        builder::{CertificatePolicy, MaxCertsBehavior},
        bundle::Bundle,
        cert_identity::CertificateReuseError,
        install::install_app,
        sideloader::Sideloader,
    },
};
use rootcause::Report;
use std::{
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tauri::{AppHandle, Manager};
mod saved_session;
use crate::phone_transport::WrongPhone;

struct SystemClock;
impl Clock for SystemClock {
    fn now(&self) -> i64 {
        chrono::Utc::now().timestamp()
    }
}

struct ProductServices {
    app: AppHandle,
    backend: LiveBackend,
}
impl super::product::Services for ProductServices {
    type Engine = LiveBackend;
    fn engine(&mut self) -> &mut Self::Engine {
        &mut self.backend
    }
    async fn selected_team(&mut self, account: &str) -> Result<String, Failure> {
        let state = self.app.state::<SideloaderMutex>();
        let mut signer = SideloaderGuard::take(&state).map_err(|_| Failure::MissingCredentials)?;
        if !signer.get_mut().get_email().eq_ignore_ascii_case(account) {
            return Err(Failure::AccountMismatch);
        }
        let team = tokio::time::timeout(Duration::from_secs(60), signer.get_mut().get_team())
            .await
            .map_err(|_| Failure::Interrupted)?
            .map_err(|error| classify(&error, Failure::AccountSessionFailed))?;
        Ok(team.team_id.clone())
    }
    #[cfg(target_os = "macos")]
    async fn paired_watch(&mut self, phone: &str) -> Result<String, String> {
        let watch = crate::watch_setup::connect_watch_for_renewal(phone, None)
            .await
            .map_err(|error| super::product::foreground_failure(&saved_watch_failure(error), true))?;
        require_watch_developer_mode(watch.status.developer_mode)
            .map_err(|_| "Turn on Developer Mode on the paired Watch")?;
        Ok(watch.watch_id)
    }
    fn authorize_host_first_use(&mut self) -> Result<(), String> {
        self.app
            .state::<super::host::Host>()
            .authorize_first_use(&self.backend.anisette_url)?;
        super::desktop::refresh_tray(&self.app);
        Ok(())
    }
}
pub(crate) async fn manage_product(
    app: AppHandle,
    anisette_url: &str,
    action: super::product::Action,
) -> Result<super::product::ResultView, String> {
    super::management::require_execution()?;
    let directory = app
        .path()
        .app_data_dir()
        .map_err(|_| "App directory unavailable")?;
    let mut backend = LiveBackend::new(directory.clone(), anisette_url)?;
    backend.storage_policy = crate::secure_storage::saved_credentials_policy(&app);
    #[cfg(target_os = "macos")]
    { backend.close_replacement = matches!(&action, super::product::Action::Replace { .. }); }
    super::product::execute(
        &directory,
        &mut ProductServices { app, backend },
        &SystemClock,
        action,
    )
    .await
}

/// Closed gate precedes metadata, credentials, discovery and every side effect.
/// Host calls cannot bypass the build gate through saved preferences.
pub async fn run_live_job(
    app: AppHandle,
    id: &str,
    anisette_url: &str,
) -> Result<Decision, String> {
    super::management::require_execution()?;
    let directory = app
        .path()
        .app_data_dir()
        .map_err(|_| "App directory unavailable")?;
    let mut journal = FileJournal::acquire(&directory, id)?;
    let mut backend = LiveBackend::new(directory, anisette_url)?;
    backend.storage_policy = crate::secure_storage::saved_credentials_policy(&app);
    Box::pin(super::run_enrolled_job(
        &mut backend,
        &mut journal,
        &SystemClock,
        Trigger::Background,
    ))
    .await
}

struct Connection {
    phone_id: String,
    route: DeviceRoute,
}

enum DeviceRoute {
    Phone(PhoneConnection),
    #[cfg(target_os = "macos")]
    Paired(crate::watch_setup::SavedWatchConnection),
}

impl DeviceRoute {
    fn phone(&self) -> &PhoneConnection {
        match self {
            Self::Phone(phone) => phone,
            #[cfg(target_os = "macos")]
            Self::Paired(pair) => &pair.phone,
        }
    }

    fn watch_id(&self) -> Option<&str> {
        match self {
            Self::Phone(_) => None,
            #[cfg(target_os = "macos")]
            Self::Paired(pair) => Some(&pair.watch_id),
        }
    }
}

struct Session {
    signer: Sideloader,
    team: DeveloperTeam,
}
pub struct LiveBackend {
    #[cfg(target_os = "macos")]
    close_replacement: bool,
    directory: PathBuf,
    anisette_url: String,
    job: Option<Enrollment>,
    prepared: Option<Prepared>,
    connection: Option<Connection>,
    session: Option<Session>,
    storage_policy: StoragePolicy,
    session_observer: Option<Observer>,
}

impl LiveBackend {
    fn new(directory: PathBuf, anisette_url: &str) -> Result<Self, String> {
        let anisette_url = crate::account::renewal_anisette_setting(anisette_url)?;
        Ok(Self {
            directory,
            anisette_url,
            #[cfg(target_os = "macos")]
            close_replacement: false,
            job: None,
            prepared: None,
            connection: None,
            session: None,
            storage_policy: StoragePolicy::Allowed,
            session_observer: None,
        })
    }
}

fn phone_failure(problem: manual_wifi::Problem) -> Failure {
    match problem {
        manual_wifi::Problem::WrongDevice => Failure::WrongDevice,
        manual_wifi::Problem::TrustRejected | manual_wifi::Problem::SavedPairingUnavailable => {
            Failure::TrustRequired
        }
        manual_wifi::Problem::DeviceLocked => Failure::DeviceLocked,
        _ => Failure::Offline,
    }
}

#[cfg(target_os = "macos")]
fn saved_watch_failure(error: crate::watch_setup::SavedWatchConnectionError) -> Failure {
    use crate::watch_setup::SavedWatchConnectionError as Error;
    match error {
        Error::Phone(problem) => phone_failure(problem),
        Error::Registry(crate::error::AppError::Misc(code)) if code == "err.watch_locked" => Failure::DeviceLocked,
        Error::Registry(crate::error::AppError::Misc(code)) if code == "err.watch_denied_retry" => Failure::TrustRequired,
        Error::Registry(crate::error::AppError::Misc(code)) if code == "err.watch_multiple" => Failure::WrongDevice,
        Error::Registry(_) => Failure::Offline,
        Error::MissingTrust | Error::Keychain(_) => Failure::TrustRequired,
        Error::Receiver(error) => watch_receiver_failure(&error, Failure::Offline),
    }
}

#[cfg(target_os = "macos")]
fn watch_receiver_failure(error: &Report, fallback: Failure) -> Failure {
    use crate::watch_setup::WatchTrustFailure;
    use isideload::{SideloadError, sideload::watch_install::SavedWatchError};
    let mut match_failure = fallback;
    for cause in error.iter_reports() {
        if let Some(boundary) = cause.downcast_current_context::<SavedWatchError>() {
            match_failure = match boundary {
                SavedWatchError::WrongWatch => Failure::WrongDevice,
                SavedWatchError::TrustRequired => Failure::TrustRequired,
                SavedWatchError::DeveloperMode => Failure::WatchDeveloperMode,
            };
        }
        if match_failure == Failure::TrustRequired || match_failure == Failure::Offline {
            let trust_failure = if let Some(SideloadError::IdeviceError(native)) = cause.downcast_current_context() {
                WatchTrustFailure::from_device(native)
            } else if let Some(io) = cause.downcast_current_context::<std::io::Error>() {
                WatchTrustFailure::from_io(io)
            } else {
                continue;
            };
            match trust_failure {
                WatchTrustFailure::Locked => return Failure::DeviceLocked,
                WatchTrustFailure::Unavailable => match_failure = Failure::Offline,
                WatchTrustFailure::Rejected => match_failure = Failure::TrustRequired,
                WatchTrustFailure::Verification => {}
            }
        }
    }
    match_failure
}

#[cfg(target_os = "macos")]
fn require_watch_developer_mode(enabled: bool) -> Result<(), Failure> {
    if enabled { Ok(()) } else { Err(Failure::WatchDeveloperMode) }
}

impl LiveBackend {
    async fn connect_device(&mut self, phone: &str, watch: Option<&str>) -> Result<(), Failure> {
        self.connection = None;
        let route = match watch {
            #[cfg(target_os = "macos")]
            Some(expected_watch) => {
                let paired = crate::watch_setup::connect_watch_for_renewal(phone, Some(expected_watch))
                    .await
                    .map_err(saved_watch_failure)?;
                require_watch_developer_mode(paired.status.developer_mode)?;
                DeviceRoute::Paired(paired)
            }
            #[cfg(not(target_os = "macos"))]
            Some(_) => return Err(Failure::WatchNotSupported),
            None => DeviceRoute::Phone(
                manual_wifi::connect_saved_phone(phone, &mut Default::default())
                    .await
                    .map_err(phone_failure)?,
            ),
        };
        self.connection = Some(Connection { phone_id: phone.into(), route });
        Ok(())
    }
}

// An upstream IPA extraction name is derived from the source file name. Give
// each run an exclusively owned, unique name; cleanup covers signing failures.
struct Prepared {
    directory: PathBuf,
    ipa: PathBuf,
    extracted: PathBuf,
}
static SEQUENCE: AtomicU64 = AtomicU64::new(0);
impl Prepared {
    fn create(
        archive: &archive::ArchiveIdentity,
        retained_directory: &Path,
    ) -> Result<Self, Failure> {
        let source = archive.verify(retained_directory)?;
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Failure::ArchiveMissing)?
            .as_nanos();
        let name = format!(
            "iloader-renewal-{}-{nonce}-{}",
            std::process::id(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed)
        );
        let directory = std::env::temp_dir().join(&name);
        let extracted = std::env::temp_dir().join(format!("{name}.ipa_extracted"));
        if extracted.exists() {
            return Err(Failure::ArchiveChanged);
        }
        std::fs::create_dir(&directory).map_err(|_| Failure::ArchiveMissing)?;
        let prepared = Self {
            ipa: directory.join(format!("{name}.ipa")),
            directory,
            extracted,
        };
        std::fs::copy(source, &prepared.ipa).map_err(|_| Failure::ArchiveMissing)?;
        if archive::inspect(&prepared.ipa)? != *archive {
            return Err(Failure::ArchiveChanged);
        }
        Ok(prepared)
    }
}
impl Drop for Prepared {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.extracted);
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

pub struct Signed {
    _prepared: Prepared,
    path: PathBuf,
    phone_expiry: Option<i64>,
    #[cfg(target_os = "macos")]
    watch_expiry: Option<i64>,
}

fn require_archive_enrollment(job: &Enrollment) -> Result<(), Failure> {
    if job.archive.has_watch != job.watch_id.is_some() {
        return Err(Failure::WrongDevice);
    }
    Ok(())
}

fn require_session_identity(
    account: &str,
    team: &str,
    observed_account: &str,
    observed_team: &str,
) -> Result<(), Failure> {
    if account.is_empty()
        || team.is_empty()
        || !account.eq_ignore_ascii_case(observed_account)
        || team != observed_team
    {
        return Err(Failure::AccountMismatch);
    }
    Ok(())
}

fn classify(error: &Report, fallback: Failure) -> Failure {
    let mut classified = fallback;
    for node in error.iter_reports() {
        if node
            .downcast_current_context::<CertificateReuseError>()
            .is_some()
        {
            classified = Failure::CertificateActionRequired;
        }
        if node
            .downcast_current_context::<reqwest::Error>()
            .is_some_and(|e| e.status() == Some(reqwest::StatusCode::TOO_MANY_REQUESTS))
        {
            return Failure::RateLimited;
        }
        let mut source = node.current_context_error_source();
        while let Some(error) = source {
            if error.downcast_ref::<WrongPhone>().is_some()
                || error
                    .downcast_ref::<std::io::Error>()
                    .and_then(std::io::Error::get_ref)
                    .is_some_and(|inner| inner.is::<WrongPhone>())
            {
                return Failure::WrongDevice;
            }
            if error
                .downcast_ref::<reqwest::Error>()
                .is_some_and(|e| e.status() == Some(reqwest::StatusCode::TOO_MANY_REQUESTS))
            {
                return Failure::RateLimited;
            }
            source = error.source();
        }
    }
    classified
}

pub(crate) fn validate_profile(
    profile: &plist::Dictionary,
    bundle_id: &str,
    team: &str,
    device: &str,
    now: i64,
) -> Result<(), Failure> {
    let contains = |key: &str, expected: &str| {
        profile
            .get(key)
            .and_then(plist::Value::as_array)
            .is_some_and(|values| {
                values
                    .iter()
                    .any(|value| value.as_string() == Some(expected))
            })
    };
    let entitlements = profile
        .get("Entitlements")
        .and_then(plist::Value::as_dictionary)
        .ok_or(Failure::Signing)?;
    let app_id = entitlements
        .get("application-identifier")
        .and_then(plist::Value::as_string)
        .ok_or(Failure::Signing)?;
    let prefix_matches = profile
        .get("ApplicationIdentifierPrefix")
        .and_then(plist::Value::as_array)
        .is_some_and(|values| {
            values
                .iter()
                .filter_map(plist::Value::as_string)
                .any(|prefix| app_id == format!("{prefix}.{bundle_id}"))
        });
    let expiry: SystemTime = profile
        .get("ExpirationDate")
        .and_then(plist::Value::as_date)
        .ok_or(Failure::Signing)?
        .into();
    let expiry = i64::try_from(
        expiry
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Failure::Signing)?
            .as_secs(),
    )
    .map_err(|_| Failure::Signing)?;
    if !contains("TeamIdentifier", team)
        || !contains("ProvisionedDevices", device)
        || !prefix_matches
        || expiry <= now
        || entitlements
            .get("com.apple.developer.team-identifier")
            .and_then(plist::Value::as_string)
            != Some(team)
    {
        return Err(Failure::Signing);
    }
    Ok(())
}

pub(crate) fn validate_signed_bundle(
    bundle: &Bundle,
    original: &archive::ArchiveIdentity,
    team_id: &str,
    phone_id: &str,
    watch_id: Option<&str>,
    now: i64,
) -> Result<(), Failure> {
    let (main_path, main_id) = original
        .bundles
        .iter()
        .find(|(path, _)| path.split('/').count() == 3)
        .ok_or(Failure::ArchiveChanged)?;
    let main_root = main_path
        .strip_suffix("Info.plist")
        .ok_or(Failure::ArchiveChanged)?;
    let observed = bundle.collect_app_id_bundles();
    if observed.len() != original.bundles.len() {
        return Err(Failure::ArchiveChanged);
    }
    for (path, original_id) in &original.bundles {
        let relative = path
            .strip_prefix(main_root)
            .and_then(|path| path.strip_suffix("Info.plist"))
            .ok_or(Failure::ArchiveChanged)?;
        let expected_path = bundle.bundle_dir.join(relative);
        let signed = observed
            .iter()
            .find(|item| item.bundle_dir == expected_path)
            .ok_or(Failure::ArchiveChanged)?;
        let suffix = original_id
            .strip_prefix(main_id)
            .filter(|suffix| suffix.is_empty() || suffix.starts_with('.'))
            .ok_or(Failure::ArchiveChanged)?;
        let expected_id = format!("{main_id}.{team_id}{suffix}");
        if signed.bundle_identifier() != Some(expected_id.as_str()) {
            return Err(Failure::ArchiveChanged);
        }
        let device = if path.split('/').any(|part| part == "Watch") {
            watch_id.ok_or(Failure::WrongDevice)?
        } else {
            phone_id
        };
        let bytes = std::fs::read(signed.bundle_dir.join("embedded.mobileprovision"))
            .map_err(|_| Failure::Signing)?;
        let profile =
            apple_codesign::ProvisioningProfile::parse(&bytes).map_err(|_| Failure::Signing)?;
        validate_profile(profile.plist(), &expected_id, team_id, device, now)?;
    }
    Ok(())
}

impl Backend for LiveBackend {
    type Signed = Signed;
    fn observe_session(&mut self, mut observer: Observer) {
        let mut previous = self.session_observer.take();
        self.session_observer = Some(Box::new(move |report| {
            observer(report.clone())?;
            if let Some(previous) = &mut previous {
                previous(report)?;
            }
            Ok(())
        }));
    }

    async fn prepare(&mut self, job: &Enrollment) -> Result<(), Failure> {
        self.connection = None;
        self.prepared = None;
        super::management::require_supported_job(job)?;
        require_archive_enrollment(job)?;
        self.prepared = Some(Prepared::create(
            &job.archive,
            &self.directory.join("renewal"),
        )?);
        self.job = Some(job.clone());
        Ok(())
    }

    async fn discover(&mut self, phone: &str, watch: Option<&str>) -> Result<(), Failure> {
        let job = self.job.as_ref().ok_or(Failure::ArchiveMissing)?;
        super::management::require_supported_job(job)?;
        require_archive_enrollment(job)?;
        if job.phone_id != phone || job.watch_id.as_deref() != watch {
            return Err(Failure::WrongDevice);
        }
        self.connect_device(phone, watch).await
    }

    async fn session(&mut self, account: &str) -> Result<(), Failure> {
        let job = self.job.as_ref().ok_or(Failure::AccountMismatch)?;
        if let Some(session) = &mut self.session {
            return require_session_identity(
                &job.account,
                &job.team_id,
                session.signer.get_email(),
                &session.team.team_id,
            );
        }
        if !account.eq_ignore_ascii_case(&job.account) {
            return Err(Failure::AccountMismatch);
        }
        self.session = Some(
            saved_session::recover_native(
                &job.account,
                &job.team_id,
                &self.anisette_url,
                if background_keyring_enabled() {
                    self.storage_policy
                } else {
                    StoragePolicy::Disabled
                },
                &mut self.session_observer,
            )
            .await?,
        );
        Ok(())
    }

    async fn sign(&mut self, job: &Enrollment) -> Result<Signed, Failure> {
        let connection = self.connection.as_ref().ok_or(Failure::Offline)?;
        if connection.phone_id != job.phone_id
            || connection.route.watch_id() != job.watch_id.as_deref() {

            return Err(Failure::WrongDevice);
        }
        let session = self.session.as_mut().ok_or(Failure::MissingCredentials)?;
        require_session_identity(
            &job.account,
            &job.team_id,
            session.signer.get_email(),
            &session.team.team_id,
        )?;
        let prepared = self.prepared.take().ok_or(Failure::ArchiveMissing)?;
        if archive::inspect(&prepared.ipa)? != job.archive {
            return Err(Failure::ArchiveChanged);
        }
        let (path, _) = Box::pin(session.signer.sign_app(
            prepared.ipa.clone(),
            Some(session.team.clone()),
            false,
            None::<fn(f32) -> std::future::Ready<()>>,
        ))
        .await
        .map_err(|error| classify(&error, Failure::Signing))?;
        let bundle =
            Bundle::new(path.clone()).map_err(|error| classify(&error, Failure::Signing))?;
        validate_signed_bundle(
            &bundle, &job.archive, &job.team_id, &job.phone_id,
            job.watch_id.as_deref(), chrono::Utc::now().timestamp(),
        )?;
        if bundle.watch_apps().is_empty() == job.archive.has_watch {
            return Err(Failure::ArchiveChanged);
        }
        let mut report = RenewalReport::default();
        report.record_profiles(&bundle);
        Ok(Signed {
            _prepared: prepared,
            path,
            phone_expiry: report.iphone_profile_expiry,
            #[cfg(target_os = "macos")]
            watch_expiry: report.watch_profile_expiry,
        })
    }

    async fn install_iphone(&mut self, signed: &Signed) -> Result<Option<i64>, Failure> {
        let connection = self.connection.as_ref().ok_or(Failure::Offline)?;
        #[cfg(target_os = "macos")]
        if let DeviceRoute::Paired(watch) = &connection.route {
            let checked = isideload::sideload::watch_install::check_saved_watch(
                &watch.phone.provider, &watch.watch_id, &watch.pairing,
            ).await.map_err(|error| watch_receiver_failure(&error, Failure::Installation))?;
            require_watch_developer_mode(checked.developer_mode)?;
        }
        #[cfg(target_os = "macos")]
        if self.close_replacement {
            if let (Some(job), Ok(bundle)) = (&self.job, Bundle::new(signed.path.clone())) {
                super::target_process::close_running(&job.phone_id, &bundle);
            }
        }
        tokio::time::timeout(
            Duration::from_secs(300),
            Box::pin(install_app(
                &connection.route.phone().provider,
                &signed.path,
                |_| {},
            )),
        )
        .await
        .map_err(|_| Failure::Interrupted)?
        .map_err(|error| classify(&error, Failure::Installation))?;
        Ok(signed.phone_expiry)
    }
    #[cfg(target_os = "macos")]
    async fn install_watch(&mut self, signed: &Signed) -> Result<Option<i64>, Failure> {
        let connection = self.connection.as_ref().ok_or(Failure::Offline)?;
        let DeviceRoute::Paired(watch) = &connection.route else {
            return Err(Failure::WrongDevice);
        };
        let bundle = Bundle::new(signed.path.clone())
            .map_err(|error| classify(&error, Failure::ArchiveChanged))?;
        if self.close_replacement {
            for app in bundle.watch_apps() {
                super::target_process::close_running(&watch.watch_id, app);
            }
        }
        isideload::sideload::watch_install::install_saved_watch_apps(
            &watch.phone.provider, &watch.watch_id, &watch.pairing, bundle.watch_apps(), &|_| {},
        ).await.map_err(|error| watch_receiver_failure(&error, Failure::Installation))?;
        Ok(signed.watch_expiry)
    }

    #[cfg(not(target_os = "macos"))]
    async fn install_watch(&mut self, _: &Signed) -> Result<Option<i64>, Failure> {
        Err(Failure::WatchNotSupported)
    }
}

#[cfg(test)]
mod tests;
