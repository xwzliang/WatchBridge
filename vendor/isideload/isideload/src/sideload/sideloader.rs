use crate::{
    dev::{
        app_groups::AppGroupsApi,
        app_ids::{AppIdsApi, Profile},
        developer_session::DeveloperSession,
        device_type::DeveloperDeviceType,
        devices::DevicesApi,
        teams::{DeveloperTeam, TeamsApi},
    },
    sideload::{
        TeamSelection,
        application::{Application, SpecialApp},
        builder::{CertificatePolicy, MaxCertsBehavior},
        bundle::{Bundle, verify_required_watch_entitlement},
        cert_identity::CertificateIdentity,
        sign,
    },
    util::{device::IdeviceInfo, storage::SideloadingStorage},
};

use std::path::PathBuf;

use apple_codesign::ProvisioningProfile;
use idevice::{
    IdeviceService, provider::IdeviceProvider, services::companion_proxy::CompanionProxy,
};
use plist::Dictionary;
use rootcause::{option_ext::OptionExt, prelude::*};
use tracing::{info, warn};

/// A verified Watch pairing record selected for a repeat install.
pub struct SavedWatchInstall<'a> {
    pub iphone_id: &'a str,
    pub watch_id: &'a str,
    pub pairing: &'a idevice::pairing_file::PairingFile,
}

/// Milestones in the signed installation flow. They carry local evidence only.
pub enum InstallEvidence<'a> {
    Signing,
    Signed(&'a Bundle),
    InstallingPhone,
    PhoneInstalled,
    InstallingWatch,
    WatchInstalled,
}

pub struct Sideloader {
    team_selection: TeamSelection,
    storage: Box<dyn SideloadingStorage>,
    dev_session: DeveloperSession,
    machine_name: String,
    apple_email: String,
    max_certs_behavior: MaxCertsBehavior,
    certificate_policy: CertificatePolicy,
    //extensions_behavior: ExtensionsBehavior,
    delete_app_after_install: bool,
    team: Option<DeveloperTeam>,
}

impl Sideloader {
    /// Construct a new `Sideloader` instance with the provided configuration
    ///
    /// See [`crate::sideload::SideloaderBuilder`] for more details and a more convenient way to construct a `Sideloader`.
    pub fn new(
        dev_session: DeveloperSession,
        apple_email: String,
        team_selection: TeamSelection,
        max_certs_behavior: MaxCertsBehavior,
        machine_name: String,
        storage: Box<dyn SideloadingStorage>,
        //extensions_behavior: ExtensionsBehavior,
        delete_app_after_install: bool,
    ) -> Self {
        Sideloader {
            team_selection,
            storage,
            dev_session,
            machine_name,
            apple_email,
            max_certs_behavior,
            certificate_policy: CertificatePolicy::default(),
            //extensions_behavior,
            delete_app_after_install,
            team: None,
        }
    }

    pub fn with_certificate_policy(mut self, policy: CertificatePolicy) -> Self {
        self.certificate_policy = policy;
        self
    }

    pub fn replace_storage(&mut self, storage: Box<dyn SideloadingStorage>) -> Box<dyn SideloadingStorage> {
        std::mem::replace(&mut self.storage, storage)
    }

    /// Sign the app at the provided path and return the path to the signed app bundle (in a temp dir). To sign and install, see [`Self::install_app`].
    pub async fn sign_app<F, Fut>(
        &mut self,
        app_path: PathBuf,
        team: Option<DeveloperTeam>,
        // this will be replaced with proper entitlement handling later
        increased_memory_limit: bool,
        progress_callback: Option<F>,
    ) -> Result<(PathBuf, Option<SpecialApp>), Report>
    where
        F: Fn(f32) -> Fut,
        Fut: Future<Output = ()>,
    {
        let team = match team {
            Some(t) => t,
            None => self.get_team().await?,
        };
        let cert_identity = CertificateIdentity::retrieve_with_policy(
            &self.machine_name,
            &self.apple_email,
            &mut self.dev_session,
            &team,
            self.storage.as_ref(),
            &self.max_certs_behavior,
            self.certificate_policy,
        )
        .await
        .context("Failed to retrieve certificate identity")?;

        if let Some(callback) = &progress_callback {
            callback(0.1).await;
        }

        let mut app = Application::new(app_path)?;
        let special = app.get_special_app();

        let main_bundle_id = app.main_bundle_id()?;
        let main_app_name = app.main_app_name()?;
        let main_app_id_str = format!("{}.{}", main_bundle_id, team.team_id);
        app.update_bundle_id(&main_bundle_id, &main_app_id_str)?;
        let watch_bundle_ids = app.watch_bundle_ids();

        let mut app_ids = app
            .register_app_ids(
                /*&self.extensions_behavior, */ &mut self.dev_session,
                &team,
            )
            .await?;
        let main_app_id = match app_ids
            .iter()
            .find(|app_id| app_id.identifier == main_app_id_str)
        {
            Some(id) => id,
            None => {
                bail!(
                    "Main app ID {} not found in registered app IDs",
                    main_app_id_str
                );
            }
        }
        .clone();

        let group_identifier = format!(
            "group.{}",
            if Some(SpecialApp::SideStoreLc) == special {
                format!("com.SideStore.SideStore.{}", team.team_id)
            } else {
                main_app_id_str.clone()
            }
        );

        let app_group = self
            .dev_session
            .ensure_app_group(&team, &main_app_name, &group_identifier, None)
            .await?;

        for app_id in app_ids.iter_mut() {
            let is_watch = watch_bundle_ids.contains(&app_id.identifier);
            let device_type = if is_watch {
                Some(DeveloperDeviceType::Watchos)
            } else {
                None
            };

            // Watch App IDs used to be skipped here, so their provisioning profiles
            // never carried an application-groups entitlement even when the Watch app
            // needed one. Apply it with the watchOS platform marker, but tolerate a
            // rejection: Watch apps that do not use App Groups must keep installing.
            let applied = async {
                app_id
                    .ensure_group_feature(&mut self.dev_session, &team, device_type.clone())
                    .await?;
                self.dev_session
                    .assign_app_group(&team, &app_group, app_id, device_type.clone())
                    .await?;
                Ok::<(), Report>(())
            }
            .await;

            match applied {
                Ok(()) => {}
                Err(_) if is_watch => {
                    // The error report can carry the attached App ID plist, so only the
                    // outcome is logged; the profile dump below shows what was granted.
                    warn!(
                        "Watch App ID {} did not accept the application group; its profile will not grant it",
                        app_id.identifier
                    );
                }
                Err(error) => return Err(error),
            }

            if !is_watch && increased_memory_limit {
                self.dev_session
                    .add_increased_memory_limit(&team, app_id)
                    .await?;
            }
        }

        if let Some(callback) = &progress_callback {
            callback(0.15).await;
        }

        info!("App IDs configured");

        app.apply_special_app_behavior(&special, &group_identifier, &cert_identity)
            .await
            .context("Failed to modify app bundle")?;

        let main_provisioning_profile = self
            .dev_session
            .download_team_provisioning_profile(&team, &main_app_id, None)
            .await?;

        let mut provisioning_profiles: Vec<(String, Profile, Dictionary)> = Vec::new();

        for id in app_ids
            .into_iter()
            .filter(|id| id.identifier != main_app_id.identifier)
        {
            let bundle_id = id.identifier.clone();

            let profile_device_type = if watch_bundle_ids.contains(&bundle_id) {
                Some(DeveloperDeviceType::Watchos)
            } else {
                None
            };

            let profile = self
                .dev_session
                .download_team_provisioning_profile(&team, &id, profile_device_type)
                .await
                .context(format!(
                    "Failed to download provisioning profile for {}",
                    bundle_id
                ))?;

            let parsed_profile = ProvisioningProfile::parse(profile.encoded_profile.as_ref())?;
            let entitlements = parsed_profile.entitlements().clone();
            if let Some(watch) = app.bundle.watch_apps().iter()
                .find(|watch| watch.bundle_identifier() == Some(bundle_id.as_str()))
            {
                verify_required_watch_entitlement(&watch.app_info, &entitlements)?;
            }

            provisioning_profiles.push((bundle_id, profile, entitlements));
        }

        // Record what each profile actually grants; this is what the signature will
        // carry, and it is the only place the two can drift apart.
        for (bundle_id, _, entitlements) in &provisioning_profiles {
            let groups = entitlements
                .get("com.apple.security.application-groups")
                .and_then(|value| value.as_array())
                .map(|values| {
                    values
                        .iter()
                        .filter_map(|value| value.as_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .unwrap_or_default();
            info!(
                "Profile {} application-groups: {}",
                bundle_id,
                if groups.is_empty() {
                    "(none)"
                } else {
                    groups.as_str()
                }
            );
        }

        if let Some(callback) = &progress_callback {
            callback(0.2).await;
        }

        info!("Acquired provisioning profile");

        app.bundle.write_info_recursive()?;

        if let Some(callback) = &progress_callback {
            callback(0.3).await;
        }

        sign::sign(
            &mut app,
            &cert_identity,
            &main_provisioning_profile,
            &provisioning_profiles,
            &special,
            &team,
            progress_callback,
        )
        .await
        .context("Failed to sign app")?;

        info!("App signed!");

        Ok((app.bundle.bundle_dir.clone(), special))
    }

    #[cfg(feature = "install")]
    /// Sign and install an app to a device.
    /// This is more intended to be a helper function for simple use cases, for more complex scenarios you should call `sign_app` and `install_app` separately.
    pub async fn install_app<F, Fut>(
        &mut self,
        device_provider: &impl IdeviceProvider,
        app_path: PathBuf,
        // this is gross but will be replaced with proper entitlement handling later
        increased_memory_limit: bool,
        progress_callback: Option<F>,
    ) -> Result<Option<SpecialApp>, Report>
    where
        F: Fn(f32) -> Fut,
        Fut: Future<Output = ()>,
    {
        self.install_app_observed(
            device_provider,
            app_path,
            increased_memory_limit,
            progress_callback,
            &|_| {},
        )
        .await
    }

    pub async fn install_app_observed<F, Fut>(
        &mut self,
        device_provider: &impl IdeviceProvider,
        app_path: PathBuf,
        // this is gross but will be replaced with proper entitlement handling later
        increased_memory_limit: bool,
        progress_callback: Option<F>,
        observer: &crate::sideload::progress::ProgressObserver<'_>,
    ) -> Result<Option<SpecialApp>, Report>
    where
        F: Fn(f32) -> Fut,
        Fut: Future<Output = ()>,
    {
        self.install_app_recorded(
            device_provider,
            app_path,
            increased_memory_limit,
            progress_callback,
            observer,
            &mut |_| {},
        )
        .await
    }

    /// Report signing and each device's result while the signed bundle is still local.
    pub async fn install_app_recorded<F, Fut>(
        &mut self,
        device_provider: &impl IdeviceProvider,
        app_path: PathBuf,
        increased_memory_limit: bool,
        progress_callback: Option<F>,
        observer: &crate::sideload::progress::ProgressObserver<'_>,
        evidence: &mut (impl FnMut(InstallEvidence<'_>) + Send),
    ) -> Result<Option<SpecialApp>, Report>
    where
        F: Fn(f32) -> Fut,
        Fut: Future<Output = ()>,
    {
        self.install_app_recorded_with_saved_watch(
            device_provider,
            app_path,
            None,
            increased_memory_limit,
            progress_callback,
            observer,
            evidence,
        ).await
    }

    /// Install using previously saved Watch trust when supplied.
    pub async fn install_app_recorded_with_saved_watch<F, Fut>(
        &mut self,
        device_provider: &impl IdeviceProvider,
        app_path: PathBuf,
        saved_watch: Option<SavedWatchInstall<'_>>,
        increased_memory_limit: bool,
        progress_callback: Option<F>,
        observer: &crate::sideload::progress::ProgressObserver<'_>,
        evidence: &mut (impl FnMut(InstallEvidence<'_>) + Send),
    ) -> Result<Option<SpecialApp>, Report>
    where
        F: Fn(f32) -> Fut,
        Fut: Future<Output = ()>,
    {
        use crate::sideload::progress::{InstallProgress, InstallStage};
        use crate::sideload::watch_install::{SavedWatchError, check_saved_watch, install_saved_watch_apps};
        observer(InstallProgress::stage(InstallStage::Preparing));
        let device_info = IdeviceInfo::from_device(device_provider).await?;
        let verified_watch = if let Some(saved) = &saved_watch {
            if device_info.udid != saved.iphone_id {
                bail!("Connected iPhone does not match the saved Watch pairing");
            }
            let status = check_saved_watch(device_provider, saved.watch_id, saved.pairing).await?;
            if !status.developer_mode {
                bail!(SavedWatchError::DeveloperMode);
            }
            Some((saved.watch_id, status.name))
        } else {
            None
        };

        let team = self.get_team().await?;
        self.dev_session
            .ensure_device_registered(&team, &device_info.name, &device_info.udid, None)
            .await?;

        if let Some((watch_id, watch_name)) = verified_watch {
            self.dev_session
                .ensure_device_registered(&team, &watch_name, watch_id, Some(DeveloperDeviceType::Watchos))
                .await
                .context("Failed to register the saved Apple Watch")?;
        } else {
            let mut provisioning_companion_proxy = CompanionProxy::connect(device_provider)
                .await
                .context("Failed to connect to Apple Watch companion proxy")?;

            let paired_watches = provisioning_companion_proxy
                .get_device_registry()
                .await
                .context("Failed to list paired Apple Watch devices")?;

            for watch_udid in paired_watches {
                let watch_name = provisioning_companion_proxy
                    .get_value(&watch_udid, "DeviceName")
                    .await
                    .ok()
                    .and_then(|value| value.as_string().map(str::to_string))
                    .unwrap_or_else(|| "Apple Watch".to_string());

                self.dev_session
                    .ensure_device_registered(
                        &team,
                        &watch_name,
                        &watch_udid,
                        Some(DeveloperDeviceType::Watchos),
                    )
                    .await
                    .context("Failed to register paired Apple Watch as a development device")?;
            }
        }

        evidence(InstallEvidence::Signing);
        observer(InstallProgress::stage(InstallStage::Signing));
        let (signed_app_path, special_app) = self
            .sign_app(
                app_path,
                Some(team),
                increased_memory_limit,
                progress_callback,
            )
            .await?;

        let install: Result<(), Report> = async {
            let signed_bundle = Bundle::new(signed_app_path.clone())?;
            evidence(InstallEvidence::Signed(&signed_bundle));
            if let Some(saved) = &saved_watch {
                let status = check_saved_watch(device_provider, saved.watch_id, saved.pairing).await?;
                if !status.developer_mode {
                    bail!(SavedWatchError::DeveloperMode);
                }
            }
            evidence(InstallEvidence::InstallingPhone);
            observer(InstallProgress::stage(InstallStage::PhoneInstall));
            info!("Transferring App...");

            let last_logged_progress = std::sync::Arc::new(std::sync::Mutex::new(0));
            crate::sideload::install::install_app(device_provider, &signed_app_path, |progress| {
                observer(InstallProgress::percent(
                    InstallStage::PhoneInstall,
                    progress,
                ));
                let mut last_progress = last_logged_progress.lock().unwrap();
                if progress >= *last_progress + 10 {
                    *last_progress = progress;
                    info!("Installing: {}%", progress);
                }
            })
            .await
            .context("Failed to install app on device")?;

            evidence(InstallEvidence::PhoneInstalled);
            let watch_apps = signed_bundle.watch_apps();

            if !watch_apps.is_empty() {
                evidence(InstallEvidence::InstallingWatch);
                info!("Installing Apple Watch companion app...");
                if let Some(saved) = &saved_watch {
                    install_saved_watch_apps(
                        device_provider, saved.watch_id, saved.pairing, watch_apps, observer,
                    ).await?;
                } else {
                    crate::sideload::watch_install::install_watch_apps_observed(
                        device_provider,
                        watch_apps,
                        &self.machine_name,
                        |progress| {
                            info!("Installing Apple Watch app: {}%", progress);
                        },
                        observer,
                    )
                    .await
                    .context("Failed to install Apple Watch companion app")?;
                }
                evidence(InstallEvidence::WatchInstalled);
            }
            Ok(())
        }
        .await;

        if self.delete_app_after_install
            && let Err(e) = isideload_vfs::fs::remove_dir_all(signed_app_path)
        {
            tracing::warn!("Failed to remove temporary signed app file: {}", e);
        }

        install.map(|()| special_app)
    }

    /// Get the developer team according to the configured team selection behavior.
    pub async fn get_team(&mut self) -> Result<DeveloperTeam, Report> {
        if let Some(team) = &self.team {
            return Ok(team.clone());
        }
        let teams = self.dev_session.list_teams().await?;
        let team = match teams.len() {
            0 => {
                bail!("No developer teams available")
            }
            1 => teams.into_iter().next().ok_or_report()?,
            _ => {
                info!(
                    "Multiple developer teams found, {} as per configuration",
                    self.team_selection
                );
                match &self.team_selection {
                    TeamSelection::First => teams.into_iter().next().ok_or_report()?,
                    TeamSelection::PromptOnce(prompt_fn)
                    | TeamSelection::PromptAlways(prompt_fn) => {
                        let selection =
                            prompt_fn(&teams).ok_or_else(|| report!("No team selected"))?;
                        teams
                            .into_iter()
                            .find(|t| t.team_id == selection)
                            .ok_or_else(|| report!("No team found with ID {}", selection))?
                    }
                }
            }
        };
        if !matches!(&self.team_selection, TeamSelection::PromptAlways(_)) {
            self.team = Some(team.clone());
        }
        Ok(team)
    }

    pub fn get_dev_session(&mut self) -> &mut DeveloperSession {
        &mut self.dev_session
    }

    pub fn get_email(&self) -> &str {
        &self.apple_email
    }
}
