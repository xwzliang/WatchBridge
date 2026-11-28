//! macOS owns the login registration for this app bundle.
use super::Status;

unsafe extern "C" {
    fn wb_macos_login_status() -> i32;
    fn wb_macos_login_writable_copy() -> i32;
    fn wb_macos_login_set_registered(enabled: i32);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Registration {
    Unavailable,
    Off,
    Enabled,
    NeedsApproval,
    Missing,
}

impl Registration {
    fn read() -> Self {
        match unsafe { wb_macos_login_status() } {
            0 => Self::Unavailable,
            1 => Self::Off,
            2 => Self::Enabled,
            3 => Self::NeedsApproval,
            _ => Self::Missing,
        }
    }

    fn registered(self) -> bool {
        matches!(self, Self::Enabled | Self::NeedsApproval)
    }

    fn status(self, writable_copy: bool) -> Status {
        let enabled = self.registered();
        let notice = match self {
            Self::Unavailable => Some("Open at login requires macOS 13 or later."),
            Self::Missing => Some("Open the WatchBridge app bundle to set up login startup."),
            Self::NeedsApproval => Some(
                "Approve WatchBridge in System Settings → General → Login Items & Extensions.",
            ),
            Self::Off if !writable_copy => Some(
                "Copy WatchBridge from the disk image to a writable folder before enabling login startup.",
            ),
            _ => None,
        };
        Status {
            available: !matches!(self, Self::Unavailable | Self::Missing),
            enabled,
            verified: self == Self::Enabled,
            can_enable: self == Self::Off && writable_copy,
            can_disable: enabled,
            notice: notice.map(str::to_owned),
        }
    }
}

pub(crate) fn snapshot() -> Status {
    Registration::read().status(unsafe { wb_macos_login_writable_copy() } != 0)
}

pub(crate) fn configure(enabled: bool) -> Result<(), String> {
    let before = snapshot();
    if !before.available {
        return Err(before.notice.unwrap_or_else(|| "macOS startup is unavailable".into()));
    }
    if before.enabled == enabled {
        return Ok(());
    }
    if enabled && !before.can_enable {
        return Err(before.notice.unwrap_or_else(|| "Unable to register this app".into()));
    }
    unsafe { wb_macos_login_set_registered(i32::from(enabled)) };
    let after = snapshot();
    if after.available && after.enabled == enabled {
        return Ok(());
    }
    Err(after.notice.unwrap_or_else(|| {
        "macOS did not confirm the login setting. Review Login Items & Extensions.".into()
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_approval_can_be_removed_but_is_not_verified() {
        let pending = Registration::NeedsApproval.status(true);
        assert!(pending.available && pending.enabled && pending.can_disable);
        assert!(!pending.verified && !pending.can_enable);
        assert!(pending.notice.is_some());
        assert!(Registration::Enabled.status(true).verified);
    }

    #[test]
    fn unsupported_and_read_only_copies_cannot_enable_startup() {
        assert!(!Registration::Unavailable.status(true).available);
        assert!(!Registration::Missing.status(true).available);
        assert!(!Registration::Off.status(false).can_enable);
        assert!(Registration::Off.status(true).can_enable);
    }
}
