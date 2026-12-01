#![forbid(unsafe_code)]
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod app;
mod message;
mod views;

use android2rust_core::init_logging;
use app::App;
use guap_gui_iced::run_iced_cockpit;
use guap_table::GuapShellMode;
use std::path::PathBuf;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LaunchArgs {
    pub source: Option<String>,
    pub target: Option<String>,
    pub serial: Option<String>,
    pub recipe: Option<PathBuf>,
    pub profile: Option<String>,
    pub cockpit: bool,
}

pub fn parse_launch_args_from<I>(args: I) -> LaunchArgs
where
    I: IntoIterator<Item = String>,
{
    let mut out = LaunchArgs::default();
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--source" => {
                if let Some(s) = iter.next() {
                    out.source = Some(s);
                }
            }
            "--target" | "--dest" => {
                if let Some(t) = iter.next() {
                    out.target = Some(t);
                }
            }
            "--serial" => {
                if let Some(s) = iter.next() {
                    out.serial = Some(s);
                }
            }
            "--recipe" => {
                if let Some(r) = iter.next() {
                    out.recipe = Some(PathBuf::from(r));
                }
            }
            "--profile" => {
                if let Some(p) = iter.next() {
                    out.profile = Some(p);
                }
            }
            "--cockpit" => out.cockpit = true,
            "--help" | "-h" => {
                println!(
                    "android2rust-iced [--source PATH] [--target TARGET] [--serial SERIAL] [--recipe FILE] [--profile NAME] [--cockpit]\n\
                     Launch the cross-platform Iced desktop console for android2rust (Linux, macOS, Windows)."
                );
                std::process::exit(0);
            }
            "--version" | "-V" => {
                println!("{} {}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"));
                std::process::exit(0);
            }
            other
                if !other.starts_with('-') && other.to_ascii_lowercase().ends_with(".a2r") && out.recipe.is_none() =>
            {
                out.recipe = Some(PathBuf::from(other));
            }
            _ => {}
        }
    }
    out
}

const APP_ICON_RGBA: &[u8] = include_bytes!("../assets/icon_32x32.rgba");

/// Builds the standalone `TableProvidersWorkbenchHost` for `android2rust` with irreversible-flash guardrails.
pub fn build_cockpit_host() -> guap_table::TableProvidersWorkbenchHost {
    guap_table::TableProvidersWorkbenchHost::new(
        "android2rust",
        "android2rust — ADB / Fastboot & Mobile Forensics Console",
        guap_table::UiPolicyPosture::DryRunOnly,
        vec![
            std::sync::Arc::new(android2rust_wpd::MobileFileSearchProvider::new(&[])),
            std::sync::Arc::new(android2rust_wpd::WpdDevicesProvider::new(&[])),
        ],
    )
    .with_irreversible_tokens(vec!["bootloader", "aboot", "xbl", "radio", "efs", "flash"])
}

fn main() -> iced::Result {
    let _ = init_logging("warn", None);
    let launch = parse_launch_args_from(std::env::args().skip(1));
    if launch.cockpit {
        return run_iced_cockpit(
            build_cockpit_host(),
            GuapShellMode::StandaloneSuite,
            "android2rust — ADB / Fastboot & Mobile Forensics Console",
        );
    }
    let icon = iced::window::icon::from_rgba(APP_ICON_RGBA.to_vec(), 32, 32).ok();

    iced::application(move || App::new(launch.clone()), App::update, App::view)
        .title(App::title)
        .theme(App::theme)
        .subscription(App::subscription)
        .window(iced::window::Settings {
            size: iced::Size::new(1360.0, 840.0),
            position: iced::window::Position::Centered,
            icon,
            ..Default::default()
        })
        .run()
}

#[cfg(test)]
mod tests {
    use super::*;
    use guap_gui_iced::IcedCockpitApp;
    use guap_table::{
        ApprovalStatus, ForensicCaseLock, GuapShellAction, GuapShellMode, GuapShellState, RollbackContract,
        SuiteWorkbenchHost, UiPolicyPosture,
    };

    #[test]
    fn parses_launch_args_with_cockpit_flag() {
        let parsed = parse_launch_args_from(["--serial", "PIXEL9", "--cockpit"].into_iter().map(str::to_string));
        assert!(parsed.cockpit);
        assert_eq!(parsed.serial.as_deref(), Some("PIXEL9"));
    }

    #[test]
    fn standalone_cockpit_initializes_android_host_with_dry_run_posture() {
        let app = IcedCockpitApp::new(build_cockpit_host(), GuapShellMode::StandaloneSuite);
        assert!(!app.state().ai_drawer_open);
        assert_eq!(app.state().selected_suite, "android2rust");
        assert_eq!(app.state().effective_policy(), UiPolicyPosture::DryRunOnly);
    }

    #[test]
    fn cockpit_host_enforces_forensic_lock_and_bootloader_confirm_token() {
        let host = build_cockpit_host();
        assert_eq!(host.suite_id(), "android2rust");
        assert_eq!(host.default_posture(), UiPolicyPosture::DryRunOnly);
        assert_eq!(host.providers().len(), 2);

        let card = host
            .stage_mutating_action("fastboot_flash", "{\"partition\":\"bootloader\"}")
            .expect("stage fastboot_flash");
        assert!(matches!(
            card.rollback,
            RollbackContract::IrreversibleConfirmToken { ref required_token } if required_token == "bootloader"
        ));

        let mut state = GuapShellState::new(GuapShellMode::StandaloneSuite, host.suite_id(), host.default_posture());
        assert!(!state.ai_drawer_open);
        state.approval_cards.push(card.clone());

        state.dispatch(GuapShellAction::ToggleForensicCaseLock(Some(ForensicCaseLock {
            enabled: true,
            case_id: "CASE-A2R-01".to_string(),
            evidence_id: "EV-ANDROID-01".to_string(),
            examiner: "analyst".to_string(),
            bates_prefix: None,
        })));
        assert_eq!(state.effective_policy(), UiPolicyPosture::ReadOnlyOnly);

        state.dispatch(GuapShellAction::ApproveCard {
            card_id: card.card_id.clone(),
            typed_confirmation: Some("bootloader".to_string()),
        });
        assert_eq!(state.approval_cards[0].status, ApprovalStatus::RefusedReadOnlyLock);
        assert!(
            state
                .status_banner
                .as_deref()
                .is_some_and(|banner| banner.contains("-32003"))
        );

        state.dispatch(GuapShellAction::ToggleForensicCaseLock(None));
        state.approval_cards[0].status = ApprovalStatus::Pending;
        state.dispatch(GuapShellAction::SetPolicyPosture(UiPolicyPosture::AllowMutating));

        state.dispatch(GuapShellAction::ApproveCard {
            card_id: card.card_id.clone(),
            typed_confirmation: Some("system".to_string()),
        });
        assert_eq!(state.approval_cards[0].status, ApprovalStatus::Pending);

        state.dispatch(GuapShellAction::ApproveCard {
            card_id: card.card_id,
            typed_confirmation: Some("bootloader".to_string()),
        });
        assert!(matches!(
            state.approval_cards[0].status,
            ApprovalStatus::Executed { can_undo: false, .. }
        ));
    }
}
