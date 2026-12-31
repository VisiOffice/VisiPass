//! visipass-prompt: asks the human to approve one VisiPass request.
//!
//! visipassd writes an `ApprovalPrompt` as JSON to stdin and reads one word
//! from stdout: deny, once, task, hours, always or timeout. Closing the window
//! or crashing prints nothing, which visipassd treats as deny.
//!
//! On Wayland compositors with layer-shell (Hyprland, Sway, ...) it is a
//! full-screen overlay with exclusive keyboard focus, like Omarchy's polkit
//! prompt. On macOS it is the same overlay, as a borderless pop-up panel over
//! the main display. Elsewhere it is an ordinary window.
//!
//! A secret an agent asks for (`PasteMode::Secret`) is always an ordinary
//! window: the human has to reach the page or app the value is on to copy it,
//! and an overlay would cover it and hold the keyboard.
//!
//! `visipass-prompt --demo` shows a sample request, for checking the styling;
//! `--demo-paste`, `--demo-fields`, `--demo-unlock`, `--demo-new` and `--demo-key` show the paste window's modes.

mod paste;
mod view;

#[cfg(target_os = "linux")]
use gpui::Bounds;
use gpui::{
    App, AppContext, Size, WindowBackgroundAppearance, WindowBounds, WindowKind, WindowOptions, px,
};
use std::io::Read;
use view::ApprovalView;
use vp_core::ipc::ApprovalPrompt;

fn demo() -> ApprovalPrompt {
    ApprovalPrompt {
        who: "Claude Code".into(),
        action: "inject 2 secrets into a command".into(),
        details: vec![
            (
                "Project".into(),
                "/home/you/Code/visipass  (git@github.com:you/visipass.git)".into(),
            ),
            ("Command".into(), "cargo test --workspace".into()),
        ],
        secrets: vec![
            "op://Private/Stripe/password".into(),
            "op://Dev/OpenAI API Key/credential".into(),
        ],
        purpose: Some("run the integration tests against the sandbox accounts".into()),
        timeout_secs: 120,
        paste: None,
        every_time: false,
    }
}

fn read_prompt() -> Option<ApprovalPrompt> {
    let mut input = String::new();
    std::io::stdin()
        .take(1 << 20)
        .read_to_string(&mut input)
        .ok()?;
    serde_json::from_str(&input).ok()
}

/// `own_top`: the view draws the window's top itself (macOS), so the title bar
/// is transparent and only the traffic lights show.
fn options(overlay: bool, title: &str, height: f32, own_top: bool, cx: &App) -> WindowOptions {
    let size = Size::new(px(600.), px(height));
    let mut options = WindowOptions {
        titlebar: None,
        app_id: Some("visipass-prompt".into()),
        window_bounds: Some(WindowBounds::centered(None, size, cx)),
        is_resizable: false,
        focus: true,
        show: true,
        ..Default::default()
    };
    if overlay {
        #[cfg(target_os = "linux")]
        {
            use gpui::layer_shell::{Anchor, KeyboardInteractivity, Layer, LayerShellOptions};
            options.window_background = WindowBackgroundAppearance::Transparent;
            // Size 0 with all four edges anchored: the compositor stretches it over the output.
            options.window_bounds = Some(WindowBounds::Windowed(Bounds::new(
                gpui::point(px(0.), px(0.)),
                Size::new(px(0.), px(0.)),
            )));
            options.kind = WindowKind::LayerShell(LayerShellOptions {
                namespace: "visipass-approval".into(),
                layer: Layer::Overlay,
                anchor: Anchor::TOP | Anchor::BOTTOM | Anchor::LEFT | Anchor::RIGHT,
                keyboard_interactivity: KeyboardInteractivity::Exclusive,
                // -1: cover the bar too, as Omarchy's polkit prompt does.
                exclusive_zone: Some(px(-1.)),
                ..Default::default()
            });
        }
        #[cfg(target_os = "macos")]
        {
            options.window_background = WindowBackgroundAppearance::Transparent;
            if let Some(display) = cx.primary_display() {
                options.window_bounds = Some(WindowBounds::Windowed(display.bounds()));
            }
            options.kind = WindowKind::PopUp;
        }
    } else {
        let own_top = own_top && cfg!(target_os = "macos");
        options.titlebar = Some(gpui::TitlebarOptions {
            title: Some(title.into()),
            appears_transparent: own_top,
            traffic_light_position: own_top.then(|| gpui::point(px(14.), px(14.))),
        });
        options.kind = WindowKind::Normal;
    }
    options
}

fn main() {
    let prompt = if std::env::args().any(|a| a == "--demo-paste") {
        ApprovalPrompt {
            action: "add a new secret to the vault \"Dev\"".into(),
            details: vec![
                (
                    "Project".into(),
                    "/home/you/Code/visipass  (git@github.com:you/visipass.git)".into(),
                ),
                ("Title".into(), "Stripe Live Key".into()),
            ],
            secrets: vec![],
            purpose: Some("deploy the billing service".into()),
            paste: Some(vp_core::ipc::PasteSpec {
                field: None,
                mode: Default::default(),
                title: "Stripe Live Key".into(),
                vault: "Dev".into(),
            }),
            ..demo()
        }
    } else if std::env::args().any(|a| a == "--demo-fields") {
        let names: Vec<String> = [
            "ALEXA_CLIENT_ID",
            "ALEXA_CLIENT_SECRET",
            "ALEXA_REDIRECT_URIS",
        ]
        .map(String::from)
        .into();
        ApprovalPrompt {
            action: "add to \"production\" in the vault \"Dev\"".into(),
            details: vec![
                (
                    "Project".into(),
                    "/home/you/Code/visipass  (git@github.com:you/visipass.git)".into(),
                ),
                ("Item".into(), "production".into()),
                ("Fields".into(), names.join(", ")),
            ],
            secrets: vec![],
            purpose: Some("the Alexa skill's OAuth client, read at deploy".into()),
            paste: Some(vp_core::ipc::PasteSpec {
                title: "production".into(),
                vault: "Dev".into(),
                mode: Default::default(),
                field: Some(vp_core::ipc::PasteField {
                    name: names[1].clone(),
                    number: 2,
                    count: names.len(),
                    replaces: true,
                    names,
                }),
            }),
            ..demo()
        }
    } else if let Some(mode) = std::env::args().find_map(|a| match a.as_str() {
        "--demo-unlock" => Some(vp_core::ipc::PasteMode::Unlock {
            retry: false,
            purpose: None,
        }),
        "--demo-new" => Some(vp_core::ipc::PasteMode::NewPassword { confirm: false }),
        "--demo-key" => Some(vp_core::ipc::PasteMode::ShowKey {
            key: vp_core::secret::Secret::new("VP1-3ABCDE-FGHJK-MNPQR-STVWX-YZ012-7Q".into()),
        }),
        _ => None,
    }) {
        ApprovalPrompt {
            who: "VisiPass".into(),
            details: vec![],
            secrets: vec![],
            purpose: None,
            paste: Some(vp_core::ipc::PasteSpec {
                field: None,
                mode,
                ..Default::default()
            }),
            ..demo()
        }
    } else if std::env::args().any(|a| a == "--demo") {
        demo()
    } else {
        match read_prompt() {
            Some(prompt) => prompt,
            None => {
                eprintln!("visipass-prompt: expected an approval request on stdin");
                std::process::exit(2);
            }
        }
    };
    let theme = vp_gui::theme::Theme::load();
    let copying = matches!(
        prompt.paste.as_ref().map(|p| &p.mode),
        Some(vp_core::ipc::PasteMode::Secret)
    );
    let overlay = !copying
        && (cfg!(target_os = "macos")
            || (cfg!(target_os = "linux") && std::env::var_os("WAYLAND_DISPLAY").is_some()));

    gpui_platform::application()
        .with_assets(vp_gui::assets::Assets)
        .run(move |cx: &mut App| {
            vp_gui::text_input::bind_keys(cx);
            let open = move |overlay: bool, cx: &mut App| -> gpui::Task<Result<(), ()>> {
                let (prompt, theme) = (prompt.clone(), theme.clone());
                if prompt.paste.is_some() {
                    let opening = cx.open_window(
                        options(
                            overlay,
                            "VisiPass: add a secret",
                            paste::height(&prompt),
                            true,
                            cx,
                        ),
                        move |window, cx| {
                            cx.new(|cx| paste::PasteView::new(prompt, theme, overlay, window, cx))
                        },
                    );
                    cx.spawn(async move |_| opening.await.map(|_| ()).map_err(|_| ()))
                } else {
                    let opening = cx.open_window(
                        options(
                            overlay,
                            "VisiPass approval",
                            if view::combined(&prompt) { 780. } else { 560. },
                            false,
                            cx,
                        ),
                        move |window, cx| {
                            let view = cx.new(|cx| ApprovalView::new(prompt, theme, overlay, cx));
                            let focus = view.read(cx).focus_handle().clone();
                            window.focus(&focus, cx);
                            view
                        },
                    );
                    cx.spawn(async move |_| opening.await.map(|_| ()).map_err(|_| ()))
                }
            };
            // Prefer the overlay; fall back to a window when the compositor has no layer-shell.
            // If neither opens, nothing was approved: quit, which the daemon reads as Deny.
            cx.spawn(async move |cx| {
                if overlay && cx.update(|cx| open(true, cx)).await.is_ok() {
                    return;
                }
                if cx.update(|cx| open(false, cx)).await.is_err() {
                    eprintln!("visipass-prompt: could not open a window");
                    cx.update(|cx| cx.quit());
                }
            })
            .detach();
            // A program started from a terminal opens behind it on macOS unless it asks.
            #[cfg(target_os = "macos")]
            cx.activate(true);
            cx.on_window_closed(|cx, _| cx.quit()).detach();
        });
}
