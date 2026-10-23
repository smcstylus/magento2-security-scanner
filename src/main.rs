// SMCstylus M2 Scaner – entry point.
//
// @author    Mihai Calin Simion <simion.mihai.calin@gmail.com> | https://smcstylus.com
// @copyright Copyright (c) 2026 Mihai Calin Simion
// @license   MIT, see the LICENSE file
// @link      https://github.com/smcstylus/magento2-security-scanner
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod ai;
mod aitext;
mod app;
mod botlist;
mod cache;
mod catalog;
mod cli_detect;
mod config;
mod dbtext;
mod headless;
mod history;
mod conversations;
mod i18n;
mod ipscan;
mod journal;
mod phphelper;
mod quick_actions;
mod reviews;
mod report;
mod scan;
mod ssh;
mod siteinfo;
mod sshconfig;

fn main() -> eframe::Result {
    // before anything reads the configuration or the data
    config::migrate_legacy_dirs();
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--version") {
        println!("SMCstylus M2 Scaner {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    // `SMCstylus-m2-scaner --scan [site]`: headless scan (systemd timer)
    if args.get(1).map(String::as_str) == Some("--scan") {
        let code = match headless::run(args.get(2).map(String::as_str)) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("{e:#}");
                1
            }
        };
        std::process::exit(code);
    }
    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([1280.0, 820.0])
        .with_min_inner_size([900.0, 600.0])
        // Must match StartupWMClass in the .desktop file, otherwise
        // the compositor does not link the window to the menu entry and shows
        // a generic icon in the taskbar.
        .with_app_id(config::APP_ID);
    if let Some(icon) = load_icon() {
        viewport = viewport.with_icon(icon);
    }
    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    eframe::run_native(
        concat!("SMCstylus M2 Scaner v", env!("CARGO_PKG_VERSION")),
        options,
        Box::new(|cc| {
            // image loader (including SVG) for the sidebar icons
            egui_extras::install_image_loaders(&cc.egui_ctx);
            // Remix Icon as a fallback font: its glyphs (Private Use area) appear
            // in texts as icons; the other characters stay on the egui fonts.
            let mut fonts = egui::FontDefinitions::default();
            fonts.font_data.insert(
                "remixicon".into(),
                std::sync::Arc::new(egui::FontData::from_static(include_bytes!("../assets/fonts/remixicon.ttf"))),
            );
            for fam in [egui::FontFamily::Proportional, egui::FontFamily::Monospace] {
                fonts.families.entry(fam).or_default().push("remixicon".into());
            }
            cc.egui_ctx.set_fonts(fonts);
            Ok(Box::new(app::App::new(cc)))
        }),
    )
}

/// The window icon, embedded in the binary. Without it, eframe does not pick the icon from
/// the system theme and the taskbar shows a generic placeholder.
fn load_icon() -> Option<egui::IconData> {
    const PNG: &[u8] = include_bytes!("../assets/appicon_192.png");
    let img = image::load_from_memory(PNG).ok()?.into_rgba8();
    let (width, height) = img.dimensions();
    Some(egui::IconData {
        rgba: img.into_raw(),
        width,
        height,
    })
}
