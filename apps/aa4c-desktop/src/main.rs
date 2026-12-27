//! AA4C 桌面版入口（ADR 0023 / book/src/surfaces/desktop.md）。
//!
//! 支持：
//! - 正常桌面启动：`aa4c-desktop [--home <dir>] [--name <device-name>]`
//! - 无窗口离屏截图导出：`aa4c-desktop --screenshot <out-dir> [--home <dir>] [--name <device-name>]`

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use aa4c_desktop::{DesktopApp, DesktopController, OffscreenRenderer};
use aa4c_engine::{Engine, EngineOptions};

fn default_home() -> PathBuf {
    if let Ok(home) = std::env::var("AA4C_HOME")
        && !home.is_empty()
    {
        return PathBuf::from(home);
    }
    std::env::temp_dir().join("aa4c-desktop-home")
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut home = default_home();
    let mut device_name: Option<String> = None;
    let mut screenshot_dir: Option<PathBuf> = None;

    let mut idx = 0;
    while idx < args.len() {
        match args.get(idx).map(String::as_str) {
            Some("--home") => {
                let Some(val) = args.get(idx + 1) else {
                    eprintln!("--home requires a directory path");
                    return ExitCode::from(2);
                };
                home = PathBuf::from(val);
                idx += 2;
            }
            Some("--name") => {
                let Some(val) = args.get(idx + 1) else {
                    eprintln!("--name requires a device name");
                    return ExitCode::from(2);
                };
                device_name = Some(val.clone());
                idx += 2;
            }
            Some("--screenshot") => {
                let Some(val) = args.get(idx + 1) else {
                    eprintln!("--screenshot requires an output directory");
                    return ExitCode::from(2);
                };
                screenshot_dir = Some(PathBuf::from(val));
                idx += 2;
            }
            Some(other) => {
                eprintln!("unknown argument: {other}");
                return ExitCode::from(2);
            }
            None => break,
        }
    }

    let mut options = EngineOptions::new(home);
    if let Some(name) = device_name {
        options = options.with_device_name(name);
    }
    let engine = match Engine::start(options) {
        Ok(e) => Arc::new(e),
        Err(err) => {
            eprintln!("failed to start AA4C engine: {}", err.message);
            return ExitCode::FAILURE;
        }
    };

    if let Some(out_dir) = screenshot_dir {
        let ctx = egui::Context::default();
        let controller = DesktopController::new(Arc::clone(&engine));
        let mut app = DesktopApp::new(controller, &ctx);
        let mut renderer = OffscreenRenderer::new();
        let res = renderer.dump_all_pages(&ctx, &mut app, &out_dir, 1080.0, 720.0, 1.5);
        engine.shutdown();
        return match res {
            Ok(paths) => {
                for p in paths {
                    println!("{}", p.display());
                }
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("offscreen screenshot failed: {err}");
                ExitCode::FAILURE
            }
        };
    }

    let native_options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("AA4C")
            .with_inner_size([1080.0, 720.0])
            .with_min_inner_size([820.0, 560.0])
            .with_drag_and_drop(true),
        ..eframe::NativeOptions::default()
    };

    let run_engine = Arc::clone(&engine);
    let run_res = eframe::run_native(
        "AA4C",
        native_options,
        Box::new(move |cc| {
            let controller = DesktopController::new(Arc::clone(&run_engine));
            Ok(Box::new(DesktopApp::new(controller, &cc.egui_ctx)))
        }),
    );
    engine.shutdown();

    match run_res {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("desktop window error: {err}");
            ExitCode::FAILURE
        }
    }
}
