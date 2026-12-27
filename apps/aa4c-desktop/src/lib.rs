//! AA4C 桌面版外壳库（L5，采用 egui / eframe，ADR 0023）。
//!
//! 暴露可无头驱动的 [`DesktopApp`]、[`DesktopController`]、[`ALL_DESKTOP_ACTIONS`] 与
//! [`OffscreenRenderer`]，便于离线截图验证与控件级自动化测试。

pub mod actions;
pub mod fonts;
pub mod model;
pub mod offscreen;
pub mod ui;

pub use actions::{ALL_DESKTOP_ACTIONS, DesktopAction, DesktopActionSpec};
pub use model::{DesktopController, DesktopViewModel, NavPage, SendTarget};
pub use offscreen::OffscreenRenderer;
pub use ui::{DesktopApp, configure_style_and_fonts};
