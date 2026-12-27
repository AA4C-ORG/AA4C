//! 跨平台系统 CJK 字体探测与注册（ADR 0023 / book/src/surfaces/desktop.md）。
//!
//! 避免将数十 MB 字体打包进仓库，运行时按操作系统自动加载清晰的中文字体作为回落。

use std::fs;
use std::path::Path;
use std::sync::Arc;

use egui::{FontData, FontDefinitions, FontFamily};

/// 常见系统无衬线中文字体候选路径（按清晰度与覆盖率排序）。
const CJK_FONT_CANDIDATES: &[&str] = &[
    // macOS
    "/System/Library/Fonts/STHeiti Medium.ttc",
    "/System/Library/Fonts/STHeiti Light.ttc",
    "/System/Library/Fonts/PingFang.ttc",
    "/System/Library/Fonts/Hiragino Sans GB.ttc",
    "/System/Library/Fonts/Supplemental/Songti.ttc",
    "/Library/Fonts/Arial Unicode.ttf",
    // Windows
    "C:\\Windows\\Fonts\\msyh.ttc",
    "C:\\Windows\\Fonts\\msyh.ttf",
    "C:\\Windows\\Fonts\\simhei.ttf",
    "C:\\Windows\\Fonts\\simsun.ttc",
    // Linux
    "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
    "/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc",
    "/usr/share/fonts/truetype/noto/NotoSansCJK-Regular.ttc",
    "/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc",
    "/usr/share/fonts/truetype/wqy/wqy-microhei.ttc",
    "/usr/share/fonts/truetype/droid/DroidSansFallbackFull.ttf",
];

/// 为 `egui::Context` 安装系统中文字体回落；返回成功加载的字体路径（若存在）。
pub fn install_cjk_fonts(ctx: &egui::Context) -> Option<String> {
    let mut fonts = FontDefinitions::default();
    let mut loaded_path: Option<String> = None;

    for candidate in CJK_FONT_CANDIDATES {
        let path = Path::new(candidate);
        if !path.is_file() {
            continue;
        }
        let Ok(bytes) = fs::read(path) else {
            continue;
        };
        if bytes.is_empty() {
            continue;
        }
        let font_name = "aa4c_cjk".to_string();
        fonts
            .font_data
            .insert(font_name.clone(), Arc::new(FontData::from_owned(bytes)));

        if let Some(family) = fonts.families.get_mut(&FontFamily::Proportional) {
            // 将系统 CJK 字体置于默认英文字体之后作为中文回落，保证拉丁字母与汉字均清晰。
            let insert_idx = family.len().min(1);
            family.insert(insert_idx, font_name.clone());
        }
        if let Some(family) = fonts.families.get_mut(&FontFamily::Monospace) {
            family.push(font_name);
        }
        loaded_path = Some((*candidate).to_string());
        break;
    }

    ctx.set_fonts(fonts);
    loaded_path
}
