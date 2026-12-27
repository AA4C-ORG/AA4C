# 0023 桌面版外壳采用 egui

状态：已接受（2026-12-27）。设计见 [book/src/surfaces/desktop.md](../../book/src/surfaces/desktop.md)。

## 背景

[ADR 0001](0001-rust-engine-native-mobile-shells.md) 已确定移动端采用原生薄壳（Kotlin / Swift），因此桌面端 UI 框架的选型只需覆盖 Windows、macOS 与 Linux 三个桌面平台。此前 [open-questions.md #14](../../book/src/open-questions.md) 在 `egui` 与 `Slint` 之间保持待定。

## 决定

桌面版外壳（`apps/aa4c-desktop`）采用纯 Rust 的 **egui / eframe**，不再引入 Slint。

## 理由

1. **许可证完全一致**：`egui` / `eframe` 为 `MIT OR Apache-2.0`，与 AA4C 的 Apache-2.0（[ADR 0019](0019-apache-2-license.md)）无缝衔接，无需遵守额外的归属披露或商业许可条款。
2. **单一语言与瘦壳架构**：状态、视图模型、命令映射与事件消费全部留在 Rust，无第二门 DSL 与桥接层；所有交互按钮通过显式命令清单直接绑定引擎命令注册表，可在测试中 100% 静态/动态核验。
3. **无头离屏测试与零系统编译依赖**：`egui` 布局与绘制完全可在纯 CPU 无窗口环境下驱动，配合离屏渲染/快照测试可在三平台 CI 上稳定运行，且严格隔离在 L5 `apps/aa4c-desktop`（`aa4c` 无界面版依赖预算完全不受影响）。
4. **中文字体与本地化可控**：通过运行时按平台加载系统 CJK 字体回落（macOS PingFang/Hiragino、Windows Microsoft YaHei、Linux Noto Sans CJK / WenQuanYi），不强绑超大字体文件进仓库，兼顾安装包体积与清晰中文排版。

## 约束

- `egui` / `eframe` 及一切 UI 依赖只允许出现在 L5 `apps/aa4c-desktop`，由 `cargo xtask layers` 持续守卫。
- 界面状态机与命令动作表保持可序列化、可无头驱动，所有用户可点击动作必须映射到 `aa4c commands` 中的真实命令 ID。
