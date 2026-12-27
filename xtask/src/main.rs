//! 开发工具：
//! - `cargo xtask layers`：检查 crate 分层与 L5 隔离
//! - `cargo xtask deps`：检查 `aa4c` 无界面版依赖预算（≤ 130）
//! - `cargo xtask commands`：检查 `aa4c commands --json` 契约与排序
//! - `cargo xtask docs`：检查 Markdown 本地链接、SUMMARY 章节与 ADR 索引
//! - `cargo xtask skills`：检查 `skills/aa4c/SKILL.md` 与 `agents/openai.yaml`

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use serde_json::Value;

/// 分层表（docs: book/src/architecture/crates.md）。新 crate 必须登记在这里。
const LAYERS: &[(&str, u8)] = &[
    ("aa4c-types", 0),
    ("aa4c-wire", 0),
    ("aa4c-id", 1),
    ("aa4c-state", 1),
    ("aa4c-net", 2),
    ("aa4c-files", 3),
    ("aa4c-plugins", 3),
    ("aa4c-engine", 4),
    ("aa4c", 5),
    ("aa4c-desktop", 5),
    ("aa4c-mobile", 5),
];

/// 不属于产品分层的开发工具。
const TOOLS: &[&str] = &["xtask"];

/// 界面相关的库只许出现在 L5。
const L5_ONLY_DEPS: &[&str] = &["egui", "eframe", "slint", "uniffi", "rmcp"];

/// `aa4c` 无界面版的运行时依赖上限（去重后的 crate 数）。
const DEPS_BUDGET: usize = 130;

type Result<T> = std::result::Result<T, String>;

fn main() -> ExitCode {
    let result = match std::env::args().nth(1).as_deref() {
        Some("layers") => layers(),
        Some("deps") => deps(),
        Some("commands") => commands_check(),
        Some("docs") => docs_check(),
        Some("skills") => skills_check(),
        _ => Err("usage: cargo xtask <layers|deps|commands|docs|skills>".to_string()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}

fn run(program: &str, args: &[&str]) -> Result<String> {
    let output = Command::new(program)
        .args(args)
        .output()
        .map_err(|e| format!("cannot run {program}: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "{program} {} failed:\n{}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    String::from_utf8(output.stdout).map_err(|e| format!("{program} output is not UTF-8: {e}"))
}

fn layers() -> Result<()> {
    let metadata = run("cargo", &["metadata", "--format-version", "1", "--no-deps"])?;
    let metadata: Value = serde_json::from_str(&metadata).map_err(|e| e.to_string())?;
    let packages = metadata
        .get("packages")
        .and_then(Value::as_array)
        .ok_or("cargo metadata has no packages")?;

    let table: BTreeMap<&str, u8> = LAYERS.iter().copied().collect();
    let mut errors = Vec::new();
    let mut members = BTreeSet::new();

    for package in packages {
        let name = package.get("name").and_then(Value::as_str).unwrap_or("");
        members.insert(name.to_string());
        if TOOLS.contains(&name) {
            continue;
        }
        let Some(&layer) = table.get(name) else {
            errors.push(format!("{name}: not registered in the layer table"));
            continue;
        };
        let deps = package
            .get("dependencies")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or_default();
        for dep in deps {
            let dep_name = dep.get("name").and_then(Value::as_str).unwrap_or("");
            if let Some(&dep_layer) = table.get(dep_name)
                && dep_layer > layer
            {
                errors.push(format!(
                    "{name} (L{layer}) depends on {dep_name} (L{dep_layer}): lower layers must not depend on higher ones"
                ));
            }
            if layer < 5 && L5_ONLY_DEPS.contains(&dep_name) {
                errors.push(format!(
                    "{name} (L{layer}) depends on {dep_name}, which is allowed only in L5"
                ));
            }
        }
    }
    for (name, _) in LAYERS {
        if !members.contains(*name) {
            errors.push(format!(
                "{name}: in the layer table but not in the workspace"
            ));
        }
    }

    if errors.is_empty() {
        println!("layers: ok ({} crates)", LAYERS.len());
        Ok(())
    } else {
        Err(errors.join("\n"))
    }
}

fn deps() -> Result<()> {
    let tree = run(
        "cargo",
        &[
            "tree", "-p", "aa4c", "-e", "normal", "--prefix", "none", "--format", "{p}",
        ],
    )?;
    let external: BTreeSet<&str> = tree
        .lines()
        .map(|line| line.trim_end_matches(" (*)"))
        .filter(|line| !line.is_empty() && !line.contains(" ("))
        .collect();
    for entry in &external {
        println!("{entry}");
    }
    println!(
        "deps: {} unique external crates (budget {DEPS_BUDGET})",
        external.len()
    );
    if external.len() > DEPS_BUDGET {
        return Err(format!("over budget: {} > {DEPS_BUDGET}", external.len()));
    }
    Ok(())
}

fn commands_check() -> Result<()> {
    let json_text = run(
        "cargo",
        &["run", "-q", "-p", "aa4c", "--", "commands", "--json"],
    )?;
    let list: Vec<Value> = serde_json::from_str(&json_text).map_err(|e| e.to_string())?;
    if list.is_empty() {
        return Err("aa4c commands --json returned empty list".to_string());
    }

    let required_fields = [
        "id",
        "summary",
        "params",
        "result",
        "tier",
        "effects",
        "path_access",
        "long_running",
        "human_step",
        "idempotent",
    ];
    let mut prev_id: Option<&str> = None;
    for entry in &list {
        let Some(id) = entry.get("id").and_then(Value::as_str) else {
            return Err("command descriptor missing string `id`".to_string());
        };
        if let Some(prev) = prev_id
            && id <= prev
        {
            return Err(format!(
                "commands not strictly sorted: `{prev}` then `{id}`"
            ));
        }
        prev_id = Some(id);
        for field in required_fields {
            if entry.get(field).is_none() {
                return Err(format!("command `{id}` lacks required field `{field}`"));
            }
        }
    }
    println!("commands: ok ({} commands verified)", list.len());
    Ok(())
}

fn docs_check() -> Result<()> {
    let mut md_files = Vec::new();
    for root_file in ["AGENTS.md", "GLOSSARY.md", "README.md", "SECURITY.md"] {
        let p = PathBuf::from(root_file);
        if p.exists() {
            md_files.push(p);
        }
    }
    collect_markdown(Path::new("docs"), &mut md_files)?;
    collect_markdown(Path::new("book/src"), &mut md_files)?;

    let mut errors = Vec::new();
    for file in &md_files {
        let text =
            fs::read_to_string(file).map_err(|e| format!("cannot read {}: {e}", file.display()))?;
        for target in extract_markdown_links(&text) {
            if target.starts_with("http://")
                || target.starts_with("https://")
                || target.starts_with("mailto:")
                || target.starts_with('#')
            {
                continue;
            }
            let path_part = target.split('#').next().unwrap_or("");
            if path_part.is_empty() {
                continue;
            }
            let parent = file.parent().unwrap_or_else(|| Path::new("."));
            let resolved = parent.join(path_part);
            if !resolved.exists() {
                errors.push(format!("{}: broken link -> {target}", file.display()));
            }
        }
    }

    // 检查 docs/adr/README.md 索引覆盖每个 ADR 文件。
    let adr_readme = fs::read_to_string("docs/adr/README.md")
        .map_err(|e| format!("cannot read docs/adr/README.md: {e}"))?;
    for entry in fs::read_dir("docs/adr").map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if name_str.ends_with(".md") && name_str != "README.md" && !adr_readme.contains(name_str) {
            errors.push(format!(
                "docs/adr/README.md: missing index entry for {name_str}"
            ));
        }
    }

    if errors.is_empty() {
        println!("docs: ok ({} markdown files checked)", md_files.len());
        Ok(())
    } else {
        Err(errors.join("\n"))
    }
}

fn skills_check() -> Result<()> {
    let skill = fs::read_to_string("skills/aa4c/SKILL.md")
        .map_err(|e| format!("cannot read skills/aa4c/SKILL.md: {e}"))?;
    let trimmed = skill.trim_start();
    if !trimmed.starts_with("---\n") && !trimmed.starts_with("---\r\n") {
        return Err("skills/aa4c/SKILL.md must begin with YAML frontmatter".to_string());
    }
    let rest = trimmed.get(4..).unwrap_or("");
    let Some((frontmatter, _)) = rest.split_once("\n---") else {
        return Err("skills/aa4c/SKILL.md frontmatter is not closed".to_string());
    };
    if !frontmatter.contains("name: aa4c") {
        return Err("skills/aa4c/SKILL.md frontmatter must declare `name: aa4c`".to_string());
    }
    if !frontmatter.contains("description:") {
        return Err("skills/aa4c/SKILL.md frontmatter must declare `description:`".to_string());
    }

    let openai = fs::read_to_string("skills/aa4c/agents/openai.yaml")
        .map_err(|e| format!("cannot read skills/aa4c/agents/openai.yaml: {e}"))?;
    if !openai.contains("display_name:") || !openai.contains("default_prompt:") {
        return Err(
            "skills/aa4c/agents/openai.yaml missing display_name or default_prompt".to_string(),
        );
    }
    println!("skills: ok (skills/aa4c verified)");
    Ok(())
}

fn collect_markdown(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    if !dir.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(dir).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let path = entry.path();
        if path.is_dir() {
            collect_markdown(&path, out)?;
        } else if path.extension().and_then(|e| e.to_str()) == Some("md") {
            out.push(path);
        }
    }
    Ok(())
}

fn extract_markdown_links(text: &str) -> Vec<&str> {
    let mut links = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes.get(i) == Some(&b']') && bytes.get(i + 1) == Some(&b'(') {
            let start = i + 2;
            let mut end = start;
            while end < bytes.len()
                && bytes.get(end) != Some(&b')')
                && bytes.get(end) != Some(&b' ')
                && bytes.get(end) != Some(&b'\n')
                && bytes.get(end) != Some(&b'\r')
            {
                end += 1;
            }
            if end > start
                && bytes.get(end) == Some(&b')')
                && let Some(link) = text.get(start..end)
            {
                links.push(link);
            }
            i = end;
        }
        i += 1;
    }
    links
}
