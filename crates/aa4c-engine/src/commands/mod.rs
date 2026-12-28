//! 内置命令，每组一个模块。

mod config;
mod contacts;
mod devices;
mod folders;
mod inbox;
mod nearby;
mod plugin;
mod relay;
mod send;
mod services;
mod share;
mod spaces;
mod status;
mod transfers;
mod tunnel;
mod webdrop;

use aa4c_types::{CommandDescriptor, Effect, PathAccess, Tier};
use serde_json::{Value, json};

use crate::engine::Engine;

pub(crate) fn register_all(engine: &mut Engine) {
    config::register(engine);
    contacts::register(engine);
    devices::register(engine);
    folders::register(engine);
    inbox::register(engine);
    nearby::register(engine);
    plugin::register(engine);
    relay::register(engine);
    send::register(engine);
    services::register(engine);
    share::register(engine);
    spaces::register(engine);
    status::register(engine);
    transfers::register(engine);
    tunnel::register(engine);
    webdrop::register(engine);
}

/// 描述的公共起点：无副作用、无路径、短任务。
fn describe(
    id: &str,
    summary: &str,
    tier: Tier,
    params: Value,
    result: Value,
) -> CommandDescriptor {
    CommandDescriptor {
        id: id.to_string(),
        summary: summary.to_string(),
        params,
        result,
        tier,
        effects: vec![Effect::None],
        path_access: PathAccess::None,
        long_running: false,
        human_step: false,
        idempotent: true,
    }
}

fn empty_object_schema() -> Value {
    json!({"type": "object", "additionalProperties": false})
}
