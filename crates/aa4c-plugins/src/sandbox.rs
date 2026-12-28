use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::Duration;

use serde_json::Value;
use wasmi::{Config, Engine, Linker, Module, Store, StoreLimits, StoreLimitsBuilder, TypedFunc};

use crate::error::PluginError;
use crate::intent::{PluginIntent, validate_intents};
use crate::manifest::{PLUGIN_ABI_VERSION, PluginManifest};

/// 默认 Wasm 模块最大字节数：4 MiB。
pub const DEFAULT_MAX_MODULE_BYTES: usize = 4 * 1024 * 1024;
/// 默认单次调用线性内存上限：16 MiB。
pub const DEFAULT_MAX_MEMORY_BYTES: usize = 16 * 1024 * 1024;
/// 默认单次调用指令燃料预算（防死循环）。
pub const DEFAULT_MAX_FUEL: u64 = 5_000_000;
/// 默认嵌入 manifest JSON 最大字节数：64 KiB。
pub const DEFAULT_MAX_MANIFEST_BYTES: usize = 64 * 1024;
/// 默认单次调用返回意图 JSON 最大字节数：256 KiB。
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 256 * 1024;
/// 默认墙钟超时上限。
pub const DEFAULT_WALL_TIMEOUT: Duration = Duration::from_secs(2);

/// Wasm 插件沙箱资源上限（ADR 0008 / book/src/plugins.md）。
#[derive(Debug, Clone)]
pub struct SandboxLimits {
    pub max_module_bytes: usize,
    pub max_memory_bytes: usize,
    pub max_fuel: u64,
    pub max_manifest_bytes: usize,
    pub max_output_bytes: usize,
    pub wall_timeout: Duration,
}

impl Default for SandboxLimits {
    fn default() -> Self {
        Self {
            max_module_bytes: DEFAULT_MAX_MODULE_BYTES,
            max_memory_bytes: DEFAULT_MAX_MEMORY_BYTES,
            max_fuel: DEFAULT_MAX_FUEL,
            max_manifest_bytes: DEFAULT_MAX_MANIFEST_BYTES,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            wall_timeout: DEFAULT_WALL_TIMEOUT,
        }
    }
}

struct SandboxState {
    limits: StoreLimits,
}

/// 纯 Rust `wasmi` 插件沙箱宿主：
/// - 零宿主导入（任何含 import 的模块立即拒载）；
/// - 每次调用新建独立 `Store` 与实例，调用间不保留任何状态；
/// - Fuel 指令预算 + 线性内存硬上限 + 墙钟超时 + 解析/执行全边界 panic 兜底。
#[derive(Debug, Clone)]
pub struct WasmPluginHost {
    limits: SandboxLimits,
}

impl Default for WasmPluginHost {
    fn default() -> Self {
        Self::new(SandboxLimits::default())
    }
}

impl WasmPluginHost {
    pub fn new(limits: SandboxLimits) -> Self {
        Self { limits }
    }

    pub fn limits(&self) -> &SandboxLimits {
        &self.limits
    }

    /// 检查 `.wasm` 模块合法性、零导入约束、ABI v1 导出并读取/验证嵌入的 [`PluginManifest`]。
    pub fn inspect_wasm(&self, wasm_bytes: &[u8]) -> Result<PluginManifest, PluginError> {
        let bytes = wasm_bytes.to_vec();
        let limits = self.limits.clone();
        run_bounded_thread(limits.wall_timeout, move || {
            catch_sandbox_panic(|| inspect_wasm_inner(&bytes, &limits))
        })
    }

    /// 在全新隔离实例中调用 `aa4c_handle(ptr, len) -> i64`，返回经校验的意图列表。
    pub fn invoke(
        &self,
        wasm_bytes: &[u8],
        event_json: &Value,
    ) -> Result<Vec<PluginIntent>, PluginError> {
        let input_bytes = serde_json::to_vec(event_json)
            .map_err(|e| PluginError::InvalidOutput(format!("encode event json: {e}")))?;
        if input_bytes.len() > self.limits.max_output_bytes {
            return Err(PluginError::InvalidOutput(
                "plugin input JSON exceeds sandbox buffer limit".to_string(),
            ));
        }
        let bytes = wasm_bytes.to_vec();
        let limits = self.limits.clone();
        run_bounded_thread(limits.wall_timeout, move || {
            catch_sandbox_panic(|| invoke_wasm_inner(&bytes, &input_bytes, &limits))
        })
    }
}

fn run_bounded_thread<T, F>(timeout: Duration, job: F) -> Result<T, PluginError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, PluginError> + Send + 'static,
{
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("aa4c-wasm-sandbox".to_string())
        .spawn(move || {
            let res = job();
            let _ = tx.send(res);
        })
        .map_err(|e| PluginError::SandboxPanic(format!("spawn sandbox thread failed: {e}")))?;

    match rx.recv_timeout(timeout) {
        Ok(res) => res,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Err(PluginError::Timeout),
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => Err(PluginError::SandboxPanic(
            "sandbox worker terminated unexpectedly".to_string(),
        )),
    }
}

fn catch_sandbox_panic<T, F>(f: F) -> Result<T, PluginError>
where
    F: FnOnce() -> Result<T, PluginError>,
{
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(res) => res,
        Err(payload) => {
            let msg = payload
                .downcast_ref::<&str>()
                .copied()
                .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
                .unwrap_or("unknown wasm sandbox panic");
            Err(PluginError::SandboxPanic(msg.to_string()))
        }
    }
}

fn build_engine() -> Engine {
    let mut cfg = Config::default();
    cfg.consume_fuel(true);
    Engine::new(&cfg)
}

fn compile_and_check_zero_imports(
    engine: &Engine,
    wasm_bytes: &[u8],
    limits: &SandboxLimits,
) -> Result<Module, PluginError> {
    if wasm_bytes.is_empty() {
        return Err(PluginError::InvalidModule("empty wasm module".to_string()));
    }
    if wasm_bytes.len() > limits.max_module_bytes {
        return Err(PluginError::ModuleTooLarge {
            size: wasm_bytes.len(),
            max: limits.max_module_bytes,
        });
    }
    let module =
        Module::new(engine, wasm_bytes).map_err(|e| PluginError::InvalidModule(e.to_string()))?;

    // 硬边界（ADR 0008）：宿主不提供任何导入函数，模块只要声明任意导入立即拒载。
    if let Some(import) = module.imports().next() {
        return Err(PluginError::ImportsForbidden(format!(
            "{}.{}",
            import.module(),
            import.name()
        )));
    }
    Ok(module)
}

fn new_limited_store(
    engine: &Engine,
    limits: &SandboxLimits,
) -> Result<Store<SandboxState>, PluginError> {
    let store_limits = StoreLimitsBuilder::new()
        .memory_size(limits.max_memory_bytes)
        .memories(1)
        .tables(4)
        .instances(1)
        .build();
    let mut store = Store::new(
        engine,
        SandboxState {
            limits: store_limits,
        },
    );
    store.limiter(|state| &mut state.limits);
    store
        .set_fuel(limits.max_fuel)
        .map_err(|e| PluginError::InvalidModule(format!("set fuel failed: {e}")))?;
    Ok(store)
}

fn instantiate_fresh(
    engine: &Engine,
    module: &Module,
    limits: &SandboxLimits,
) -> Result<(Store<SandboxState>, wasmi::Instance), PluginError> {
    let mut store = new_limited_store(engine, limits)?;
    let linker = Linker::<SandboxState>::new(engine);
    let instance = linker
        .instantiate_and_start(&mut store, module)
        .map_err(|e| classify_wasmi_error(&store, e))?;
    Ok((store, instance))
}

fn inspect_wasm_inner(
    wasm_bytes: &[u8],
    limits: &SandboxLimits,
) -> Result<PluginManifest, PluginError> {
    let engine = build_engine();
    let module = compile_and_check_zero_imports(&engine, wasm_bytes, limits)?;
    let (mut store, instance) = instantiate_fresh(&engine, &module, limits)?;

    let memory = instance
        .get_memory(&store, "memory")
        .ok_or(PluginError::MissingExport("memory"))?;
    let abi_fn: TypedFunc<(), i32> = instance
        .get_typed_func(&store, "aa4c_abi_version")
        .map_err(|_| PluginError::MissingExport("aa4c_abi_version"))?;
    let _: TypedFunc<i32, i32> = instance
        .get_typed_func(&store, "aa4c_alloc")
        .map_err(|_| PluginError::MissingExport("aa4c_alloc"))?;
    let manifest_fn: TypedFunc<(), i64> = instance
        .get_typed_func(&store, "aa4c_manifest")
        .map_err(|_| PluginError::MissingExport("aa4c_manifest"))?;
    let _: TypedFunc<(i32, i32), i64> = instance
        .get_typed_func(&store, "aa4c_handle")
        .map_err(|_| PluginError::MissingExport("aa4c_handle"))?;

    let abi_ver = abi_fn
        .call(&mut store, ())
        .map_err(|e| classify_wasmi_error(&store, e))?;
    if abi_ver != PLUGIN_ABI_VERSION {
        return Err(PluginError::UnsupportedAbi(abi_ver));
    }

    let packed = manifest_fn
        .call(&mut store, ())
        .map_err(|e| classify_wasmi_error(&store, e))?;
    let raw = read_packed_slice(&store, &memory, packed, limits.max_manifest_bytes)?;
    let manifest: PluginManifest = serde_json::from_slice(&raw)
        .map_err(|e| PluginError::InvalidManifest(format!("parse manifest json: {e}")))?;
    manifest.validate()?;
    Ok(manifest)
}

fn invoke_wasm_inner(
    wasm_bytes: &[u8],
    input_bytes: &[u8],
    limits: &SandboxLimits,
) -> Result<Vec<PluginIntent>, PluginError> {
    let engine = build_engine();
    let module = compile_and_check_zero_imports(&engine, wasm_bytes, limits)?;
    let (mut store, instance) = instantiate_fresh(&engine, &module, limits)?;

    let memory = instance
        .get_memory(&store, "memory")
        .ok_or(PluginError::MissingExport("memory"))?;
    let abi_fn: TypedFunc<(), i32> = instance
        .get_typed_func(&store, "aa4c_abi_version")
        .map_err(|_| PluginError::MissingExport("aa4c_abi_version"))?;
    let alloc_fn: TypedFunc<i32, i32> = instance
        .get_typed_func(&store, "aa4c_alloc")
        .map_err(|_| PluginError::MissingExport("aa4c_alloc"))?;
    let handle_fn: TypedFunc<(i32, i32), i64> = instance
        .get_typed_func(&store, "aa4c_handle")
        .map_err(|_| PluginError::MissingExport("aa4c_handle"))?;

    let abi_ver = abi_fn
        .call(&mut store, ())
        .map_err(|e| classify_wasmi_error(&store, e))?;
    if abi_ver != PLUGIN_ABI_VERSION {
        return Err(PluginError::UnsupportedAbi(abi_ver));
    }

    let in_len_i32 = i32::try_from(input_bytes.len())
        .map_err(|_| PluginError::InvalidOutput("input length exceeds i32".to_string()))?;
    let in_ptr_i32 = alloc_fn
        .call(&mut store, in_len_i32)
        .map_err(|e| classify_wasmi_error(&store, e))?;
    if in_ptr_i32 < 0 {
        return Err(PluginError::InvalidOutput(
            "aa4c_alloc returned negative pointer".to_string(),
        ));
    }
    let in_ptr = usize::try_from(in_ptr_i32)
        .map_err(|_| PluginError::InvalidOutput("invalid guest alloc pointer".to_string()))?;
    let end = in_ptr
        .checked_add(input_bytes.len())
        .ok_or_else(|| PluginError::InvalidOutput("guest alloc pointer overflow".to_string()))?;
    let mem_len = memory.data(&store).len();
    if end > mem_len {
        return Err(PluginError::InvalidOutput(format!(
            "guest alloc out of linear memory bounds ({in_ptr}..{end} > {mem_len})"
        )));
    }
    memory
        .write(&mut store, in_ptr, input_bytes)
        .map_err(|e| PluginError::InvalidOutput(format!("write guest input failed: {e}")))?;

    let packed = handle_fn
        .call(&mut store, (in_ptr_i32, in_len_i32))
        .map_err(|e| classify_wasmi_error(&store, e))?;
    let out_raw = read_packed_slice(&store, &memory, packed, limits.max_output_bytes)?;
    let intents: Vec<PluginIntent> = serde_json::from_slice(&out_raw).map_err(|e| {
        PluginError::InvalidOutput(format!("plugin output is not valid intent JSON: {e}"))
    })?;
    validate_intents(&intents)?;
    Ok(intents)
}

/// 解包 ABI v1 的 `(len << 32) | ptr` 返回值并做溢出、上限与线性内存边界检查。
fn read_packed_slice(
    store: &Store<SandboxState>,
    memory: &wasmi::Memory,
    packed: i64,
    max_len: usize,
) -> Result<Vec<u8>, PluginError> {
    let bits = packed as u64;
    let ptr_u64 = bits & 0xFFFF_FFFF;
    let len_u64 = bits >> 32;
    let ptr = usize::try_from(ptr_u64)
        .map_err(|_| PluginError::InvalidOutput("packed pointer overflow".to_string()))?;
    let len = usize::try_from(len_u64)
        .map_err(|_| PluginError::InvalidOutput("packed length overflow".to_string()))?;
    if len > max_len {
        return Err(PluginError::InvalidOutput(format!(
            "plugin slice exceeds limit: {len} > {max_len}"
        )));
    }
    let end = ptr
        .checked_add(len)
        .ok_or_else(|| PluginError::InvalidOutput("pointer + length overflow".to_string()))?;
    let mem = memory.data(store);
    let Some(slice) = mem.get(ptr..end) else {
        return Err(PluginError::InvalidOutput(format!(
            "plugin slice out of bounds: {ptr}..{end} > {}",
            mem.len()
        )));
    };
    Ok(slice.to_vec())
}

fn classify_wasmi_error(store: &Store<SandboxState>, err: wasmi::Error) -> PluginError {
    if store.get_fuel().ok() == Some(0) {
        return PluginError::FuelExhausted;
    }
    let msg = err.to_string();
    let lower = msg.to_ascii_lowercase();
    if lower.contains("out of fuel") {
        PluginError::FuelExhausted
    } else if lower.contains("memory")
        && (lower.contains("limit") || lower.contains("grow") || lower.contains("exceed"))
    {
        PluginError::MemoryLimitExceeded
    } else {
        PluginError::Trap(msg)
    }
}
