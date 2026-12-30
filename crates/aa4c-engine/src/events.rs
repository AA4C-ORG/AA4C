use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use aa4c_types::Event;
use serde_json::Value;
use tokio::sync::broadcast;

const ASYNC_BROADCAST_CAPACITY: usize = 1024;

/// 事件总线：支持同步 `mpsc` 与异步 `broadcast` 两类订阅者。
///
/// - 同步订阅者丢弃接收端后自动清理；
/// - 异步广播采用有界队列（1024 条），慢消费者自动跳过滞后事件，不拖垮引擎。
#[derive(Debug)]
pub(crate) struct EventBus {
    subscribers: Mutex<Vec<Sender<Event>>>,
    async_tx: broadcast::Sender<Event>,
}

impl Default for EventBus {
    fn default() -> Self {
        let (async_tx, _) = broadcast::channel(ASYNC_BROADCAST_CAPACITY);
        Self {
            subscribers: Mutex::new(Vec::new()),
            async_tx,
        }
    }
}

impl EventBus {
    pub(crate) fn subscribe(&self) -> Receiver<Event> {
        let (tx, rx) = channel();
        self.subscribers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(tx);
        rx
    }

    pub(crate) fn subscribe_async(&self) -> broadcast::Receiver<Event> {
        self.async_tx.subscribe()
    }

    pub(crate) fn publish(&self, kind: &str, data: Value) {
        let at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0);
        let event = Event {
            kind: kind.to_string(),
            at,
            data,
        };
        let _ = self.async_tx.send(event.clone());
        self.subscribers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|tx| tx.send(event.clone()).is_ok());
    }
}
