//! trnX node-network skeleton.
//!
//! `repX` is the mainframe; `trnX` is the interconnected network of worker nodes
//! (workstations, Raspberry Pis, cloud runners) that share analysis work and a
//! growing library of results. This crate is the **in-memory control plane**:
//! nodes register, advertise capabilities, send heartbeats, and the mainframe
//! selects a worker for a job.
//!
//! Deliberately out of scope for now (documented so nobody assumes it exists):
//! the network transport, authentication, node discovery, and the distributed
//! library/replication. Those are tracked in `docs/ROADMAP.md`. Keeping this an
//! honest local model first means the scheduling logic can be tested without a
//! network.

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// A capability a node can offer to the network.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Capability {
    /// Static analysis (format parsing, disassembly, CFG building).
    Static,
    /// Dynamic analysis / sandboxed execution.
    Dynamic,
    /// Local model inference (the repX assistant).
    Inference,
    /// Bulk storage for the shared analysis library.
    Storage,
}

/// Health state derived from the last heartbeat.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Health {
    Online,
    Stale,
    Offline,
}

/// A registered worker node.
#[derive(Clone, Debug)]
pub struct Node {
    pub id: String,
    pub label: String,
    pub capabilities: Vec<Capability>,
    /// Current job count; the scheduler prefers less-loaded nodes.
    pub active_jobs: u32,
    /// Unix-epoch seconds of the last heartbeat.
    pub last_seen: u64,
}

impl Node {
    fn health(&self, now: u64, stale_after: Duration, offline_after: Duration) -> Health {
        let age = now.saturating_sub(self.last_seen);
        if age >= offline_after.as_secs() {
            Health::Offline
        } else if age >= stale_after.as_secs() {
            Health::Stale
        } else {
            Health::Online
        }
    }
}

/// Error returned by registry operations.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum RegistryError {
    UnknownNode(String),
    DuplicateNode(String),
    NoEligibleNode(Capability),
}

impl std::fmt::Display for RegistryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RegistryError::UnknownNode(id) => write!(f, "unknown node: {id}"),
            RegistryError::DuplicateNode(id) => write!(f, "node already registered: {id}"),
            RegistryError::NoEligibleNode(cap) => {
                write!(f, "no online node offers capability {cap:?}")
            }
        }
    }
}

impl std::error::Error for RegistryError {}

/// The mainframe's view of the trnX network.
pub struct NodeRegistry {
    nodes: BTreeMap<String, Node>,
    stale_after: Duration,
    offline_after: Duration,
    clock: Box<dyn Fn() -> u64 + Send + Sync>,
}

impl Default for NodeRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl NodeRegistry {
    /// Create a registry using the real wall clock and default timeouts
    /// (stale after 30s, offline after 90s).
    pub fn new() -> Self {
        NodeRegistry {
            nodes: BTreeMap::new(),
            stale_after: Duration::from_secs(30),
            offline_after: Duration::from_secs(90),
            clock: Box::new(now_secs),
        }
    }

    /// Create a registry with an injectable clock (for deterministic tests).
    pub fn with_clock<F>(clock: F) -> Self
    where
        F: Fn() -> u64 + Send + Sync + 'static,
    {
        NodeRegistry {
            nodes: BTreeMap::new(),
            stale_after: Duration::from_secs(30),
            offline_after: Duration::from_secs(90),
            clock: Box::new(clock),
        }
    }

    /// Register a new node. Errors if the id is already present.
    pub fn register(
        &mut self,
        id: impl Into<String>,
        label: impl Into<String>,
        capabilities: Vec<Capability>,
    ) -> Result<(), RegistryError> {
        let id = id.into();
        if self.nodes.contains_key(&id) {
            return Err(RegistryError::DuplicateNode(id));
        }
        let now = (self.clock)();
        self.nodes.insert(
            id.clone(),
            Node {
                id,
                label: label.into(),
                capabilities,
                active_jobs: 0,
                last_seen: now,
            },
        );
        Ok(())
    }

    /// Record a heartbeat, refreshing the node's `last_seen` and job count.
    pub fn heartbeat(&mut self, id: &str, active_jobs: u32) -> Result<(), RegistryError> {
        let now = (self.clock)();
        let node = self
            .nodes
            .get_mut(id)
            .ok_or_else(|| RegistryError::UnknownNode(id.to_string()))?;
        node.last_seen = now;
        node.active_jobs = active_jobs;
        Ok(())
    }

    /// Remove a node from the registry.
    pub fn deregister(&mut self, id: &str) -> Result<(), RegistryError> {
        self.nodes
            .remove(id)
            .map(|_| ())
            .ok_or_else(|| RegistryError::UnknownNode(id.to_string()))
    }

    /// Health of a specific node.
    pub fn health(&self, id: &str) -> Option<Health> {
        let now = (self.clock)();
        self.nodes
            .get(id)
            .map(|n| n.health(now, self.stale_after, self.offline_after))
    }

    /// All nodes in id order, paired with current health.
    pub fn nodes(&self) -> Vec<(&Node, Health)> {
        let now = (self.clock)();
        self.nodes
            .values()
            .map(|n| (n, n.health(now, self.stale_after, self.offline_after)))
            .collect()
    }

    /// Count of nodes currently considered online.
    pub fn online_count(&self) -> usize {
        let now = (self.clock)();
        self.nodes
            .values()
            .filter(|n| n.health(now, self.stale_after, self.offline_after) == Health::Online)
            .count()
    }

    /// Pick the best online node offering `cap`, breaking ties by fewest active
    /// jobs, then least-recently-used, then id. Returns the chosen node id.
    pub fn pick_worker(&self, cap: Capability) -> Result<String, RegistryError> {
        let now = (self.clock)();
        self.nodes
            .values()
            .filter(|n| n.health(now, self.stale_after, self.offline_after) == Health::Online)
            .filter(|n| n.capabilities.contains(&cap))
            .min_by(|a, b| {
                a.active_jobs
                    .cmp(&b.active_jobs)
                    .then(a.last_seen.cmp(&b.last_seen))
                    .then(a.id.cmp(&b.id))
            })
            .map(|n| n.id.clone())
            .ok_or(RegistryError::NoEligibleNode(cap))
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;

    fn fixed_clock(t: Arc<AtomicU64>) -> impl Fn() -> u64 + Send + Sync + 'static {
        move || t.load(Ordering::SeqCst)
    }

    #[test]
    fn register_and_duplicate() {
        let mut r = NodeRegistry::new();
        assert!(r.register("n1", "pi", vec![Capability::Static]).is_ok());
        assert_eq!(
            r.register("n1", "pi again", vec![]),
            Err(RegistryError::DuplicateNode("n1".into()))
        );
    }

    #[test]
    fn heartbeat_unknown_errors() {
        let mut r = NodeRegistry::new();
        assert_eq!(
            r.heartbeat("ghost", 0),
            Err(RegistryError::UnknownNode("ghost".into()))
        );
    }

    #[test]
    fn health_transitions_with_clock() {
        let t = Arc::new(AtomicU64::new(1000));
        let mut r = NodeRegistry::with_clock(fixed_clock(t.clone()));
        r.register("n1", "box", vec![Capability::Static]).unwrap();
        assert_eq!(r.health("n1"), Some(Health::Online));
        t.store(1000 + 40, Ordering::SeqCst); // > 30s
        assert_eq!(r.health("n1"), Some(Health::Stale));
        t.store(1000 + 100, Ordering::SeqCst); // > 90s
        assert_eq!(r.health("n1"), Some(Health::Offline));
    }

    #[test]
    fn pick_worker_prefers_least_loaded_online_capable() {
        let t = Arc::new(AtomicU64::new(5000));
        let mut r = NodeRegistry::with_clock(fixed_clock(t.clone()));
        r.register("a", "a", vec![Capability::Static, Capability::Inference])
            .unwrap();
        r.register("b", "b", vec![Capability::Static]).unwrap();
        r.register("c", "c", vec![Capability::Dynamic]).unwrap();
        r.heartbeat("a", 5).unwrap();
        r.heartbeat("b", 2).unwrap();
        r.heartbeat("c", 0).unwrap();

        // b is less loaded than a for Static work.
        assert_eq!(r.pick_worker(Capability::Static).unwrap(), "b");
        // only a offers Inference.
        assert_eq!(r.pick_worker(Capability::Inference).unwrap(), "a");
        // nobody offers Storage.
        assert_eq!(
            r.pick_worker(Capability::Storage),
            Err(RegistryError::NoEligibleNode(Capability::Storage))
        );
    }

    #[test]
    fn offline_nodes_are_not_picked() {
        let t = Arc::new(AtomicU64::new(0));
        let mut r = NodeRegistry::with_clock(fixed_clock(t.clone()));
        r.register("stale", "s", vec![Capability::Static]).unwrap();
        t.store(1000, Ordering::SeqCst); // stale node now far in the past
        r.register("fresh", "f", vec![Capability::Static]).unwrap();
        r.heartbeat("fresh", 9).unwrap();
        assert_eq!(r.pick_worker(Capability::Static).unwrap(), "fresh");
        assert_eq!(r.online_count(), 1);
    }
}
