//! The seed of repX's IR / control-flow graph.
//!
//! This is deliberately a small, disassembler-agnostic scaffold: a typed
//! control-flow graph of basic blocks connected by classified edges, plus a
//! Graphviz `to_dot()` exporter so a graph can be visualized today. A real
//! lifter (per-architecture decode -> normalized IR) will populate these blocks
//! with instructions and SSA values later; the shape it plugs into lives here.

use std::collections::BTreeMap;

/// Identifier for a basic block within one [`Cfg`].
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct BlockId(pub u32);

/// How control reaches one block from another.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EdgeKind {
    /// Straight-line fallthrough to the next block.
    Fallthrough,
    /// Unconditional jump.
    Jump,
    /// Conditional branch taken.
    BranchTaken,
    /// Conditional branch not taken.
    BranchNotTaken,
    /// Call to a subroutine.
    Call,
    /// Return edge back to caller context.
    Return,
}

/// One control-flow edge.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Edge {
    pub to: BlockId,
    pub kind: EdgeKind,
}

/// A straight-line run of instructions ending in exactly one control transfer.
///
/// `instructions` is a placeholder list of decoded mnemonics until the lifter
/// lands; `start_addr` anchors the block to the original binary.
#[derive(Clone, Debug)]
pub struct BasicBlock {
    pub id: BlockId,
    pub start_addr: u64,
    pub instructions: Vec<String>,
    pub successors: Vec<Edge>,
}

impl BasicBlock {
    fn new(id: BlockId, start_addr: u64) -> Self {
        BasicBlock {
            id,
            start_addr,
            instructions: Vec::new(),
            successors: Vec::new(),
        }
    }
}

/// A control-flow graph for a single function/region.
#[derive(Clone, Debug, Default)]
pub struct Cfg {
    pub name: String,
    blocks: BTreeMap<BlockId, BasicBlock>,
    entry: Option<BlockId>,
    next_id: u32,
}

impl Cfg {
    /// Create an empty CFG with a display name.
    pub fn new(name: impl Into<String>) -> Self {
        Cfg {
            name: name.into(),
            blocks: BTreeMap::new(),
            entry: None,
            next_id: 0,
        }
    }

    /// Add a block starting at `start_addr`; the first block added is the entry.
    pub fn add_block(&mut self, start_addr: u64) -> BlockId {
        let id = BlockId(self.next_id);
        self.next_id += 1;
        self.blocks.insert(id, BasicBlock::new(id, start_addr));
        if self.entry.is_none() {
            self.entry = Some(id);
        }
        id
    }

    /// Append a decoded instruction (mnemonic text) to a block.
    pub fn push_instruction(&mut self, block: BlockId, text: impl Into<String>) {
        if let Some(b) = self.blocks.get_mut(&block) {
            b.instructions.push(text.into());
        }
    }

    /// Connect `from -> to` with an edge of the given kind.
    pub fn connect(&mut self, from: BlockId, to: BlockId, kind: EdgeKind) {
        if let Some(b) = self.blocks.get_mut(&from) {
            b.successors.push(Edge { to, kind });
        }
    }

    /// The entry block, if any blocks exist.
    pub fn entry(&self) -> Option<BlockId> {
        self.entry
    }

    /// Number of basic blocks.
    pub fn block_count(&self) -> usize {
        self.blocks.len()
    }

    /// Total number of edges across all blocks.
    pub fn edge_count(&self) -> usize {
        self.blocks.values().map(|b| b.successors.len()).sum()
    }

    /// Iterate blocks in id order.
    pub fn blocks(&self) -> impl Iterator<Item = &BasicBlock> {
        self.blocks.values()
    }

    /// Cyclomatic complexity `E - N + 2` (single connected component assumed).
    ///
    /// A quick structural difficulty metric familiar from RE tooling.
    pub fn cyclomatic_complexity(&self) -> i64 {
        if self.blocks.is_empty() {
            return 0;
        }
        self.edge_count() as i64 - self.block_count() as i64 + 2
    }

    /// Export the graph as Graphviz DOT for rendering with `dot -Tpng`.
    pub fn to_dot(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("digraph \"{}\" {{\n", escape(&self.name)));
        out.push_str("  node [shape=box, fontname=\"monospace\"];\n");
        for b in self.blocks.values() {
            let mut label = format!("block {} @ 0x{:x}", b.id.0, b.start_addr);
            for ins in &b.instructions {
                label.push_str("\\l");
                label.push_str(&escape(ins));
            }
            if !b.instructions.is_empty() {
                label.push_str("\\l");
            }
            let mark = if Some(b.id) == self.entry {
                ", style=filled, fillcolor=\"#e8f0ff\""
            } else {
                ""
            };
            out.push_str(&format!(
                "  b{} [label=\"{}\"{}];\n",
                b.id.0,
                escape(&label),
                mark
            ));
        }
        for b in self.blocks.values() {
            for e in &b.successors {
                out.push_str(&format!(
                    "  b{} -> b{} [label=\"{}\"];\n",
                    b.id.0,
                    e.to.0,
                    edge_label(e.kind)
                ));
            }
        }
        out.push_str("}\n");
        out
    }
}

fn edge_label(k: EdgeKind) -> &'static str {
    match k {
        EdgeKind::Fallthrough => "fall",
        EdgeKind::Jump => "jmp",
        EdgeKind::BranchTaken => "true",
        EdgeKind::BranchNotTaken => "false",
        EdgeKind::Call => "call",
        EdgeKind::Return => "ret",
    }
}

/// Escape characters that would break a DOT label/string.
fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\l"),
            _ => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a small diamond CFG: entry -> {a,b} -> merge.
    fn diamond() -> Cfg {
        let mut g = Cfg::new("diamond");
        let e = g.add_block(0x1000);
        let a = g.add_block(0x1010);
        let b = g.add_block(0x1020);
        let m = g.add_block(0x1030);
        g.push_instruction(e, "cmp x0, #0");
        g.push_instruction(e, "b.eq b2");
        g.connect(e, a, EdgeKind::BranchNotTaken);
        g.connect(e, b, EdgeKind::BranchTaken);
        g.connect(a, m, EdgeKind::Jump);
        g.connect(b, m, EdgeKind::Fallthrough);
        g
    }

    #[test]
    fn counts_and_entry() {
        let g = diamond();
        assert_eq!(g.block_count(), 4);
        assert_eq!(g.edge_count(), 4);
        assert_eq!(g.entry(), Some(BlockId(0)));
    }

    #[test]
    fn cyclomatic_of_diamond_is_two() {
        // E - N + 2 = 4 - 4 + 2 = 2 (one real branch point).
        assert_eq!(diamond().cyclomatic_complexity(), 2);
    }

    #[test]
    fn dot_contains_nodes_and_edges() {
        let dot = diamond().to_dot();
        assert!(dot.starts_with("digraph \"diamond\""));
        assert!(dot.contains("b0 -> b1"));
        assert!(dot.contains("b3"));
        assert!(dot.contains("cmp x0, #0"));
        assert!(dot.trim_end().ends_with('}'));
    }

    #[test]
    fn empty_graph_is_well_formed() {
        let g = Cfg::new("empty");
        assert_eq!(g.cyclomatic_complexity(), 0);
        assert!(g.to_dot().contains("digraph \"empty\""));
    }
}
