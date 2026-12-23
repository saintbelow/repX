// Ported from Ghidra 12.0.3's ruleaction.hh and ruleaction.cc (Apache-2.0);
// see third_party/ghidra/NOTICE.
//! Rules: small rewrites of the data flow, each registered for the opcodes
//! it looks at and applied by an action pool to every op.
//!
//! The rules of Ghidra's pools are listed in `coreaction::universal_action`
//! by name and group; each is ported here as it is reached. A rule not yet
//! ported is recorded with [`RuleKind::NotPorted`], never applies, and is
//! listed by `Rule::ported`, so what is missing is plain.

use crate::funcdata::{Funcdata, Result};
use crate::ir::OpId;
use repx_core::pcode::Opcode;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RuleKind {
    NotPorted,
}

pub struct Rule {
    pub name: &'static str,
    group: &'static str,
    pub kind: RuleKind,
    ops: Vec<Opcode>,
}

impl Rule {
    pub fn new(name: &'static str, group: &'static str) -> Rule {
        Rule {
            name,
            group,
            kind: RuleKind::NotPorted,
            ops: Vec::new(),
        }
    }
    pub fn group(&self) -> &str {
        self.group
    }
    pub fn ops(&self) -> &[Opcode] {
        &self.ops
    }
    pub fn ported(&self) -> bool {
        self.kind != RuleKind::NotPorted
    }
    pub fn reset(&mut self, _fd: &mut Funcdata) {}
    pub fn apply_op(&mut self, _op: OpId, _fd: &mut Funcdata) -> Result<i32> {
        match self.kind {
            RuleKind::NotPorted => Ok(0),
        }
    }
}
