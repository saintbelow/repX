// Ported from Ghidra 12.0.3's action.hh and action.cc (Apache-2.0); see
// third_party/ghidra/NOTICE.
//! The action framework: actions grouped and repeated until nothing
//! changes, and pools of rules applied to every op. The decompiler's
//! whole process is one tree of these (`coreaction::universal_action`),
//! cut down to the groups an analysis wants, as Ghidra's
//! `ActionDatabase` does.

use crate::coreaction::Leaf;
use crate::funcdata::{Funcdata, Result};
use crate::ir::OpId;
use crate::ruleaction::Rule;

pub const RULE_REPEATAPPLY: u32 = 4;
pub const RULE_ONCEPERFUNC: u32 = 8;
pub const RULE_ONEACTPERFUNC: u32 = 16;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Status {
    Start,
    Repeat,
    Mid,
    End,
}

pub enum Kind {
    Group(Vec<Action>, usize),
    Restart(Vec<Action>, usize, i32, i32),
    Pool(Vec<Rule>, Option<OpId>, usize),
    Leaf(Leaf),
}

/// One action (`Action`, `ActionGroup`, `ActionRestartGroup`,
/// `ActionPool`).
pub struct Action {
    pub name: String,
    pub group: String,
    pub flags: u32,
    status: Status,
    pub count: i32,
    lcount: i32,
    pub kind: Kind,
}

impl Action {
    pub fn leaf(flags: u32, name: &str, group: &str, leaf: Leaf) -> Action {
        Action {
            name: name.into(),
            group: group.into(),
            flags,
            status: Status::Start,
            count: 0,
            lcount: 0,
            kind: Kind::Leaf(leaf),
        }
    }
    pub fn group(flags: u32, name: &str, list: Vec<Action>) -> Action {
        Action {
            name: name.into(),
            group: String::new(),
            flags,
            status: Status::Start,
            count: 0,
            lcount: 0,
            kind: Kind::Group(list, 0),
        }
    }
    pub fn restart(flags: u32, name: &str, max: i32, list: Vec<Action>) -> Action {
        Action {
            name: name.into(),
            group: String::new(),
            flags,
            status: Status::Start,
            count: 0,
            lcount: 0,
            kind: Kind::Restart(list, 0, 0, max),
        }
    }
    pub fn pool(flags: u32, name: &str, rules: Vec<Rule>) -> Action {
        Action {
            name: name.into(),
            group: String::new(),
            flags,
            status: Status::Start,
            count: 0,
            lcount: 0,
            kind: Kind::Pool(rules, None, 0),
        }
    }

    /// As `clone(grouplist)`: keep only members of the given groups,
    /// dropping groups and pools left empty.
    pub fn select(self, groups: &[&str]) -> Option<Action> {
        let Action {
            name,
            group,
            flags,
            kind,
            ..
        } = self;
        let kind = match kind {
            Kind::Leaf(l) => {
                if !groups.contains(&group.as_str()) {
                    return None;
                }
                Kind::Leaf(l)
            }
            Kind::Group(list, _) => {
                let l: Vec<Action> = list.into_iter().filter_map(|a| a.select(groups)).collect();
                if l.is_empty() {
                    return None;
                }
                Kind::Group(l, 0)
            }
            Kind::Restart(list, _, _, max) => {
                let l: Vec<Action> = list.into_iter().filter_map(|a| a.select(groups)).collect();
                if l.is_empty() {
                    return None;
                }
                Kind::Restart(l, 0, 0, max)
            }
            Kind::Pool(rules, _, _) => {
                let r: Vec<Rule> = rules
                    .into_iter()
                    .filter(|r| groups.contains(&r.group()))
                    .collect();
                if r.is_empty() {
                    return None;
                }
                Kind::Pool(r, None, 0)
            }
        };
        Some(Action {
            name,
            group,
            flags,
            status: Status::Start,
            count: 0,
            lcount: 0,
            kind,
        })
    }

    /// Keep only the members up to and including the first one called
    /// `name` (a development aid: the state part of the way through).
    pub fn truncate_after(&mut self, name: &str) {
        if let Kind::Group(l, _) | Kind::Restart(l, _, _, _) = &mut self.kind {
            if let Some(k) = l.iter().position(|a| a.name == name) {
                l.truncate(k + 1);
            }
        }
    }

    /// Put a [`Leaf::StageStop`] right after the first action called
    /// `name` (depth first), so the tree breaks off the `nth` time it gets
    /// there. Returns whether `name` was found.
    pub fn stop_after_nth(&mut self, name: &str, nth: i32) -> bool {
        if let Kind::Group(l, _) | Kind::Restart(l, _, _, _) = &mut self.kind {
            for k in 0..l.len() {
                if l[k].name == name {
                    let stop = Leaf::StageStop {
                        left: nth,
                        initial: nth,
                    };
                    l.insert(k + 1, Action::leaf(0, "stagestop", "base", stop));
                    return true;
                }
                if l[k].stop_after_nth(name, nth) {
                    return true;
                }
            }
        }
        false
    }

    /// The names of a group's members.
    pub fn member_names(&self) -> Vec<String> {
        match &self.kind {
            Kind::Group(l, _) | Kind::Restart(l, _, _, _) => {
                l.iter().map(|a| a.name.clone()).collect()
            }
            _ => Vec::new(),
        }
    }

    /// As `Action::reset` and its overrides.
    pub fn reset(&mut self, fd: &mut Funcdata) {
        self.status = Status::Start;
        match &mut self.kind {
            Kind::Group(l, _) => {
                for a in l.iter_mut() {
                    a.reset(fd);
                }
            }
            Kind::Restart(l, _, cur, _) => {
                *cur = 0;
                for a in l.iter_mut() {
                    a.reset(fd);
                }
            }
            Kind::Pool(rules, _, _) => {
                for r in rules.iter_mut() {
                    r.reset(fd);
                }
            }
            Kind::Leaf(l) => l.reset(fd),
        }
    }

    /// As `Action::perform`.
    pub fn perform(&mut self, fd: &mut Funcdata) -> Result<i32> {
        loop {
            match self.status {
                Status::Start => {
                    self.count = 0;
                    self.lcount = self.count;
                }
                Status::Repeat => self.lcount = self.count,
                Status::Mid => {}
                Status::End => return Ok(0),
            }
            let res = self.apply(fd)?;
            if res < 0 {
                self.status = Status::Mid;
                return Ok(res);
            }
            self.status = Status::Repeat;
            if !(self.lcount < self.count && self.flags & RULE_REPEATAPPLY != 0) {
                break;
            }
        }
        if self.flags & (RULE_ONCEPERFUNC | RULE_ONEACTPERFUNC) != 0 {
            if self.count > 0 || self.flags & RULE_ONCEPERFUNC != 0 {
                self.status = Status::End;
            } else {
                self.status = Status::Start;
            }
        } else {
            self.status = Status::Start;
        }
        Ok(self.count)
    }

    fn apply(&mut self, fd: &mut Funcdata) -> Result<i32> {
        let mid = self.status == Status::Mid;
        let count = &mut self.count;
        match &mut self.kind {
            Kind::Leaf(l) => l.apply(fd, count),
            Kind::Group(list, state) => group_apply(list, state, mid, fd, count),
            Kind::Restart(list, state, curstart, max) => {
                if *curstart == -1 {
                    return Ok(0);
                }
                loop {
                    let res = group_apply(list, state, mid, fd, count)?;
                    if res != 0 {
                        return Ok(res);
                    }
                    if !fd.has_restart_pending() {
                        *curstart = -1;
                        return Ok(0);
                    }
                    if fd.is_jumptable_recovery_on() {
                        return Ok(0);
                    }
                    *curstart += 1;
                    if *curstart > *max {
                        fd.warning_header("Exceeded maximum restarts with more pending");
                        *curstart = -1;
                        return Ok(0);
                    }
                    fd.clear_for_restart();
                    for a in list.iter_mut() {
                        a.reset(fd);
                    }
                }
            }
            Kind::Pool(rules, op_state, rule_index) => {
                pool_apply(rules, op_state, rule_index, mid, fd, count)
            }
        }
    }
}

fn group_apply(
    list: &mut [Action],
    state: &mut usize,
    mid: bool,
    fd: &mut Funcdata,
    count: &mut i32,
) -> Result<i32> {
    if !mid {
        *state = 0;
    }
    while *state < list.len() {
        let res = list[*state].perform(fd)?;
        if res > 0 {
            *count += res;
        } else if res < 0 {
            return Ok(-1);
        }
        *state += 1;
    }
    Ok(0)
}

/// As `ActionPool::apply` and `processOp`: every op in sequence order,
/// each rule registered for its opcode.
fn pool_apply(
    rules: &mut [Rule],
    op_state: &mut Option<OpId>,
    rule_index: &mut usize,
    mid: bool,
    fd: &mut Funcdata,
    count: &mut i32,
) -> Result<i32> {
    if !mid {
        *op_state = fd.obank.optree.values().next().copied();
        *rule_index = 0;
    }
    while let Some(op) = *op_state {
        let key = fd.op(op).start;
        let next_of = |fd: &Funcdata| {
            use std::ops::Bound::{Excluded, Unbounded};
            fd.obank
                .optree
                .range((Excluded(key), Unbounded))
                .next()
                .map(|(_, v)| *v)
        };
        if fd.op(op).is_dead() {
            *op_state = next_of(fd);
            fd.op_dead_and_gone(op);
            *rule_index = 0;
            continue;
        }
        let mut opc = fd.op(op).opcode;
        loop {
            let applicable: Vec<usize> = rules
                .iter()
                .enumerate()
                .filter(|(_, r)| r.ops().contains(&opc))
                .map(|(k, _)| k)
                .collect();
            if *rule_index >= applicable.len() {
                break;
            }
            let rk = applicable[*rule_index];
            *rule_index += 1;
            let res = rules[rk].apply_op(op, fd)?;
            if res > 0 {
                *count += res;
                if fd.op(op).is_dead() {
                    break;
                }
                if opc != fd.op(op).opcode {
                    opc = fd.op(op).opcode;
                    *rule_index = 0;
                }
            } else if opc != fd.op(op).opcode {
                opc = fd.op(op).opcode;
                *rule_index = 0;
            }
        }
        *op_state = next_of(fd);
        *rule_index = 0;
    }
    Ok(0)
}
