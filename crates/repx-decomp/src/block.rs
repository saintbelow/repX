// Ported from Ghidra 12.0.3's block.hh and block.cc (Apache-2.0); see
// third_party/ghidra/NOTICE.
//! Control-flow blocks: basic blocks, the graphs they form, and (later)
//! the structured blocks built over them. Blocks live in one arena per
//! function and refer to each other by [`BlockId`].

use crate::address::RangeList;
use crate::ir::{BlockId, OpList};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BlockType {
    Plain,
    Basic,
    Graph,
    Copy,
    Goto,
    MultiGoto,
    List,
    Condition,
    If,
    WhileDo,
    DoWhile,
    Switch,
    InfLoop,
}

// Block flags.
pub const F_GOTO_GOTO: u32 = 1;
pub const F_BREAK_GOTO: u32 = 2;
pub const F_CONTINUE_GOTO: u32 = 4;
pub const F_SWITCH_OUT: u32 = 0x10;
pub const F_UNSTRUCTURED_TARG: u32 = 0x20;
pub const F_MARK: u32 = 0x80;
pub const F_MARK2: u32 = 0x100;
pub const F_ENTRY_POINT: u32 = 0x200;
pub const F_INTERIOR_GOTOOUT: u32 = 0x400;
pub const F_INTERIOR_GOTOIN: u32 = 0x800;
pub const F_LABEL_BUMPUP: u32 = 0x1000;
pub const F_DONOTHING_LOOP: u32 = 0x2000;
pub const F_DEAD: u32 = 0x4000;
pub const F_WHILEDO_OVERFLOW: u32 = 0x8000;
pub const F_FLIP_PATH: u32 = 0x10000;
pub const F_JOINED_BLOCK: u32 = 0x20000;
pub const F_DUPLICATE_BLOCK: u32 = 0x40000;

// Edge flags.
pub const F_GOTO_EDGE: u32 = 1;
pub const F_LOOP_EDGE: u32 = 2;
pub const F_DEFAULTSWITCH_EDGE: u32 = 4;
pub const F_IRREDUCIBLE: u32 = 8;
pub const F_TREE_EDGE: u32 = 0x10;
pub const F_FORWARD_EDGE: u32 = 0x20;
pub const F_CROSS_EDGE: u32 = 0x40;
pub const F_BACK_EDGE: u32 = 0x80;
pub const F_LOOP_EXIT_EDGE: u32 = 0x100;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BlockEdge {
    pub label: u32,
    pub point: BlockId,
    pub reverse_index: i32,
}

/// One block of any kind.
#[derive(Clone, Debug)]
pub struct FlowBlock {
    pub kind: BlockType,
    pub flags: u32,
    pub parent: Option<BlockId>,
    pub immed_dom: Option<BlockId>,
    pub copymap: Option<BlockId>,
    pub index: i32,
    pub visitcount: i32,
    pub numdesc: i32,
    pub intothis: Vec<BlockEdge>,
    pub outofthis: Vec<BlockEdge>,
    /// A graph's components.
    pub list: Vec<BlockId>,
    /// A basic block's ops.
    pub ops: OpList,
    /// A basic block's address ranges.
    pub cover: RangeList,
    /// A copy block's basic block.
    pub copy: Option<BlockId>,
    pub gone: bool,
}

impl FlowBlock {
    pub fn new(kind: BlockType) -> FlowBlock {
        FlowBlock {
            kind,
            flags: 0,
            parent: None,
            immed_dom: None,
            copymap: None,
            index: 0,
            visitcount: 0,
            numdesc: 0,
            intothis: Vec::new(),
            outofthis: Vec::new(),
            list: Vec::new(),
            ops: OpList::default(),
            cover: RangeList::default(),
            copy: None,
            gone: false,
        }
    }
    pub fn size_in(&self) -> usize {
        self.intothis.len()
    }
    pub fn size_out(&self) -> usize {
        self.outofthis.len()
    }
    pub fn get_in(&self, i: usize) -> BlockId {
        self.intothis[i].point
    }
    pub fn get_out(&self, i: usize) -> BlockId {
        self.outofthis[i].point
    }
    pub fn get_in_rev_index(&self, i: usize) -> i32 {
        self.intothis[i].reverse_index
    }
    pub fn get_out_rev_index(&self, i: usize) -> i32 {
        self.outofthis[i].reverse_index
    }
    pub fn get_false_out(&self) -> BlockId {
        self.outofthis[0].point
    }
    pub fn get_true_out(&self) -> BlockId {
        self.outofthis[1].point
    }
    pub fn is_mark(&self) -> bool {
        self.flags & F_MARK != 0
    }
    pub fn is_entry_point(&self) -> bool {
        self.flags & F_ENTRY_POINT != 0
    }
    pub fn is_switch_out(&self) -> bool {
        self.flags & F_SWITCH_OUT != 0
    }
    pub fn is_dead(&self) -> bool {
        self.flags & F_DEAD != 0
    }
    pub fn is_loop_in(&self, i: usize) -> bool {
        self.intothis[i].label & F_LOOP_EDGE != 0
    }
    pub fn is_loop_out(&self, i: usize) -> bool {
        self.outofthis[i].label & F_LOOP_EDGE != 0
    }
    pub fn is_back_edge_in(&self, i: usize) -> bool {
        self.intothis[i].label & F_BACK_EDGE != 0
    }
    pub fn is_back_edge_out(&self, i: usize) -> bool {
        self.outofthis[i].label & F_BACK_EDGE != 0
    }
    pub fn is_tree_edge_in(&self, i: usize) -> bool {
        self.intothis[i].label & F_TREE_EDGE != 0
    }
    pub fn is_irreducible_in(&self, i: usize) -> bool {
        self.intothis[i].label & F_IRREDUCIBLE != 0
    }
    pub fn is_irreducible_out(&self, i: usize) -> bool {
        self.outofthis[i].label & F_IRREDUCIBLE != 0
    }
    pub fn is_goto_in(&self, i: usize) -> bool {
        self.intothis[i].label & (F_IRREDUCIBLE | F_GOTO_EDGE) != 0
    }
    pub fn is_goto_out(&self, i: usize) -> bool {
        self.outofthis[i].label & (F_IRREDUCIBLE | F_GOTO_EDGE) != 0
    }
    pub fn is_default_branch(&self, i: usize) -> bool {
        self.outofthis[i].label & F_DEFAULTSWITCH_EDGE != 0
    }
    pub fn is_decision_out(&self, i: usize) -> bool {
        self.outofthis[i].label & (F_IRREDUCIBLE | F_BACK_EDGE | F_GOTO_EDGE) == 0
    }
    pub fn is_decision_in(&self, i: usize) -> bool {
        self.intothis[i].label & (F_IRREDUCIBLE | F_BACK_EDGE | F_GOTO_EDGE) == 0
    }
    pub fn is_loop_dag_out(&self, i: usize) -> bool {
        self.outofthis[i].label & (F_IRREDUCIBLE | F_BACK_EDGE | F_LOOP_EXIT_EDGE | F_GOTO_EDGE)
            == 0
    }
    pub fn is_loop_dag_in(&self, i: usize) -> bool {
        self.intothis[i].label & (F_IRREDUCIBLE | F_BACK_EDGE | F_LOOP_EXIT_EDGE | F_GOTO_EDGE) == 0
    }
    pub fn get_in_index(&self, bl: BlockId) -> i32 {
        self.intothis
            .iter()
            .position(|e| e.point == bl)
            .map_or(-1, |k| k as i32)
    }
    pub fn get_out_index(&self, bl: BlockId) -> i32 {
        self.outofthis
            .iter()
            .position(|e| e.point == bl)
            .map_or(-1, |k| k as i32)
    }
    pub fn has_loop_in(&self) -> bool {
        self.intothis.iter().any(|e| e.label & F_LOOP_EDGE != 0)
    }
    pub fn has_loop_out(&self) -> bool {
        self.outofthis.iter().any(|e| e.label & F_LOOP_EDGE != 0)
    }
}

/// Every block of a function.
#[derive(Clone, Debug, Default)]
pub struct Blocks {
    pub b: Vec<FlowBlock>,
}

impl Blocks {
    pub fn get(&self, id: BlockId) -> &FlowBlock {
        &self.b[id as usize]
    }
    pub fn get_mut(&mut self, id: BlockId) -> &mut FlowBlock {
        &mut self.b[id as usize]
    }
    pub fn alloc(&mut self, kind: BlockType) -> BlockId {
        self.b.push(FlowBlock::new(kind));
        (self.b.len() - 1) as BlockId
    }

    // --- Edges (FlowBlock's private edge methods) ---

    /// `this->addInEdge(b, lab)`: an edge from `b` into `this`.
    pub fn add_in_edge(&mut self, this: BlockId, b: BlockId, lab: u32) {
        let ourrev = self.get(b).outofthis.len() as i32;
        let brev = self.get(this).intothis.len() as i32;
        self.get_mut(this).intothis.push(BlockEdge {
            label: lab,
            point: b,
            reverse_index: ourrev,
        });
        self.get_mut(b).outofthis.push(BlockEdge {
            label: lab,
            point: this,
            reverse_index: brev,
        });
    }

    fn half_delete_in_edge(&mut self, this: BlockId, mut slot: usize) {
        while slot + 1 < self.get(this).intothis.len() {
            let next = self.get(this).intothis[slot + 1];
            self.get_mut(this).intothis[slot] = next;
            let p = next.point;
            self.get_mut(p).outofthis[next.reverse_index as usize].reverse_index -= 1;
            slot += 1;
        }
        self.get_mut(this).intothis.pop();
    }

    fn half_delete_out_edge(&mut self, this: BlockId, mut slot: usize) {
        while slot + 1 < self.get(this).outofthis.len() {
            let next = self.get(this).outofthis[slot + 1];
            self.get_mut(this).outofthis[slot] = next;
            let p = next.point;
            self.get_mut(p).intothis[next.reverse_index as usize].reverse_index -= 1;
            slot += 1;
        }
        self.get_mut(this).outofthis.pop();
    }

    pub fn remove_in_edge(&mut self, this: BlockId, slot: usize) {
        let e = self.get(this).intothis[slot];
        self.half_delete_in_edge(this, slot);
        self.half_delete_out_edge(e.point, e.reverse_index as usize);
    }

    pub fn remove_out_edge(&mut self, this: BlockId, slot: usize) {
        let e = self.get(this).outofthis[slot];
        self.half_delete_out_edge(this, slot);
        self.half_delete_in_edge(e.point, e.reverse_index as usize);
    }

    pub fn replace_in_edge(&mut self, this: BlockId, num: usize, b: BlockId) {
        let old = self.get(this).intothis[num];
        self.half_delete_out_edge(old.point, old.reverse_index as usize);
        let rev = self.get(b).outofthis.len() as i32;
        {
            let e = &mut self.get_mut(this).intothis[num];
            e.point = b;
            e.reverse_index = rev;
        }
        let label = self.get(this).intothis[num].label;
        self.get_mut(b).outofthis.push(BlockEdge {
            label,
            point: this,
            reverse_index: num as i32,
        });
    }

    pub fn replace_out_edge(&mut self, this: BlockId, num: usize, b: BlockId) {
        let old = self.get(this).outofthis[num];
        self.half_delete_in_edge(old.point, old.reverse_index as usize);
        let rev = self.get(b).intothis.len() as i32;
        {
            let e = &mut self.get_mut(this).outofthis[num];
            e.point = b;
            e.reverse_index = rev;
        }
        let label = self.get(this).outofthis[num].label;
        self.get_mut(b).intothis.push(BlockEdge {
            label,
            point: this,
            reverse_index: num as i32,
        });
    }

    pub fn replace_edges_thru(&mut self, this: BlockId, inn: usize, out: usize) {
        let ie = self.get(this).intothis[inn];
        let oe = self.get(this).outofthis[out];
        let (inb, inslot) = (ie.point, ie.reverse_index);
        let (outb, outslot) = (oe.point, oe.reverse_index);
        {
            let e = &mut self.get_mut(inb).outofthis[inslot as usize];
            e.point = outb;
            e.reverse_index = outslot;
        }
        {
            let e = &mut self.get_mut(outb).intothis[outslot as usize];
            e.point = inb;
            e.reverse_index = inslot;
        }
        self.half_delete_in_edge(this, inn);
        self.half_delete_out_edge(this, out);
    }

    pub fn swap_edges(&mut self, this: BlockId) {
        self.get_mut(this).outofthis.swap(0, 1);
        for k in 0..2 {
            let e = self.get(this).outofthis[k];
            self.get_mut(e.point).intothis[e.reverse_index as usize].reverse_index = k as i32;
        }
        self.get_mut(this).flags ^= F_FLIP_PATH;
    }

    pub fn set_out_edge_flag(&mut self, this: BlockId, i: usize, lab: u32) {
        let e = self.get(this).outofthis[i];
        self.get_mut(this).outofthis[i].label |= lab;
        self.get_mut(e.point).intothis[e.reverse_index as usize].label |= lab;
    }

    pub fn clear_out_edge_flag(&mut self, this: BlockId, i: usize, lab: u32) {
        let e = self.get(this).outofthis[i];
        self.get_mut(this).outofthis[i].label &= !lab;
        self.get_mut(e.point).intothis[e.reverse_index as usize].label &= !lab;
    }

    pub fn dominates(&self, this: BlockId, sub: BlockId) -> bool {
        let idx = self.get(this).index;
        let mut cur = Some(sub);
        while let Some(c) = cur {
            if idx > self.get(c).index {
                break;
            }
            if c == this {
                return true;
            }
            cur = self.get(c).immed_dom;
        }
        false
    }

    // --- Graphs ---

    pub fn add_block(&mut self, graph: BlockId, bl: BlockId) {
        let min = self.get(bl).index;
        if self.get(graph).list.is_empty() || min < self.get(graph).index {
            self.get_mut(graph).index = min;
        }
        self.get_mut(bl).parent = Some(graph);
        self.get_mut(graph).list.push(bl);
    }

    pub fn new_block_basic(&mut self, graph: BlockId) -> BlockId {
        let b = self.alloc(BlockType::Basic);
        self.add_block(graph, b);
        b
    }

    pub fn add_edge(&mut self, begin: BlockId, end: BlockId) {
        self.add_in_edge(end, begin, 0);
    }

    pub fn add_loop_edge(&mut self, begin: BlockId, outindex: usize) {
        self.set_out_edge_flag(begin, outindex, F_LOOP_EDGE);
    }

    pub fn remove_edge(&mut self, begin: BlockId, end: BlockId) {
        let i = self
            .get(end)
            .intothis
            .iter()
            .position(|e| e.point == begin)
            .unwrap_or(0);
        self.remove_in_edge(end, i);
    }

    pub fn switch_edge(&mut self, inb: BlockId, before: BlockId, after: BlockId) {
        for i in 0..self.get(inb).outofthis.len() {
            if self.get(inb).outofthis[i].point == before {
                self.replace_out_edge(inb, i, after);
            }
        }
    }

    pub fn move_out_edge(&mut self, blold: BlockId, slot: usize, blnew: BlockId) {
        let outbl = self.get(blold).get_out(slot);
        let i = self.get(blold).get_out_rev_index(slot) as usize;
        self.replace_in_edge(outbl, i, blnew);
    }

    pub fn remove_block(&mut self, graph: BlockId, bl: BlockId) {
        while !self.get(bl).intothis.is_empty() {
            let b = self.get(bl).get_in(0);
            self.remove_edge(b, bl);
        }
        while !self.get(bl).outofthis.is_empty() {
            let b = self.get(bl).get_out(0);
            self.remove_edge(bl, b);
        }
        let l = &mut self.get_mut(graph).list;
        if let Some(k) = l.iter().position(|x| *x == bl) {
            l.remove(k);
        }
        self.get_mut(bl).gone = true;
    }

    pub fn remove_from_flow(&mut self, bl: BlockId) {
        while !self.get(bl).outofthis.is_empty() {
            let n = self.get(bl).outofthis.len() - 1;
            let bbout = self.get(bl).get_out(n);
            self.remove_out_edge(bl, n);
            while !self.get(bl).intothis.is_empty() {
                let bbin = self.get(bl).get_in(0);
                let rev = self.get(bl).intothis[0].reverse_index as usize;
                self.replace_out_edge(bbin, rev, bbout);
            }
        }
    }

    pub fn remove_from_flow_split(&mut self, bl: BlockId, flipflow: bool) {
        if flipflow {
            self.replace_edges_thru(bl, 0, 1);
        } else {
            self.replace_edges_thru(bl, 1, 1);
        }
        self.replace_edges_thru(bl, 0, 0);
    }

    pub fn splice_block(&mut self, graph: BlockId, bl: BlockId) {
        let outbl = self.get(bl).get_out(0);
        let fl1 = self.get(bl).flags & (F_UNSTRUCTURED_TARG | F_ENTRY_POINT);
        let fl2 = self.get(outbl).flags & F_SWITCH_OUT;
        self.remove_out_edge(bl, 0);
        let szout = self.get(outbl).outofthis.len();
        for _ in 0..szout {
            self.move_out_edge(outbl, 0, bl);
        }
        self.remove_block(graph, outbl);
        self.get_mut(bl).flags = fl1 | fl2;
    }

    pub fn set_start_block(&mut self, graph: BlockId, bl: BlockId) {
        let first = self.get(graph).list[0];
        if self.get(first).flags & F_ENTRY_POINT != 0 {
            if bl == first {
                return;
            }
            self.get_mut(first).flags &= !F_ENTRY_POINT;
        }
        let l = &mut self.get_mut(graph).list;
        let i = l.iter().position(|x| *x == bl).unwrap_or(0);
        for j in (1..=i).rev() {
            l[j] = l[j - 1];
        }
        l[0] = bl;
        self.get_mut(bl).flags |= F_ENTRY_POINT;
    }

    pub fn start_block(&self, graph: BlockId) -> Option<BlockId> {
        let l = &self.get(graph).list;
        if l.is_empty() || self.get(l[0]).flags & F_ENTRY_POINT == 0 {
            return None;
        }
        Some(l[0])
    }

    pub fn clear_edge_flags(&mut self, graph: BlockId, fl: u32) {
        let fl = !fl;
        let list = self.get(graph).list.clone();
        for bl in list {
            let b = self.get_mut(bl);
            for e in b.intothis.iter_mut() {
                e.label &= fl;
            }
            for e in b.outofthis.iter_mut() {
                e.label &= fl;
            }
        }
    }

    fn create_virtual_root(&mut self, rootlist: &[BlockId]) -> BlockId {
        let newroot = self.alloc(BlockType::Plain);
        for &r in rootlist {
            self.add_in_edge(r, newroot, 0);
        }
        newroot
    }

    /// As `BlockGraph::findSpanningTree`.
    pub fn find_spanning_tree(
        &mut self,
        graph: BlockId,
        preorder: &mut Vec<BlockId>,
        rootlist: &mut Vec<BlockId>,
    ) -> Result<(), String> {
        let list = self.get(graph).list.clone();
        let n = list.len();
        if n == 0 {
            return Ok(());
        }
        let mut rpostorder: Vec<BlockId> = vec![0; n];
        for &b in &list {
            let bl = self.get_mut(b);
            bl.index = -1;
            bl.visitcount = -1;
            bl.copymap = Some(b);
            if bl.intothis.is_empty() {
                rootlist.push(b);
            }
        }
        if rootlist.len() > 1 {
            let last = rootlist.len() - 1;
            rootlist.swap(0, last);
        } else if rootlist.is_empty() {
            rootlist.push(list[0]);
        }
        let origrootpos = rootlist.len() - 1;
        for repeat in 0..2 {
            let mut extraroots = false;
            let mut rpostcount = n;
            let mut rootindex = 0usize;
            self.clear_edge_flags(graph, u32::MAX);
            let mut state: Vec<BlockId> = Vec::new();
            let mut istate: Vec<usize> = Vec::new();
            while preorder.len() < n {
                let mut startbl: Option<BlockId> = None;
                while rootindex < rootlist.len() {
                    let s = rootlist[rootindex];
                    rootindex += 1;
                    if self.get(s).visitcount == -1 {
                        startbl = Some(s);
                        break;
                    }
                    rootlist.remove(rootindex - 1);
                    rootindex -= 1;
                }
                let startbl = match startbl {
                    Some(s) => s,
                    None => {
                        extraroots = true;
                        let s = *list
                            .iter()
                            .find(|b| self.get(**b).visitcount == -1)
                            .unwrap_or(&list[0]);
                        rootlist.push(s);
                        rootindex += 1;
                        s
                    }
                };
                state.push(startbl);
                istate.push(0);
                self.get_mut(startbl).visitcount = preorder.len() as i32;
                preorder.push(startbl);
                self.get_mut(startbl).numdesc = 1;
                while let Some(&curbl) = state.last() {
                    let edgenum = *istate.last().unwrap_or(&0);
                    if self.get(curbl).outofthis.len() <= edgenum {
                        state.pop();
                        istate.pop();
                        rpostcount -= 1;
                        self.get_mut(curbl).index = rpostcount as i32;
                        rpostorder[rpostcount] = curbl;
                        if let Some(&top) = state.last() {
                            let nd = self.get(curbl).numdesc;
                            self.get_mut(top).numdesc += nd;
                        }
                    } else {
                        *istate.last_mut().unwrap() += 1;
                        if self.get(curbl).is_irreducible_out(edgenum) {
                            continue;
                        }
                        let childbl = self.get(curbl).get_out(edgenum);
                        if self.get(childbl).visitcount == -1 {
                            self.set_out_edge_flag(curbl, edgenum, F_TREE_EDGE);
                            state.push(childbl);
                            istate.push(0);
                            self.get_mut(childbl).visitcount = preorder.len() as i32;
                            preorder.push(childbl);
                            self.get_mut(childbl).numdesc = 1;
                        } else if self.get(childbl).index == -1 {
                            self.set_out_edge_flag(curbl, edgenum, F_BACK_EDGE | F_LOOP_EDGE);
                        } else if self.get(curbl).visitcount < self.get(childbl).visitcount {
                            self.set_out_edge_flag(curbl, edgenum, F_FORWARD_EDGE);
                        } else {
                            self.set_out_edge_flag(curbl, edgenum, F_CROSS_EDGE);
                        }
                    }
                }
            }
            if !extraroots {
                break;
            }
            if repeat == 1 {
                return Err("Could not generate spanning tree".into());
            }
            let last = rootlist.len() - 1;
            rootlist.swap(last, origrootpos);
            for &b in &list {
                let bl = self.get_mut(b);
                bl.index = -1;
                bl.visitcount = -1;
                bl.copymap = Some(b);
            }
            preorder.clear();
        }
        if rootlist.len() > 1 {
            let last = rootlist.len() - 1;
            rootlist.swap(0, last);
        }
        self.get_mut(graph).list = rpostorder;
        Ok(())
    }

    /// As `BlockGraph::findIrreducible`.
    pub fn find_irreducible(&mut self, preorder: &[BlockId], irreduciblecount: &mut i32) -> bool {
        let mut reachunder: Vec<BlockId> = Vec::new();
        let mut needrebuild = false;
        let mut xi = preorder.len() as i64 - 1;
        while xi >= 0 {
            let x = preorder[xi as usize];
            xi -= 1;
            let sizein = self.get(x).intothis.len();
            for i in 0..sizein {
                if !self.get(x).is_back_edge_in(i) {
                    continue;
                }
                let y = self.get(x).get_in(i);
                if y == x {
                    continue;
                }
                let ym = self.get(y).copymap.unwrap_or(y);
                reachunder.push(ym);
                self.get_mut(ym).flags |= F_MARK;
            }
            let mut q = 0;
            while q < reachunder.len() {
                let t = reachunder[q];
                q += 1;
                let sizein_t = self.get(t).intothis.len();
                for i in 0..sizein_t {
                    if self.get(t).is_irreducible_in(i) {
                        continue;
                    }
                    let y = self.get(t).get_in(i);
                    let yprime = self.get(y).copymap.unwrap_or(y);
                    let xv = self.get(x).visitcount;
                    let xn = self.get(x).numdesc;
                    let yv = self.get(yprime).visitcount;
                    if xv > yv || xv + xn <= yv {
                        *irreduciblecount += 1;
                        let edgeout = self.get(t).get_in_rev_index(i) as usize;
                        self.set_out_edge_flag(y, edgeout, F_IRREDUCIBLE);
                        if self.get(t).is_tree_edge_in(i) {
                            needrebuild = true;
                        } else {
                            self.clear_out_edge_flag(y, edgeout, F_CROSS_EDGE | F_FORWARD_EDGE);
                        }
                    } else if !self.get(yprime).is_mark() && yprime != x {
                        reachunder.push(yprime);
                        self.get_mut(yprime).flags |= F_MARK;
                    }
                }
            }
            for &s in &reachunder {
                self.get_mut(s).flags &= !F_MARK;
                self.get_mut(s).copymap = Some(x);
            }
            reachunder.clear();
        }
        needrebuild
    }

    /// As `BlockGraph::calcLoop`.
    pub fn calc_loop(&mut self, graph: BlockId) {
        let list = self.get(graph).list.clone();
        if list.is_empty() {
            return;
        }
        let mut path = vec![list[0]];
        let mut state = vec![0usize];
        self.get_mut(list[0]).flags |= F_MARK | F_MARK2;
        while let Some(&bl) = path.last() {
            let i = *state.last().unwrap();
            if i >= self.get(bl).outofthis.len() {
                self.get_mut(bl).flags &= !F_MARK2;
                path.pop();
                state.pop();
            } else {
                *state.last_mut().unwrap() += 1;
                if self.get(bl).is_loop_out(i) {
                    continue;
                }
                let nextbl = self.get(bl).get_out(i);
                if self.get(nextbl).flags & F_MARK2 != 0 {
                    self.add_loop_edge(bl, i);
                } else if self.get(nextbl).flags & F_MARK == 0 {
                    self.get_mut(nextbl).flags |= F_MARK | F_MARK2;
                    path.push(nextbl);
                    state.push(0);
                }
            }
        }
        for b in list {
            self.get_mut(b).flags &= !(F_MARK | F_MARK2);
        }
    }

    /// As `BlockGraph::structureLoops`.
    pub fn structure_loops(
        &mut self,
        graph: BlockId,
        rootlist: &mut Vec<BlockId>,
    ) -> Result<(), String> {
        let mut preorder = Vec::new();
        let mut irreduciblecount = 0;
        loop {
            self.find_spanning_tree(graph, &mut preorder, rootlist)?;
            let needrebuild = self.find_irreducible(&preorder, &mut irreduciblecount);
            if !needrebuild {
                break;
            }
            self.clear_edge_flags(
                graph,
                F_TREE_EDGE | F_FORWARD_EDGE | F_CROSS_EDGE | F_BACK_EDGE | F_LOOP_EDGE,
            );
            preorder.clear();
            rootlist.clear();
        }
        if irreduciblecount > 0 {
            self.calc_loop(graph);
        }
        Ok(())
    }

    /// As `BlockGraph::calcForwardDominator`.
    pub fn calc_forward_dominator(
        &mut self,
        graph: BlockId,
        rootlist: &[BlockId],
    ) -> Result<(), String> {
        let list = self.get(graph).list.clone();
        if list.is_empty() {
            return Ok(());
        }
        let numnodes = list.len() as i32 - 1;
        let mut postorder: Vec<BlockId> = vec![0; list.len()];
        for (i, &b) in list.iter().enumerate() {
            self.get_mut(b).immed_dom = None;
            postorder[(numnodes - i as i32) as usize] = b;
        }
        let mut virtualroot = None;
        if rootlist.len() > 1 {
            let v = self.create_virtual_root(rootlist);
            postorder.push(v);
            virtualroot = Some(v);
        }
        let mut b = *postorder.last().unwrap();
        if !self.get(b).intothis.is_empty() {
            if rootlist.len() != 1 || rootlist[0] != b {
                return Err("Problems finding root node of graph".into());
            }
            let v = self.create_virtual_root(rootlist);
            postorder.push(v);
            virtualroot = Some(v);
            b = v;
        }
        self.get_mut(b).immed_dom = Some(b);
        for i in 0..self.get(b).outofthis.len() {
            let o = self.get(b).get_out(i);
            self.get_mut(o).immed_dom = Some(b);
        }
        let root = *postorder.last().unwrap();
        let mut changed = true;
        let mut new_idom: BlockId = 0;
        while changed {
            changed = false;
            let mut i = postorder.len() as i64 - 2;
            while i >= 0 {
                let b = postorder[i as usize];
                i -= 1;
                if self.get(b).immed_dom == Some(root) {
                    continue;
                }
                let sz = self.get(b).intothis.len();
                let mut j = 0;
                while j < sz {
                    new_idom = self.get(b).get_in(j);
                    if self.get(new_idom).immed_dom.is_some() {
                        break;
                    }
                    j += 1;
                }
                j += 1;
                while j < sz {
                    let rho = self.get(b).get_in(j);
                    if self.get(rho).immed_dom.is_some() {
                        let mut finger1 = numnodes - self.get(rho).index;
                        let mut finger2 = numnodes - self.get(new_idom).index;
                        while finger1 != finger2 {
                            while finger1 < finger2 {
                                let d = self.get(postorder[finger1 as usize]).immed_dom.unwrap();
                                finger1 = numnodes - self.get(d).index;
                            }
                            while finger2 < finger1 {
                                let d = self.get(postorder[finger2 as usize]).immed_dom.unwrap();
                                finger2 = numnodes - self.get(d).index;
                            }
                        }
                        new_idom = postorder[finger1 as usize];
                    }
                    j += 1;
                }
                if self.get(b).immed_dom != Some(new_idom) {
                    self.get_mut(b).immed_dom = Some(new_idom);
                    changed = true;
                }
            }
        }
        if let Some(v) = virtualroot {
            for &p in postorder.iter().take(list.len()) {
                if self.get(p).immed_dom == Some(v) {
                    self.get_mut(p).immed_dom = None;
                }
            }
            while !self.get(v).outofthis.is_empty() {
                let n = self.get(v).outofthis.len() - 1;
                self.remove_out_edge(v, n);
            }
            self.get_mut(v).gone = true;
        } else {
            self.get_mut(root).immed_dom = None;
        }
        Ok(())
    }

    /// As `BlockGraph::buildDomTree`.
    pub fn build_dom_tree(&self, graph: BlockId) -> Vec<Vec<BlockId>> {
        let list = &self.get(graph).list;
        let mut child = vec![Vec::new(); list.len() + 1];
        for &bl in list {
            match self.get(bl).immed_dom {
                Some(d) => child[self.get(d).index as usize].push(bl),
                None => child[list.len()].push(bl),
            }
        }
        child
    }

    /// As `BlockGraph::buildDomDepth`.
    pub fn build_dom_depth(&self, graph: BlockId) -> (Vec<i32>, i32) {
        let list = &self.get(graph).list;
        let mut depth = vec![0; list.len() + 1];
        let mut max = 0;
        for (i, &b) in list.iter().enumerate() {
            depth[i] = match self.get(b).immed_dom {
                Some(d) => depth[self.get(d).index as usize] + 1,
                None => 1,
            };
            max = max.max(depth[i]);
        }
        depth[list.len()] = 0;
        (depth, max)
    }

    /// As `BlockGraph::collectReachable`.
    pub fn collect_reachable(&mut self, graph: BlockId, bl: BlockId, un: bool) -> Vec<BlockId> {
        let mut res = vec![bl];
        self.get_mut(bl).flags |= F_MARK;
        let mut total = 0;
        while total < res.len() {
            let blk = res[total];
            total += 1;
            for j in 0..self.get(blk).outofthis.len() {
                let b2 = self.get(blk).get_out(j);
                if self.get(b2).is_mark() {
                    continue;
                }
                self.get_mut(b2).flags |= F_MARK;
                res.push(b2);
            }
        }
        if un {
            res.clear();
            let list = self.get(graph).list.clone();
            for blk in list {
                if self.get(blk).is_mark() {
                    self.get_mut(blk).flags &= !F_MARK;
                } else {
                    res.push(blk);
                }
            }
        } else {
            for &r in &res {
                self.get_mut(r).flags &= !F_MARK;
            }
        }
        res
    }
}
