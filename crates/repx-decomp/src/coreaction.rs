// Ported from Ghidra 12.0.3's coreaction.hh, coreaction.cc (the universal
// action and its groups) and funcdata.cc's startProcessing (Apache-2.0);
// see third_party/ghidra/NOTICE.
//! The decompiler's process: Ghidra's universal action, in Ghidra's order,
//! and the actions ported so far. An action not yet ported is in the tree
//! as [`Leaf::NotPorted`]: it does nothing, so a group that needs it gives
//! output that differs from Ghidra's, which the tests report.

use crate::action::{Action, RULE_ONCEPERFUNC, RULE_REPEATAPPLY};
use crate::address::*;
use crate::block::F_DONOTHING_LOOP;
use crate::fspec::{FuncProto, EXTRAPOP_UNKNOWN};
use crate::funcdata::{ff, Funcdata, Result};
use crate::ir::*;
use crate::ruleaction::Rule;
use repx_core::pcode::Opcode;

/// An action that does one job.
pub enum Leaf {
    Start,
    Stop,
    Constbase,
    DefaultParams,
    ExtraPopSetup,
    Unreachable,
    VarnodeProps,
    Heritage,
    Segmentize,
    InternalStorage,
    Spacebase,
    LaneDivide,
    StartCleanUp,
    StartTypes,
    DeadCode,
    NonzeroMask,
    RedundBranch,
    DeterminedBranch,
    DoNothing,
    PrototypeTypes,
    FuncLink,
    ActiveParam,
    ActiveReturn,
    ReturnRecovery,
    /// `ActionDirectWrite` with its `propagateIndirect` setting.
    DirectWrite(bool),
    /// A development aid, not Ghidra's: break out of the whole action
    /// tree the `left`-th time it is reached (compare
    /// `tools/ghidra_oracle/decomp_stage.cc`).
    StageStop {
        left: i32,
        initial: i32,
    },
    NotPorted(&'static str),
}

impl Leaf {
    pub fn reset(&mut self, _fd: &mut Funcdata) {
        if let Leaf::StageStop { left, initial } = self {
            *left = *initial;
        }
    }

    pub fn apply(&mut self, fd: &mut Funcdata, count: &mut i32) -> Result<i32> {
        match self {
            Leaf::StageStop { left, .. } => {
                *left -= 1;
                Ok(if *left <= 0 { -1 } else { 0 })
            }
            Leaf::Start => {
                fd.start_processing()?;
                Ok(0)
            }
            Leaf::Stop => {
                fd.stop_processing();
                Ok(0)
            }
            Leaf::Constbase => {
                constbase(fd);
                Ok(0)
            }
            Leaf::DefaultParams => {
                default_params(fd);
                Ok(0)
            }
            Leaf::ExtraPopSetup => {
                extra_pop_setup(fd);
                Ok(0)
            }
            Leaf::Unreachable => {
                if fd.remove_unreachable_blocks(true, false) {
                    *count += 1;
                }
                Ok(0)
            }
            Leaf::VarnodeProps => {
                varnode_props(fd, count);
                Ok(0)
            }
            Leaf::Heritage => {
                fd.op_heritage()?;
                Ok(0)
            }
            Leaf::LaneDivide => {
                *count += crate::transform::lane_divide(fd)?;
                Ok(0)
            }
            Leaf::Segmentize | Leaf::InternalStorage => Ok(0),
            Leaf::Spacebase => {
                fd.spacebase()?;
                Ok(0)
            }
            Leaf::StartCleanUp => {
                fd.clean_up_index = fd.obank.uniqid;
                Ok(0)
            }
            Leaf::StartTypes => Ok(0),
            Leaf::DeadCode => {
                dead_code(fd)?;
                Ok(0)
            }
            Leaf::DirectWrite(prop) => {
                direct_write(fd, *prop);
                Ok(0)
            }
            Leaf::NonzeroMask => {
                fd.calc_nz_mask();
                Ok(0)
            }
            Leaf::RedundBranch => {
                redund_branch(fd, count)?;
                Ok(0)
            }
            Leaf::DeterminedBranch => {
                determined_branch(fd, count)?;
                Ok(0)
            }
            Leaf::DoNothing => {
                do_nothing(fd, count)?;
                Ok(0)
            }
            Leaf::PrototypeTypes => {
                prototype_types(fd)?;
                Ok(0)
            }
            Leaf::FuncLink => {
                func_link(fd)?;
                Ok(0)
            }
            Leaf::ActiveParam => {
                active_param(fd, count)?;
                Ok(0)
            }
            Leaf::ActiveReturn => {
                active_return(fd, count)?;
                Ok(0)
            }
            Leaf::ReturnRecovery => {
                return_recovery(fd, count)?;
                Ok(0)
            }
            Leaf::NotPorted(_) => Ok(0),
        }
    }
}

fn leaf(flags: u32, name: &str, group: &'static str, l: Leaf) -> Action {
    Action::leaf(flags, name, group, l)
}

fn np(name: &'static str, group: &'static str) -> Action {
    leaf(0, name, group, Leaf::NotPorted(name))
}

/// As `ActionConstbase::apply`: tracked registers start with their values.
fn constbase(fd: &mut Funcdata) {
    let Some(&bb) = fd.basic_blocks().first() else {
        return;
    };
    let trackset = fd.glb.tracked_set(&fd.baseaddr);
    for t in trackset {
        let addr = Address::new(t.loc.space, t.loc.offset);
        let st = fd.block_start(bb);
        let op = fd.new_op(1, st);
        fd.new_varnode_out(t.loc.size as i32, addr, op);
        let vnin = fd.new_constant(t.loc.size as i32, t.val);
        fd.op_set_opcode(op, Opcode::Copy);
        fd.op_set_input(op, vnin, 0);
        fd.op_insert_begin(op, bb);
    }
}

/// As `ActionDefaultParams::apply`: a known callee's prototype is copied.
fn default_params(fd: &mut Funcdata) {
    let glb = fd.glb.clone();
    let evalfp = glb.evalfp_called.unwrap_or(glb.default_model);
    for fc in fd.qlst.iter_mut() {
        if !fc.proto.has_model() {
            let other = fc
                .fd
                .and_then(|a| glb.symbols.borrow().funcprotos.get(&a).cloned());
            match other {
                Some(p) => fc.proto.copy_from(&p),
                None => fc.proto = FuncProto::new_with_model(&glb, evalfp),
            }
        }
    }
}

/// As `ActionDirectWrite::apply`: mark the varnodes whose value is
/// written in a real way, and what they flow into.
fn direct_write(fd: &mut Funcdata, propagate_indirect: bool) {
    let glb = fd.glb.clone();
    let mut worklist = Vec::new();
    let mut key = None;
    while let Some(vn) = fd.loc_next(key) {
        key = Some(fd.vn(vn).lockey);
        fd.vn_mut(vn).flags &= !vf::DIRECTWRITE;
        let v = fd.vn(vn);
        if v.is_input() {
            if v.is_persist() || v.is_spacebase() {
                fd.vn_mut(vn).flags |= vf::DIRECTWRITE;
                worklist.push(vn);
            } else {
                let (addr, size) = (v.loc, v.size);
                if fd.funcp.possible_input_param(&glb, &addr, size) {
                    fd.vn_mut(vn).flags |= vf::DIRECTWRITE;
                    worklist.push(vn);
                }
            }
        } else if let Some(op) = v.def {
            if !fd.op(op).is_marker() {
                if v.is_persist() {
                    fd.vn_mut(vn).flags |= vf::DIRECTWRITE;
                    worklist.push(vn);
                } else if fd.code(op) == Opcode::Copy {
                    if v.is_stack_store() {
                        let mut invn = fd.inp(op, 0);
                        if let Some(cur) = fd.def(invn) {
                            if fd.code(cur) == Opcode::Copy {
                                invn = fd.inp(cur, 0);
                            }
                        }
                        if fd.def(invn).is_some_and(|d| fd.op(d).is_marker()) {
                            fd.vn_mut(vn).flags |= vf::DIRECTWRITE;
                            worklist.push(vn);
                        }
                    }
                } else if !matches!(fd.code(op), Opcode::Piece | Opcode::SubPiece) {
                    fd.vn_mut(vn).flags |= vf::DIRECTWRITE;
                    worklist.push(vn);
                }
            } else if !propagate_indirect && fd.code(op) == Opcode::Indirect {
                let outvn = vn;
                if fd.vn(fd.inp(op, 0)).loc != fd.vn(outvn).loc || fd.vn(outvn).is_persist() {
                    fd.vn_mut(vn).flags |= vf::DIRECTWRITE;
                }
            }
        } else if v.is_constant() {
            let indirect_zero = v.is_indirect_creation();
            if !indirect_zero {
                fd.vn_mut(vn).flags |= vf::DIRECTWRITE;
                worklist.push(vn);
            }
        }
    }
    while let Some(vn) = worklist.pop() {
        for op in fd.vn(vn).descend.clone() {
            if !fd.op(op).is_assignment() {
                continue;
            }
            let dvn = fd.outp(op);
            if !fd.vn(dvn).is_directwrite() {
                fd.vn_mut(dvn).flags |= vf::DIRECTWRITE;
                if propagate_indirect
                    || fd.code(op) != Opcode::Indirect
                    || fd.op(op).is_indirect_store()
                {
                    worklist.push(dvn);
                }
            }
        }
    }
}

/// As `ActionExtraPopSetup::apply`.
fn extra_pop_setup(fd: &mut Funcdata) {
    let Some(stack) = fd.glb.stack_space() else {
        return;
    };
    let point = fd.glb.spaces.get(stack).spacebase[0];
    let sb_addr = Address::new(point.space, point.offset);
    let sb_size = point.size as i32;
    for i in 0..fd.num_calls() {
        let extrapop = fd.qlst[i].extrapop();
        if extrapop == 0 {
            continue;
        }
        let fcop = fd.qlst[i].op;
        let pc = fd.op(fcop).addr();
        let op = fd.new_op(2, pc);
        fd.new_varnode_out(sb_size, sb_addr, op);
        let vin = fd.new_varnode(sb_size, sb_addr);
        fd.op_set_input(op, vin, 0);
        if extrapop != EXTRAPOP_UNKNOWN {
            fd.qlst[i].effective_extrapop = extrapop;
            fd.op_set_opcode(op, Opcode::IntAdd);
            let c = fd.new_constant(sb_size, extrapop as i64 as u64);
            fd.op_set_input(op, c, 1);
            fd.op_insert_after(op, fcop);
        } else {
            fd.op_set_opcode(op, Opcode::Indirect);
            let iop = fd.new_varnode_iop(fcop);
            fd.op_set_input(op, iop, 1);
            fd.op_insert_before(op, fcop);
        }
    }
}

/// As `ActionVarnodeProps::apply`, without volatile replacement yet.
fn varnode_props(fd: &mut Funcdata, count: &mut i32) {
    let pass = fd.heritage_pass();
    let cachereadonly = fd.glb.options.borrow().readonlypropagate;
    let mut key = None;
    while let Some(vn) = fd.loc_next(key) {
        key = Some(fd.vn(vn).lockey);
        let v = fd.vn(vn);
        if v.is_annotation() {
            continue;
        }
        if v.is_auto_live_hold() {
            if pass > 0 {
                if let Some(d) = v.def {
                    if fd.op(d).opcode == Opcode::Load {
                        let mut ptr = fd.op(d).input(1);
                        if fd.vn(ptr).is_constant() || fd.vn(ptr).is_readonly() {
                            continue;
                        }
                        if let Some(cd) = fd.vn(ptr).def {
                            if fd.op(cd).opcode == Opcode::Copy {
                                ptr = fd.op(cd).input(0);
                                if fd.vn(ptr).is_constant() || fd.vn(ptr).is_readonly() {
                                    continue;
                                }
                            }
                        }
                    }
                }
                fd.vn_mut(vn).flags &= !vf::AUTOLIVE_HOLD;
                *count += 1;
            }
        } else if v.flags & (vf::READONLY | vf::VOLATIL) != 0 {
            if cachereadonly && v.is_readonly() && fd.fillin_read_only(vn) {
                *count += 1;
            }
            // replaceVolatile is not ported yet.
        } else if v.nzm & v.consumed == 0 && v.size <= 8 {
            if v.is_constant() {
                continue;
            }
            if let Some(d) = v.def {
                if fd.op(d).opcode == Opcode::Copy {
                    let i0 = fd.op(d).input(0);
                    if fd.vn(i0).is_constant() && fd.vn(i0).loc.offset == 0 {
                        continue;
                    }
                }
            }
            if !fd.vn(vn).has_no_descend() {
                fd.total_replace_constant(vn, 0);
                *count += 1;
            }
        }
    }
}

impl Funcdata {
    /// As `Funcdata::startProcessing`.
    pub fn start_processing(&mut self) -> Result<()> {
        if self.flags & ff::PROCESSING_STARTED != 0 {
            return Err("Function processing already started".into());
        }
        self.flags |= ff::PROCESSING_STARTED;
        if self.funcp.is_inline() {
            self.warning_header("This is an inlined function");
        }
        self.follow_flow()?;
        self.structure_reset()?;
        self.sort_call_specs();
        let glb = self.glb.clone();
        self.heritage.build_info_list(&glb);
        let delays: Vec<(SpaceId, i32)> = self
            .deadcode_delay_override
            .iter()
            .map(|(a, b)| (*a, *b))
            .collect();
        for (spc, d) in delays {
            self.heritage.set_dead_code_delay(spc, d);
        }
        Ok(())
    }

    /// As `Funcdata::stopProcessing`.
    pub fn stop_processing(&mut self) {
        self.flags |= ff::PROCESSING_COMPLETE;
        self.obank.destroy_dead();
    }

    /// As `Architecture::clearAnalysis` then `Funcdata::clear`, for a restart.
    pub fn clear_for_restart(&mut self) {
        let glb = self.glb.clone();
        let name = self.name.clone();
        let addr = self.baseaddr;
        let overrides = std::mem::take(&mut self.flow_overrides);
        let delays = std::mem::take(&mut self.deadcode_delay_override);
        let funcp = self.funcp.clone();
        let locals = std::mem::take(&mut self.local_symbols);
        let dynamic = std::mem::take(&mut self.dynamic_symbols);
        let equates = std::mem::take(&mut self.equates);
        let pieces = std::mem::take(&mut self.proto_pieces);
        let (localmap, fsym) = (self.localmap, self.function_symbol);
        *self = Funcdata::new_bare(glb.clone(), &name, addr);
        self.localmap = localmap;
        self.function_symbol = fsym;
        // Funcdata::clear: unlocked symbols go, the window is reset.
        let _ = glb.symboltab.borrow_mut().clear_unlocked(&glb, localmap);
        self.local_symbols = locals;
        self.dynamic_symbols = dynamic;
        self.equates = equates;
        self.proto_pieces = pieces;
        self.flow_overrides = overrides;
        self.deadcode_delay_override = delays;
        self.funcp = funcp;
        self.reset_local_window();
    }

    /// As `Funcdata::spacebase`: mark stack pointers, and split the uses
    /// of ones still shared.
    pub fn spacebase(&mut self) -> Result<()> {
        let glb = self.glb.clone();
        for spc in &glb.spaces.spaces {
            for point in &spc.spacebase {
                let addr = Address::new(point.space, point.offset);
                for vn in self.loc_size_addr(point.size as i32, addr) {
                    if self.vn(vn).gone || self.vn(vn).is_free() {
                        continue;
                    }
                    if self.vn(vn).is_spacebase() {
                        if let Some(op) = self.vn(vn).def {
                            if self.op(op).opcode == Opcode::IntAdd {
                                self.split_uses(vn)?;
                            }
                        }
                    } else {
                        self.vn_mut(vn).flags |= vf::SPACEBASE;
                    }
                }
            }
        }
        Ok(())
    }

    /// As `Funcdata::totalReplaceConstant`.
    pub fn total_replace_constant(&mut self, vn: VarnodeId, val: u64) {
        let desc = self.vn(vn).descend.clone();
        let mut copyop: Option<OpId> = None;
        let size = self.vn(vn).size;
        for op in desc {
            let Some(i) = self.op(op).slot(vn) else {
                continue;
            };
            let newrep;
            if self.op(op).is_marker() {
                match copyop {
                    None => {
                        if let Some(d) = self.vn(vn).def {
                            let pc = self.op(d).addr();
                            let c = self.new_op(1, pc);
                            self.op_set_opcode(c, Opcode::Copy);
                            newrep = self.new_unique_out(size, c);
                            let k = self.new_constant(size, val);
                            self.op_set_input(c, k, 0);
                            self.op_insert_after(c, d);
                            copyop = Some(c);
                        } else {
                            let bb = self.basic_blocks()[0];
                            let st = self.block_start(bb);
                            let c = self.new_op(1, st);
                            self.op_set_opcode(c, Opcode::Copy);
                            newrep = self.new_unique_out(size, c);
                            let k = self.new_constant(size, val);
                            self.op_set_input(c, k, 0);
                            self.op_insert_begin(c, bb);
                            copyop = Some(c);
                        }
                    }
                    Some(c) => newrep = self.op(c).output.unwrap(),
                }
            } else {
                newrep = self.new_constant(size, val);
            }
            self.op_set_input(op, newrep, i);
        }
    }
}

/// Ghidra's universal action (`ActionDatabase::universalAction`), every
/// action and rule in order, with its group.
pub fn universal_action() -> Action {
    let base = "base";
    let rules = |list: &[(&'static str, &'static str)]| -> Vec<Rule> {
        list.iter().map(|(n, g)| Rule::new(n, g)).collect()
    };
    let oppool1 = rules(&[
        ("earlyremoval", "deadcode"),
        ("termorder", "analysis"),
        ("selectcse", "analysis"),
        ("collect_terms", "analysis"),
        ("pullsub_multi", "analysis"),
        ("pullsub_indirect", "analysis"),
        ("push_multi", "nodejoin"),
        ("sborrow", "analysis"),
        ("scarry", "analysis"),
        ("intlessequal", "analysis"),
        ("trivialarith", "analysis"),
        ("trivialbool", "analysis"),
        ("trivialshift", "analysis"),
        ("signshift", "analysis"),
        ("testsign", "analysis"),
        ("identityel", "analysis"),
        ("ormask", "analysis"),
        ("andmask", "analysis"),
        ("orconsume", "analysis"),
        ("orcollapse", "analysis"),
        ("andorlump", "analysis"),
        ("shiftbitops", "analysis"),
        ("rightshiftand", "analysis"),
        ("notdistribute", "analysis"),
        ("highorderand", "analysis"),
        ("anddistribute", "analysis"),
        ("andcommute", "analysis"),
        ("andpiece", "analysis"),
        ("andzext", "analysis"),
        ("andcompare", "analysis"),
        ("doublesub", "analysis"),
        ("doubleshift", "analysis"),
        ("doublearithshift", "analysis"),
        ("concatshift", "analysis"),
        ("leftright", "analysis"),
        ("shiftcompare", "analysis"),
        ("shift2mult", "analysis"),
        ("shiftpiece", "analysis"),
        ("multicollapse", "analysis"),
        ("indirectcollapse", "analysis"),
        ("2comp2mult", "analysis"),
        ("sub2add", "analysis"),
        ("carryelim", "analysis"),
        ("bxor2notequal", "analysis"),
        ("less2zero", "analysis"),
        ("lessequal2zero", "analysis"),
        ("sless2zero", "analysis"),
        ("equal2zero", "analysis"),
        ("equal2constant", "analysis"),
        ("threewaycompare", "analysis"),
        ("xorcollapse", "analysis"),
        ("addmultcollapse", "analysis"),
        ("collapseconstants", "analysis"),
        ("transformcpool", "analysis"),
        ("propagatecopy", "analysis"),
        ("zexteliminate", "analysis"),
        ("slesstoless", "analysis"),
        ("zextsless", "analysis"),
        ("bitundistribute", "analysis"),
        ("booleanundistribute", "analysis"),
        ("booleandedup", "analysis"),
        ("boolzext", "analysis"),
        ("booleannegate", "analysis"),
        ("logic2bool", "analysis"),
        ("subextcomm", "analysis"),
        ("subcommute", "analysis"),
        ("concatcommute", "analysis"),
        ("concatzext", "analysis"),
        ("zextcommute", "analysis"),
        ("zextshiftzext", "analysis"),
        ("shiftand", "analysis"),
        ("concatzero", "analysis"),
        ("concatleftshift", "analysis"),
        ("subzext", "analysis"),
        ("subcancel", "analysis"),
        ("shiftsub", "analysis"),
        ("humptydumpty", "analysis"),
        ("dumptyhump", "analysis"),
        ("humptyor", "analysis"),
        ("negateidentity", "analysis"),
        ("subnormal", "analysis"),
        ("positivediv", "analysis"),
        ("divtermadd", "analysis"),
        ("divtermadd2", "analysis"),
        ("divopt", "analysis"),
        ("signform", "analysis"),
        ("signform2", "analysis"),
        ("signdiv2", "analysis"),
        ("divchain", "analysis"),
        ("signnearmult", "analysis"),
        ("modopt", "analysis"),
        ("signmod2nopt", "analysis"),
        ("signmod2nopt2", "analysis"),
        ("signmod2opt", "analysis"),
        ("switchsingle", "analysis"),
        ("condnegate", "analysis"),
        ("boolnegate", "analysis"),
        ("lessequal", "analysis"),
        ("lessnotequal", "analysis"),
        ("lessone", "analysis"),
        ("rangemeld", "analysis"),
        ("floatrange", "analysis"),
        ("piece2zext", "analysis"),
        ("piece2sext", "analysis"),
        ("popcountboolxor", "analysis"),
        ("xorswap", "analysis"),
        ("lzcountshiftbool", "analysis"),
        ("floatsign", "analysis"),
        ("orcompare", "analysis"),
        ("subvar_and", "subvar"),
        ("subvar_subpiece", "subvar"),
        ("splitflow", "subvar"),
        ("ptrflow", "subvar"),
        ("subvar_compzero", "subvar"),
        ("subvar_shift", "subvar"),
        ("subvar_zext", "subvar"),
        ("subvar_sext", "subvar"),
        ("negatenegate", "analysis"),
        ("conditionalmove", "conditionalexe"),
        ("orpredicate", "conditionalexe"),
        ("funcptrencoding", "analysis"),
        ("subfloat_convert", "floatprecision"),
        ("floatcast", "floatprecision"),
        ("ignorenan", "floatprecision"),
        ("unsigned2float", "analysis"),
        ("int2floatcollapse", "analysis"),
        ("ptraddundo", "typerecovery"),
        ("ptrsubundo", "typerecovery"),
        ("segment", "segment"),
        ("piecepathology", "protorecovery"),
        ("doubleload", "doubleload"),
        ("doublestore", "doubleprecis"),
        ("doublein", "doubleprecis"),
        ("doubleout", "doubleprecis"),
    ]);
    let oppool2 = rules(&[
        ("pushptr", "typerecovery"),
        ("structoffset0", "typerecovery"),
        ("ptrarith", "typerecovery"),
        ("loadvarnode", "stackvars"),
        ("storevarnode", "stackvars"),
    ]);
    let cleanup = rules(&[
        ("multnegone", "cleanup"),
        ("addunsigned", "cleanup"),
        ("2comp2sub", "cleanup"),
        ("dumptyhumplate", "cleanup"),
        ("subright", "cleanup"),
        ("floatsigncleanup", "cleanup"),
        ("expandload", "cleanup"),
        ("ptrsubcharconstant", "cleanup"),
        ("extensionpush", "cleanup"),
        ("piecestructure", "cleanup"),
        ("splitcopy", "splitcopy"),
        ("splitload", "splitpointer"),
        ("splitstore", "splitpointer"),
        ("stringcopy", "constsequence"),
        ("stringstore", "constsequence"),
    ]);
    let stackstall = Action::group(
        RULE_REPEATAPPLY,
        "stackstall",
        vec![
            Action::pool(RULE_REPEATAPPLY, "oppool1", oppool1),
            leaf(RULE_ONCEPERFUNC, "lanedivide", base, Leaf::LaneDivide),
            np("multicse", "analysis"),
            np("shadowvar", "analysis"),
            np("deindirect", "deindirect"),
            np("stackptrflow", "stackptrflow"),
        ],
    );
    let mainloop = Action::group(
        RULE_REPEATAPPLY,
        "mainloop",
        vec![
            leaf(0, "unreachable", base, Leaf::Unreachable),
            leaf(0, "varnodeprops", base, Leaf::VarnodeProps),
            leaf(0, "heritage", base, Leaf::Heritage),
            np("paramdouble", "protorecovery"),
            leaf(0, "segmentize", base, Leaf::Segmentize),
            leaf(
                RULE_ONCEPERFUNC,
                "internalstorage",
                base,
                Leaf::InternalStorage,
            ),
            np("forcegoto", "blockrecovery"),
            leaf(0, "directwrite", "protorecovery_a", Leaf::DirectWrite(true)),
            leaf(
                0,
                "directwrite",
                "protorecovery_b",
                Leaf::DirectWrite(false),
            ),
            leaf(0, "activeparam", "protorecovery", Leaf::ActiveParam),
            leaf(0, "returnrecovery", "protorecovery", Leaf::ReturnRecovery),
            np("restrictlocal", "localrecovery"),
            leaf(0, "deadcode", "deadcode", Leaf::DeadCode),
            np("dynamicmapping", "dynamic"),
            np("restructure_varnode", "localrecovery"),
            leaf(0, "spacebase", base, Leaf::Spacebase),
            leaf(0, "nonzeromask", "analysis", Leaf::NonzeroMask),
            np("infertypes", "typerecovery"),
            stackstall,
            leaf(0, "redundbranch", "deadcontrolflow", Leaf::RedundBranch),
            np("blockstructure", "blockrecovery"),
            np("constantptr", "typerecovery"),
            Action::pool(RULE_REPEATAPPLY, "oppool2", oppool2),
            leaf(0, "determinedbranch", "unreachable", Leaf::DeterminedBranch),
            leaf(0, "unreachable", "unreachable", Leaf::Unreachable),
            np("nodejoin", "nodejoin"),
            np("conditionalexe", "conditionalexe"),
            np("condconst", "analysis"),
        ],
    );
    let fullloop = Action::group(
        RULE_REPEATAPPLY,
        "fullloop",
        vec![
            mainloop,
            np("likelytrash", "protorecovery"),
            leaf(0, "directwrite", "protorecovery_a", Leaf::DirectWrite(true)),
            leaf(
                0,
                "directwrite",
                "protorecovery_b",
                Leaf::DirectWrite(false),
            ),
            leaf(0, "deadcode", "deadcode", Leaf::DeadCode),
            leaf(0, "donothing", "deadcontrolflow", Leaf::DoNothing),
            np("switchnorm", "switchnorm"),
            np("returnsplit", "returnsplit"),
            np("unjustparams", "protorecovery"),
            leaf(0, "starttypes", "typerecovery", Leaf::StartTypes),
            leaf(0, "activereturn", "protorecovery", Leaf::ActiveReturn),
        ],
    );
    Action::restart(
        RULE_ONCEPERFUNC,
        "universal",
        1,
        vec![
            leaf(0, "start", base, Leaf::Start),
            leaf(0, "constbase", base, Leaf::Constbase),
            np("normalizesetup", "normalanalysis"),
            leaf(RULE_ONCEPERFUNC, "defaultparams", base, Leaf::DefaultParams),
            leaf(RULE_ONCEPERFUNC, "extrapopsetup", base, Leaf::ExtraPopSetup),
            leaf(
                RULE_ONCEPERFUNC,
                "prototypetypes",
                "protorecovery",
                Leaf::PrototypeTypes,
            ),
            leaf(
                RULE_ONCEPERFUNC,
                "funclink",
                "protorecovery",
                Leaf::FuncLink,
            ),
            np("funclink_outonly", "noproto"),
            fullloop,
            np("mapped_local_sync", "localrecovery"),
            leaf(0, "startcleanup", "cleanup", Leaf::StartCleanUp),
            Action::pool(RULE_REPEATAPPLY, "cleanup", cleanup),
            np("prefercomplement", "blockrecovery"),
            np("structuretransform", "blockrecovery"),
            np("normalizebranches", "normalizebranches"),
            np("assignhigh", "merge"),
            np("mergerequired", "merge"),
            np("markexplicit", "merge"),
            np("markimplied", "merge"),
            np("mergemultientry", "merge"),
            np("mergecopy", "merge"),
            np("dominantcopy", "merge"),
            np("dynamicsymbols", "dynamic"),
            np("markindirectonly", "merge"),
            np("mergeadjacent", "merge"),
            np("mergetype", "merge"),
            np("hideshadow", "merge"),
            np("copymarker", "merge"),
            np("outputprototype", "localrecovery"),
            np("inputprototype", "fixateproto"),
            np("mapglobals", "fixateglobals"),
            np("dynamicsymbols", "dynamic"),
            np("namevars", "merge"),
            np("setcasts", "casts"),
            np("finalstructure", "blockrecovery"),
            np("prototypewarnings", "protorecovery"),
            leaf(0, "stop", base, Leaf::Stop),
        ],
    )
}

/// Ghidra's action groups (`ActionDatabase::buildDefaultGroups`).
pub fn group_members(name: &str) -> Option<&'static [&'static str]> {
    const DECOMPILE: &[&str] = &[
        "base",
        "protorecovery",
        "protorecovery_a",
        "deindirect",
        "localrecovery",
        "deadcode",
        "typerecovery",
        "stackptrflow",
        "blockrecovery",
        "stackvars",
        "deadcontrolflow",
        "switchnorm",
        "cleanup",
        "splitcopy",
        "splitpointer",
        "merge",
        "dynamic",
        "casts",
        "analysis",
        "fixateglobals",
        "fixateproto",
        "constsequence",
        "segment",
        "returnsplit",
        "nodejoin",
        "doubleload",
        "doubleprecis",
        "unreachable",
        "subvar",
        "floatprecision",
        "conditionalexe",
    ];
    const JUMPTABLE: &[&str] = &[
        "base",
        "noproto",
        "localrecovery",
        "deadcode",
        "stackptrflow",
        "stackvars",
        "analysis",
        "segment",
        "subvar",
        "normalizebranches",
        "conditionalexe",
    ];
    const NORMALIZE: &[&str] = &[
        "base",
        "protorecovery",
        "protorecovery_b",
        "deindirect",
        "localrecovery",
        "deadcode",
        "stackptrflow",
        "normalanalysis",
        "stackvars",
        "deadcontrolflow",
        "analysis",
        "fixateproto",
        "nodejoin",
        "unreachable",
        "subvar",
        "floatprecision",
        "normalizebranches",
        "conditionalexe",
    ];
    const PARAMID: &[&str] = &[
        "base",
        "protorecovery",
        "protorecovery_b",
        "deindirect",
        "localrecovery",
        "deadcode",
        "typerecovery",
        "stackptrflow",
        "siganalysis",
        "stackvars",
        "deadcontrolflow",
        "analysis",
        "fixateproto",
        "unreachable",
        "subvar",
        "floatprecision",
        "conditionalexe",
    ];
    const REGISTER: &[&str] = &["base", "analysis", "subvar"];
    const FIRSTPASS: &[&str] = &["base"];
    match name {
        "decompile" => Some(DECOMPILE),
        "jumptable" => Some(JUMPTABLE),
        "normalize" => Some(NORMALIZE),
        "paramid" => Some(PARAMID),
        "register" => Some(REGISTER),
        "firstpass" => Some(FIRSTPASS),
        _ => None,
    }
}

/// The root action for a group, as `ActionDatabase::setCurrent`.
pub fn root_action(group: &str) -> Option<Action> {
    universal_action().select(group_members(group)?)
}

/// The names of the actions and rules a group runs that are not ported
/// yet.
pub fn not_ported(group: &str) -> Vec<String> {
    fn walk(a: &Action, out: &mut Vec<String>) {
        match &a.kind {
            crate::action::Kind::Leaf(Leaf::NotPorted(n)) => out.push(n.to_string()),
            crate::action::Kind::Leaf(_) => {}
            crate::action::Kind::Group(l, _) | crate::action::Kind::Restart(l, _, _, _) => {
                for x in l {
                    walk(x, out);
                }
            }
            crate::action::Kind::Pool(rules, _, _) => {
                for r in rules {
                    if !r.ported() {
                        out.push(format!("rule {}", r.name));
                    }
                }
            }
        }
    }
    let mut out = Vec::new();
    if let Some(a) = root_action(group) {
        walk(&a, &mut out);
    }
    out
}

// --- Dead code and control-flow clean-up (coreaction.cc) ---

/// As `ActionDeadCode::pushConsumed`.
fn push_consumed(fd: &mut Funcdata, val: u64, vn: VarnodeId, worklist: &mut Vec<VarnodeId>) {
    let v = fd.vn(vn);
    let newval = (val | v.consumed) & calc_mask(v.size);
    if newval == v.consumed && v.addlflags & vaf::VACCONSUME != 0 {
        return;
    }
    let written = v.is_written();
    let v = fd.vn_mut(vn);
    v.addlflags |= vaf::VACCONSUME;
    if v.addlflags & vaf::LISCONSUME == 0 {
        v.addlflags |= vaf::LISCONSUME;
        if written {
            worklist.push(vn);
        }
    }
    v.consumed = newval;
}

/// As `ActionDeadCode::propagateConsumed`.
fn propagate_consumed(fd: &mut Funcdata, worklist: &mut Vec<VarnodeId>) {
    let vn = worklist.pop().unwrap();
    let outc = fd.vn(vn).consumed;
    fd.vn_mut(vn).addlflags &= !vaf::LISCONSUME;
    let op = fd.vn(vn).def.unwrap();
    let all = u64::MAX;
    let in_ = |fd: &Funcdata, i: usize| fd.inp(op, i);
    let opc = fd.code(op);
    match opc {
        Opcode::IntMult => {
            let b = coveringmask(outc);
            let a = if fd.is_const(in_(fd, 1)) {
                let least = leastsigbit_set(fd.off(in_(fd, 1)));
                if least >= 0 {
                    (calc_mask(fd.size(vn)) >> least) & b
                } else {
                    0
                }
            } else {
                b
            };
            let (i0, i1) = (in_(fd, 0), in_(fd, 1));
            push_consumed(fd, a, i0, worklist);
            push_consumed(fd, b, i1, worklist);
        }
        Opcode::IntAdd | Opcode::IntSub => {
            let a = coveringmask(outc);
            let (i0, i1) = (in_(fd, 0), in_(fd, 1));
            push_consumed(fd, a, i0, worklist);
            push_consumed(fd, a, i1, worklist);
        }
        Opcode::SubPiece => {
            let sz = fd.off(in_(fd, 1)) as i64;
            let mut a = if !(0..8).contains(&sz) {
                0
            } else {
                outc << (sz * 8)
            };
            if a == 0 && outc != 0 && fd.size(in_(fd, 0)) > 8 {
                a = all ^ (all >> 1);
            }
            let b = if outc == 0 { 0 } else { all };
            let (i0, i1) = (in_(fd, 0), in_(fd, 1));
            push_consumed(fd, a, i0, worklist);
            push_consumed(fd, b, i1, worklist);
        }
        Opcode::Piece => {
            let sz = fd.size(in_(fd, 1));
            let (a, b);
            if fd.size(vn) > 8 {
                if sz >= 8 {
                    a = all;
                    b = outc;
                } else {
                    a = (outc >> (sz * 8)) ^ (all << (8 * (8 - sz)));
                    b = outc ^ a.wrapping_shl((sz * 8) as u32);
                }
            } else {
                a = outc.wrapping_shr((sz * 8) as u32);
                b = outc ^ a.wrapping_shl((sz * 8) as u32);
            }
            let (i0, i1) = (in_(fd, 0), in_(fd, 1));
            push_consumed(fd, a, i0, worklist);
            push_consumed(fd, b, i1, worklist);
        }
        Opcode::Indirect => {
            let i0 = in_(fd, 0);
            push_consumed(fd, outc, i0, worklist);
            let i1 = in_(fd, 1);
            if let Some(indop) = fd.iop_target(i1) {
                if !fd.op(indop).is_dead() {
                    if fd.code(indop) == Opcode::Copy {
                        let o = fd.outp(indop);
                        if fd.vn_characterize_overlap(o, vn) > 0 {
                            push_consumed(fd, all, o, worklist);
                            fd.op_mut(indop).flags |= of::INDIRECT_SOURCE;
                        }
                    } else {
                        fd.op_mut(indop).flags |= of::INDIRECT_SOURCE;
                    }
                }
            }
        }
        Opcode::Copy | Opcode::IntNegate | Opcode::IntZext => {
            let i0 = in_(fd, 0);
            push_consumed(fd, outc, i0, worklist);
        }
        Opcode::IntXor | Opcode::IntOr => {
            let (i0, i1) = (in_(fd, 0), in_(fd, 1));
            push_consumed(fd, outc, i0, worklist);
            push_consumed(fd, outc, i1, worklist);
        }
        Opcode::IntAnd => {
            let (i0, i1) = (in_(fd, 0), in_(fd, 1));
            if fd.is_const(i1) {
                let val = fd.off(i1);
                push_consumed(fd, outc & val, i0, worklist);
                push_consumed(fd, outc, i1, worklist);
            } else {
                push_consumed(fd, outc, i0, worklist);
                push_consumed(fd, outc, i1, worklist);
            }
        }
        Opcode::MultiEqual => {
            for i in 0..fd.op(op).num_input() {
                let v = in_(fd, i);
                push_consumed(fd, outc, v, worklist);
            }
        }
        Opcode::IntSext => {
            let b = calc_mask(fd.size(in_(fd, 0)));
            let mut a = outc & b;
            if outc > b {
                a |= b ^ (b >> 1);
            }
            let i0 = in_(fd, 0);
            push_consumed(fd, a, i0, worklist);
        }
        Opcode::IntLeft => {
            let (i0, i1) = (in_(fd, 0), in_(fd, 1));
            if fd.is_const(i1) {
                let mut sz = fd.size(vn);
                let sa = fd.off(i1) as i32;
                let mut a;
                if sz > 8 {
                    if sa >= 64 {
                        a = all;
                    } else {
                        a = outc.wrapping_shr(sa as u32) ^ all.wrapping_shl((64 - sa) as u32);
                    }
                    sz = 8 * sz - sa;
                    if sz < 64 {
                        let mask = all.wrapping_shl(sz as u32);
                        a &= !mask;
                    }
                } else {
                    a = outc.wrapping_shr(sa as u32);
                }
                let b = if outc == 0 { 0 } else { all };
                push_consumed(fd, a, i0, worklist);
                push_consumed(fd, b, i1, worklist);
            } else {
                let a = if outc == 0 { 0 } else { all };
                push_consumed(fd, a, i0, worklist);
                push_consumed(fd, a, i1, worklist);
            }
        }
        Opcode::IntRight => {
            let (i0, i1) = (in_(fd, 0), in_(fd, 1));
            if fd.is_const(i1) {
                let sa = fd.off(i1) as i32;
                let a = if sa >= 64 {
                    0
                } else {
                    outc.wrapping_shl(sa as u32)
                };
                let b = if outc == 0 { 0 } else { all };
                push_consumed(fd, a, i0, worklist);
                push_consumed(fd, b, i1, worklist);
            } else {
                let a = if outc == 0 { 0 } else { all };
                push_consumed(fd, a, i0, worklist);
                push_consumed(fd, a, i1, worklist);
            }
        }
        Opcode::IntLess | Opcode::IntLessEqual | Opcode::IntEqual | Opcode::IntNotEqual => {
            let (i0, i1) = (in_(fd, 0), in_(fd, 1));
            let a = if outc == 0 {
                0
            } else {
                fd.nzm(i0) | fd.nzm(i1)
            };
            push_consumed(fd, a, i0, worklist);
            push_consumed(fd, a, i1, worklist);
        }
        Opcode::Insert => {
            let mut a: u64 = 1u64.wrapping_shl(fd.off(in_(fd, 3)) as u32);
            a = a.wrapping_sub(1);
            let i1 = in_(fd, 1);
            push_consumed(fd, a, i1, worklist);
            a = a.wrapping_shl(fd.off(in_(fd, 2)) as u32);
            let i0 = in_(fd, 0);
            push_consumed(fd, outc & !a, i0, worklist);
            let b = if outc == 0 { 0 } else { all };
            let (i2, i3) = (in_(fd, 2), in_(fd, 3));
            push_consumed(fd, b, i2, worklist);
            push_consumed(fd, b, i3, worklist);
        }
        Opcode::Extract => {
            let mut a: u64 = 1u64.wrapping_shl(fd.off(in_(fd, 2)) as u32);
            a = a.wrapping_sub(1);
            a &= outc;
            a = a.wrapping_shl(fd.off(in_(fd, 1)) as u32);
            let i0 = in_(fd, 0);
            push_consumed(fd, a, i0, worklist);
            let b = if outc == 0 { 0 } else { all };
            let (i1, i2) = (in_(fd, 1), in_(fd, 2));
            push_consumed(fd, b, i1, worklist);
            push_consumed(fd, b, i2, worklist);
        }
        Opcode::PopCount | Opcode::LzCount => {
            let mut a = (16 * fd.size(in_(fd, 0)) - 1) as i64 as u64;
            a &= outc;
            let b = if a == 0 { 0 } else { all };
            let i0 = in_(fd, 0);
            push_consumed(fd, b, i0, worklist);
        }
        Opcode::Call | Opcode::CallInd => {}
        Opcode::FloatInt2Float => {
            let i0 = in_(fd, 0);
            let a = if outc != 0 {
                coveringmask(fd.nzm(i0))
            } else {
                0
            };
            push_consumed(fd, a, i0, worklist);
        }
        _ => {
            let a = if outc == 0 { 0 } else { all };
            for i in 0..fd.op(op).num_input() {
                let v = in_(fd, i);
                push_consumed(fd, a, v, worklist);
            }
        }
    }
}

/// As `ActionDeadCode::neverConsumed`.
fn never_consumed(fd: &mut Funcdata, vn: VarnodeId) -> bool {
    if fd.size(vn) > 8 {
        return false;
    }
    let desc = fd.vn(vn).descend.clone();
    for op in desc {
        if let Some(slot) = fd.op(op).slot(vn) {
            let c = fd.new_constant(fd.size(vn), 0);
            fd.op_set_input(op, c, slot);
        }
    }
    let op = fd.vn(vn).def.unwrap();
    if fd.op(op).is_call() {
        fd.op_unset_output(op);
    } else {
        fd.op_destroy(op);
    }
    true
}

/// As `ActionDeadCode::markConsumedParameters`.
fn mark_consumed_parameters(fd: &mut Funcdata, k: usize, worklist: &mut Vec<VarnodeId>) {
    let callop = fd.qlst[k].op;
    let i0 = fd.inp(callop, 0);
    push_consumed(fd, u64::MAX, i0, worklist);
    if fd.qlst[k].is_input_locked(&fd.glb.clone()) || fd.qlst[k].is_input_active {
        for i in 1..fd.op(callop).num_input() {
            let v = fd.inp(callop, i);
            push_consumed(fd, u64::MAX, v, worklist);
        }
        return;
    }
    for i in 1..fd.op(callop).num_input() {
        let vn = fd.inp(callop, i);
        let mut consume = if fd.vn(vn).is_auto_live() {
            u64::MAX
        } else {
            minimal_mask(fd.nzm(vn))
        };
        let bytes = fd.qlst[k].get_input_bytes_consumed(i);
        if bytes != 0 {
            consume &= calc_mask(bytes);
        }
        push_consumed(fd, consume, vn, worklist);
    }
}

/// As `ActionDeadCode::gatherConsumedReturn`.
fn gather_consumed_return(fd: &Funcdata) -> u64 {
    if fd.funcp.is_output_locked() || fd.activeoutput.is_some() {
        return u64::MAX;
    }
    let mut consume = 0u64;
    for &ret in &fd.obank.returnlist {
        if fd.op(ret).is_dead() {
            continue;
        }
        if fd.op(ret).num_input() > 1 {
            consume |= minimal_mask(fd.nzm(fd.inp(ret, 1)));
        }
    }
    let val = fd.funcp.return_bytes_consumed;
    if val != 0 {
        consume &= calc_mask(val);
    }
    consume
}

/// As `ActionDeadCode::lastChanceLoad`.
fn last_chance_load(fd: &mut Funcdata, worklist: &mut Vec<VarnodeId>) -> bool {
    if fd.heritage_pass() > 1 || fd.is_jumptable_recovery_on() {
        return false;
    }
    let mut res = false;
    for op in fd.obank.loadlist.clone() {
        if fd.op(op).is_dead() {
            continue;
        }
        let vn = fd.outp(op);
        if fd.vn(vn).addlflags & vaf::VACCONSUME != 0 {
            continue;
        }
        if fd.is_eventual_constant(fd.inp(op, 1), 3, 1) {
            push_consumed(fd, u64::MAX, vn, worklist);
            fd.vn_mut(vn).flags |= vf::AUTOLIVE_HOLD;
            res = true;
        }
    }
    res
}

/// As `ActionDeadCode::apply`.
pub fn dead_code(fd: &mut Funcdata) -> Result<()> {
    let mut worklist: Vec<VarnodeId> = Vec::new();
    for vn in fd.loc_all() {
        let v = fd.vn_mut(vn);
        v.addlflags &= !(vaf::LISCONSUME | vaf::VACCONSUME);
        v.consumed = 0;
        if v.is_addr_force() && !v.is_directwrite() {
            v.flags &= !vf::ADDRFORCE;
        }
    }
    let glb = fd.glb.clone();
    for spc in 0..glb.spaces.spaces.len() as SpaceId {
        if !glb.spaces.get(spc).does_deadcode() {
            continue;
        }
        if fd.heritage.dead_removal_allowed(spc) {
            continue;
        }
        for vn in fd.loc_space(spc) {
            push_consumed(fd, u64::MAX, vn, &mut worklist);
        }
    }
    let return_consume = gather_consumed_return(fd);
    for op in fd.obank.list(true) {
        fd.op_mut(op).flags &= !of::INDIRECT_SOURCE;
        let o = fd.op(op);
        if o.is_call() {
            if o.is_call_without_spec() {
                for i in 0..fd.op(op).num_input() {
                    let v = fd.inp(op, i);
                    push_consumed(fd, u64::MAX, v, &mut worklist);
                }
            }
            if !fd.op(op).is_assignment() {
                continue;
            }
            if fd.op(op).holds_output() {
                let v = fd.outp(op);
                push_consumed(fd, u64::MAX, v, &mut worklist);
            }
        } else if !o.is_assignment() {
            let opc = o.opcode;
            if opc == Opcode::Return {
                let v = fd.inp(op, 0);
                push_consumed(fd, u64::MAX, v, &mut worklist);
                for i in 1..fd.op(op).num_input() {
                    let v = fd.inp(op, i);
                    push_consumed(fd, return_consume, v, &mut worklist);
                }
            } else if opc == Opcode::BranchInd {
                // findJumpTable: jump-table recovery is not ported, so the
                // switch variable is fully consumed (no table's mask).
                let v = fd.inp(op, 0);
                push_consumed(fd, u64::MAX, v, &mut worklist);
            } else {
                for i in 0..fd.op(op).num_input() {
                    let v = fd.inp(op, i);
                    push_consumed(fd, u64::MAX, v, &mut worklist);
                }
            }
            continue;
        } else {
            for i in 0..fd.op(op).num_input() {
                let v = fd.inp(op, i);
                if fd.vn(v).is_auto_live() {
                    push_consumed(fd, u64::MAX, v, &mut worklist);
                }
            }
        }
        let v = fd.outp(op);
        if fd.vn(v).is_auto_live() {
            push_consumed(fd, u64::MAX, v, &mut worklist);
        }
    }
    for k in 0..fd.num_calls() {
        mark_consumed_parameters(fd, k, &mut worklist);
    }
    while !worklist.is_empty() {
        propagate_consumed(fd, &mut worklist);
    }
    if last_chance_load(fd, &mut worklist) {
        while !worklist.is_empty() {
            propagate_consumed(fd, &mut worklist);
        }
    }
    for spc in 0..glb.spaces.spaces.len() as SpaceId {
        if !glb.spaces.get(spc).does_deadcode() {
            continue;
        }
        if !fd.heritage.dead_removal_allowed(spc) {
            continue;
        }
        let mut changecount = 0;
        for vn in fd.loc_space(spc) {
            if fd.vn(vn).gone || !fd.vn(vn).is_written() {
                continue;
            }
            let vacflag = fd.vn(vn).addlflags & vaf::VACCONSUME != 0;
            fd.vn_mut(vn).addlflags &= !(vaf::LISCONSUME | vaf::VACCONSUME);
            if !vacflag {
                let op = fd.vn(vn).def.unwrap();
                changecount += 1;
                if fd.op(op).is_call() {
                    fd.op_unset_output(op);
                } else {
                    fd.op_destroy(op);
                }
            } else if fd.vn(vn).consumed == 0 && never_consumed(fd, vn) {
                changecount += 1;
            }
        }
        if changecount != 0 {
            fd.heritage.seen_dead_code(spc);
        }
    }
    fd.clear_dead_varnodes();
    fd.obank.destroy_dead();
    Ok(())
}

impl Funcdata {
    /// As `Funcdata::clearDeadVarnodes`.
    pub fn clear_dead_varnodes(&mut self) {
        for vn in self.loc_all() {
            if self.vn(vn).gone {
                continue;
            }
            if self.vn(vn).has_no_descend() {
                if self.vn(vn).is_input() && !self.vn(vn).is_locked_input() {
                    self.make_free(vn);
                }
                if self.vn(vn).is_free() {
                    self.delete_varnode(vn);
                }
            }
        }
    }

    /// As `Funcdata::calcNZMask`.
    pub fn calc_nz_mask(&mut self) {
        let mut marked = std::collections::HashSet::new();
        let alive = self.obank.list(true);
        for &op in &alive {
            if marked.contains(&op) {
                continue;
            }
            let mut stack: Vec<(OpId, usize)> = vec![(op, 0)];
            marked.insert(op);
            while let Some(&(nop, slot)) = stack.last() {
                if slot >= self.op(nop).num_input() {
                    if let Some(out) = self.op(nop).output {
                        let m = self.get_nz_mask_local(nop, true);
                        self.vn_mut(out).nzm = m;
                    }
                    stack.pop();
                    continue;
                }
                stack.last_mut().unwrap().1 += 1;
                if self.code(nop) == Opcode::MultiEqual {
                    if let Some(p) = self.op(nop).parent {
                        if self.bl(p).is_loop_in(slot) {
                            continue;
                        }
                    }
                }
                let vn = self.inp(nop, slot);
                if !self.vn(vn).is_written() {
                    let v = self.vn_mut(vn);
                    if v.is_constant() {
                        v.nzm = v.loc.offset;
                    } else {
                        v.nzm = calc_mask(v.size);
                        if v.is_spacebase() {
                            v.nzm &= !0xff;
                        }
                    }
                } else {
                    let d = self.vn(vn).def.unwrap();
                    if !marked.contains(&d) {
                        marked.insert(d);
                        stack.push((d, 0));
                    }
                }
            }
        }
        let mut worklist: Vec<OpId> = alive
            .iter()
            .copied()
            .filter(|&op| self.code(op) == Opcode::MultiEqual)
            .collect();
        let mut guard = 0u64;
        while let Some(op) = worklist.pop() {
            guard += 1;
            if guard > 50_000_000 {
                break;
            }
            let Some(vn) = self.op(op).output else {
                continue;
            };
            let m = self.get_nz_mask_local(op, false);
            if m != self.vn(vn).nzm {
                self.vn_mut(vn).nzm = m;
                worklist.extend(self.vn(vn).descend.iter().copied());
            }
        }
    }
}

/// As `ActionRedundBranch::apply`.
fn redund_branch(fd: &mut Funcdata, count: &mut i32) -> Result<()> {
    let mut i: isize = 0;
    while (i as usize) < fd.basic_blocks().len() {
        let bb = fd.basic_blocks()[i as usize];
        i += 1;
        if fd.bl(bb).size_out() == 0 {
            continue;
        }
        let bl = fd.bl(bb).get_out(0);
        if fd.bl(bb).size_out() == 1 {
            if fd.bl(bl).size_in() == 1 && !fd.bl(bl).is_entry_point() && !fd.bl(bb).is_switch_out()
            {
                fd.splice_block_basic(bb)?;
                *count += 1;
                i = 0;
            }
            continue;
        }
        let n = fd.bl(bb).size_out();
        if (1..n).any(|j| fd.bl(bb).get_out(j) != bl) {
            continue;
        }
        fd.remove_branch(bb, 1)?;
        *count += 1;
    }
    Ok(())
}

/// As `ActionDeterminedBranch::apply`.
fn determined_branch(fd: &mut Funcdata, count: &mut i32) -> Result<()> {
    let mut i = 0;
    while i < fd.basic_blocks().len() {
        let bb = fd.basic_blocks()[i];
        i += 1;
        let Some(cbranch) = fd.last_op(bb) else {
            continue;
        };
        if fd.code(cbranch) != Opcode::CBranch {
            continue;
        }
        let c = fd.inp(cbranch, 1);
        if !fd.is_const(c) {
            continue;
        }
        let val = fd.off(c);
        let num = if (val != 0) != fd.op(cbranch).is_boolean_flip() {
            0
        } else {
            1
        };
        fd.remove_branch(bb, num)?;
        *count += 1;
    }
    Ok(())
}

/// As `ActionDoNothing::apply`.
fn do_nothing(fd: &mut Funcdata, count: &mut i32) -> Result<()> {
    for i in 0..fd.basic_blocks().len() {
        let bb = fd.basic_blocks()[i];
        if !fd.is_do_nothing(bb) {
            continue;
        }
        if fd.bl(bb).size_out() == 1 && fd.bl(bb).get_out(0) == bb {
            if fd.bl(bb).flags & F_DONOTHING_LOOP == 0 {
                fd.bl_mut(bb).flags |= F_DONOTHING_LOOP;
                let st = fd.block_start(bb);
                fd.warning("Do nothing block with infinite loop", st);
            }
        } else if fd.unblocked_multi(bb, 0) {
            fd.remove_do_nothing_block(bb)?;
            *count += 1;
            return Ok(());
        }
    }
    Ok(())
}

// --- Prototypes, parameters and return values (coreaction.cc) ---

impl Funcdata {
    /// As `Funcdata::initActiveOutput`.
    pub fn init_active_output(&mut self) {
        let glb = self.glb.clone();
        let mut a = crate::fspec::ParamActive::new(false);
        let mut maxdelay = self.funcp.max_output_delay(&glb);
        if maxdelay > 0 {
            maxdelay = 3;
        }
        a.maxpass = maxdelay;
        self.activeoutput = Some(a);
    }
}

/// As `ActionPrototypeTypes::extendInput`.
fn extend_input(
    fd: &mut Funcdata,
    invn: VarnodeId,
    param_ty: crate::types::TypeId,
    topbl: BlockId,
) {
    let glb = fd.glb.clone();
    let (a, s) = (fd.vn(invn).loc, fd.size(invn));
    let (mut res, vdata) = fd.funcp.assumed_input_extension(&glb, &a, s);
    if res == Opcode::Copy {
        return;
    }
    if res == Opcode::Piece {
        res = if glb.types.borrow().meta(param_ty) == crate::types::Meta::Int {
            Opcode::IntSext
        } else {
            Opcode::IntZext
        };
    }
    let st = fd.block_start(topbl);
    let op = fd.new_op(1, st);
    fd.new_varnode_out(vdata.size as i32, vdata.addr(), op);
    fd.op_set_opcode(op, res);
    fd.op_set_input(op, invn, 0);
    fd.op_insert_begin(op, topbl);
}

/// As `ActionPrototypeTypes::apply`.
fn prototype_types(fd: &mut Funcdata) -> Result<()> {
    let glb = fd.glb.clone();
    let evalfp = glb.evalfp_current.unwrap_or(glb.default_model);
    if !fd.funcp.is_model_locked() && fd.funcp.model != Some(evalfp) {
        fd.funcp.set_model(&glb, Some(evalfp));
    }
    if fd.funcp.flags & crate::fspec::fp::HAS_THISPTR != 0 {
        return Err("prototype with a this pointer (prepareThisPointer is not ported yet)".into());
    }
    let rets = fd.obank.returnlist.clone();
    for &op in &rets {
        if fd.op(op).is_dead() {
            continue;
        }
        let in0 = fd.inp(op, 0);
        if !fd.is_const(in0) {
            let c = fd.new_constant(fd.size(in0), 0);
            fd.op_set_input(op, c, 0);
        }
    }
    if fd.funcp.is_output_locked() {
        let out = fd.funcp.get_output(&glb).unwrap();
        if glb.types.borrow().meta(out.ty) != crate::types::Meta::Void {
            for &op in &rets {
                if fd.op(op).is_dead() || fd.op(op).flags & HALT_TYPE != 0 {
                    continue;
                }
                let vn = fd.new_varnode(out.size, out.addr);
                let n = fd.op(op).num_input();
                fd.op_insert_input(op, vn, n);
                fd.vn_update_type(vn, out.ty, true, true);
            }
        }
    } else {
        fd.init_active_output();
    }
    // A truncated default code space needs a ZEXT of the truncated stack
    // pointer; no language the port reads has one.
    if fd.funcp.is_input_locked(&glb) {
        let topbl = fd.basic_blocks().first().copied();
        let num = fd.funcp.num_params(&glb);
        for i in 0..num {
            let Some(param) = fd.funcp.get_param(&glb, i) else {
                continue;
            };
            let vn = fd.new_varnode(param.size, param.addr);
            let vn = fd.set_input_varnode(vn)?;
            fd.vn_mut(vn).addlflags |= vaf::LOCKED_INPUT;
            if let Some(t) = topbl {
                extend_input(fd, vn, param.ty, t);
            }
        }
    }
    Ok(())
}

/// The flags `PcodeOp::getHaltType` reads.
const HALT_TYPE: u32 =
    of::HALT | of::BADINSTRUCTION | of::UNIMPLEMENTED | of::NORETURN | of::MISSING;

/// As `ActionFuncLink::funcLinkInput`.
fn func_link_input(fd: &mut Funcdata, k: usize) -> Result<()> {
    let glb = fd.glb.clone();
    let inputlocked = fd.qlst[k].is_input_locked(&glb);
    let varargs = fd.qlst[k].proto.is_dotdotdot();
    let mut spacebase = fd.qlst[k].proto.spacebase(&glb);
    if !inputlocked || varargs {
        fd.qlst[k].init_active_input(&glb);
    }
    if inputlocked {
        let op = fd.qlst[k].op;
        let numparam = fd.qlst[k].proto.num_params(&glb);
        let mut setplaceholder = varargs;
        for i in 0..numparam {
            let param = fd.qlst[k].proto.get_param(&glb, i).unwrap();
            fd.qlst[k]
                .activeinput
                .register_trial(&glb, param.addr, param.size);
            fd.qlst[k].activeinput.trial[i].mark_active();
            if varargs {
                fd.qlst[k].activeinput.trial[i].fixed_position = i as i32;
            }
            let spc = param.addr.space;
            if fd.space(spc).kind == SpaceType::Spacebase {
                let loadval = fd.op_stack_load(spc, param.addr.offset, param.size, op, None, false);
                let n = fd.op(op).num_input();
                fd.op_insert_input(op, loadval, n);
                if !setplaceholder {
                    setplaceholder = true;
                    fd.vn_mut(loadval).addlflags |= vaf::SPACEBASE_PLACEHOLDER;
                    spacebase = None;
                }
            } else {
                let v = fd.new_varnode(param.size, param.addr);
                let n = fd.op(op).num_input();
                fd.op_insert_input(op, v, n);
            }
        }
    }
    if let Some(sb) = spacebase {
        fd.create_placeholder(k, sb);
    }
    Ok(())
}

/// As `ActionFuncLink::funcLinkOutput`.
fn func_link_output(fd: &mut Funcdata, k: usize) -> Result<()> {
    let glb = fd.glb.clone();
    let callop = fd.qlst[k].op;
    if let Some(out) = fd.op(callop).output {
        if fd.space(fd.vn(out).loc.space).kind == SpaceType::Internal {
            let mut s = String::from("CALL op at ");
            glb.print_raw_addr(&mut s, &fd.op(callop).addr());
            s.push_str(" has an unexpected output varnode");
            return Err(s.into());
        }
        fd.op_unset_output(callop);
    }
    if fd.qlst[k].proto.is_output_locked() {
        let outparam = fd.qlst[k].proto.get_output(&glb).unwrap();
        let meta = glb.types.borrow().meta(outparam.ty);
        if meta != crate::types::Meta::Void {
            let sz = outparam.size;
            if sz == 1 && meta == crate::types::Meta::Bool && fd.flags & ff::TYPERECOVERY_ON != 0 {
                fd.op_mut(callop).flags |= of::CALCULATED_BOOL;
            }
            let addr = outparam.addr;
            if fd.space(addr.space).kind == SpaceType::Spacebase {
                fd.qlst[k].is_stack_output_lock = true;
                return Ok(());
            }
            fd.new_varnode_out(sz, addr, callop);
            let (mut res, vdata) = fd.qlst[k].proto.assumed_output_extension(&glb, &addr, sz);
            if res == Opcode::Piece {
                res = if meta == crate::types::Meta::Int {
                    Opcode::IntSext
                } else {
                    Opcode::IntZext
                };
            }
            if res != Opcode::Copy {
                let pc = fd.op(callop).addr();
                let op = fd.new_op(1, pc);
                fd.new_varnode_out(vdata.size as i32, vdata.addr(), op);
                let invn = fd.new_varnode(sz, addr);
                fd.op_set_input(op, invn, 0);
                fd.op_set_opcode(op, res);
                fd.op_insert_after(op, callop);
            }
        }
    } else {
        fd.qlst[k].init_active_output(&glb);
    }
    Ok(())
}

/// As `ActionFuncLink::apply`.
fn func_link(fd: &mut Funcdata) -> Result<()> {
    for k in 0..fd.num_calls() {
        func_link_input(fd, k)?;
        func_link_output(fd, k)?;
    }
    Ok(())
}

/// As `ActionActiveParam::apply`.
fn active_param(fd: &mut Funcdata, count: &mut i32) -> Result<()> {
    let glb = fd.glb.clone();
    let mut aliascheck = crate::varmap::AliasChecker::gather(fd, glb.stack_space(), true);
    for k in 0..fd.num_calls() {
        if !fd.qlst[k].is_input_active {
            continue;
        }
        let r: Result<()> = (|| {
            let op = fd.qlst[k].op;
            let trimmable = fd.qlst[k].activeinput.numpasses > 0 || fd.code(op) != Opcode::CallInd;
            if !fd.qlst[k].activeinput.isfullychecked {
                fd.check_input_trial_use(k, &mut aliascheck)?;
            }
            let a = &mut fd.qlst[k].activeinput;
            a.numpasses += 1;
            if a.numpasses > a.maxpass {
                a.isfullychecked = true;
            } else {
                *count += 1;
            }
            if trimmable && fd.qlst[k].activeinput.isfullychecked {
                if fd.qlst[k].activeinput.needsfinalcheck {
                    fd.final_input_check(k);
                }
                // resolveModel: merged models are not resolved by trials
                // yet (ProtoModelMerged::selectModel).
                let proto = fd.qlst[k].proto.clone();
                let mut active = std::mem::replace(
                    &mut fd.qlst[k].activeinput,
                    crate::fspec::ParamActive::new(true),
                );
                let res = proto.derive_input_map(&glb, &mut active);
                fd.qlst[k].activeinput = active;
                res?;
                fd.build_input_from_trials(k)?;
                fd.qlst[k].is_input_active = false;
                *count += 1;
            }
            Ok(())
        })();
        if let Err(e) = r {
            let mut s = format!("Error processing {}", fd.qlst[k].name);
            let op = fd.qlst[k].op;
            s.push_str(" called at ");
            let sq = fd.op(op).start;
            glb.print_raw_addr(&mut s, &sq.pc);
            s.push_str(&format!(":{}", sq.uniq));
            s.push_str(&format!(": {}", e.0));
            return Err(s.into());
        }
    }
    Ok(())
}

/// As `ActionActiveReturn::apply`.
fn active_return(fd: &mut Funcdata, count: &mut i32) -> Result<()> {
    let glb = fd.glb.clone();
    for k in 0..fd.num_calls() {
        if !fd.qlst[k].is_output_active {
            continue;
        }
        let trialvn = fd.check_output_trial_use(k)?;
        let proto = fd.qlst[k].proto.clone();
        let mut active = std::mem::replace(
            &mut fd.qlst[k].activeoutput,
            crate::fspec::ParamActive::new(true),
        );
        let res = proto.derive_output_map(&glb, &mut active);
        fd.qlst[k].activeoutput = active;
        res?;
        fd.build_output_from_trials(k, &trialvn)?;
        fd.qlst[k].is_output_active = false;
        *count += 1;
    }
    Ok(())
}

/// As `ActionReturnRecovery::buildReturnOutput`.
fn build_return_output(
    fd: &mut Funcdata,
    active: &crate::fspec::ParamActive,
    retop: OpId,
) -> Result<()> {
    let glb = fd.glb.clone();
    let mut newparam = vec![fd.inp(retop, 0)];
    for t in &active.trial {
        if !t.is_used() || t.slot as usize >= fd.op(retop).num_input() {
            break;
        }
        newparam.push(fd.inp(retop, t.slot as usize));
    }
    if newparam.len() <= 2 {
        fd.op_set_all_input(retop, &newparam);
    } else if newparam.len() == 3 {
        let (lovn, hivn) = (newparam[1], newparam[2]);
        let (lo, hi) = (&active.trial[0], &active.trial[1]);
        let joinaddr = glb.construct_join_address(
            VarnodeData {
                space: hi.addr.space,
                offset: hi.addr.offset,
                size: hi.size as u32,
            },
            VarnodeData {
                space: lo.addr.space,
                offset: lo.addr.offset,
                size: lo.size as u32,
            },
        );
        let pc = fd.op(retop).addr();
        let newop = fd.new_op(2, pc);
        fd.op_set_opcode(newop, Opcode::Piece);
        let newwhole = fd.new_varnode_out(hi.size + lo.size, joinaddr, newop);
        fd.vn_mut(newwhole).addlflags |= vaf::WRITEMASK;
        fd.op_insert_before(newop, retop);
        newparam.pop();
        *newparam.last_mut().unwrap() = newwhole;
        fd.op_set_all_input(retop, &newparam);
        fd.op_set_input(newop, hivn, 0);
        fd.op_set_input(newop, lovn, 1);
    } else {
        let mut newparam = vec![fd.inp(retop, 0)];
        let mut offmatch = 0;
        let mut preexist: Option<VarnodeId> = None;
        for t in &active.trial {
            if !t.is_used() || t.slot as usize >= fd.op(retop).num_input() {
                break;
            }
            match preexist {
                None => {
                    preexist = Some(fd.inp(retop, t.slot as usize));
                    offmatch = t.offset + t.size;
                }
                Some(pre) if offmatch == t.offset => {
                    offmatch += t.size;
                    let vn = fd.inp(retop, t.slot as usize);
                    let pc = fd.op(retop).addr();
                    let newop = fd.new_op(2, pc);
                    fd.op_set_opcode(newop, Opcode::Piece);
                    let mut addr = fd.vn(pre).loc;
                    if fd.vn(vn).loc < addr {
                        addr = fd.vn(vn).loc;
                    }
                    let newout = fd.new_varnode_out(fd.size(pre) + fd.size(vn), addr, newop);
                    fd.vn_mut(newout).addlflags |= vaf::WRITEMASK;
                    fd.op_set_input(newop, vn, 0);
                    fd.op_set_input(newop, pre, 1);
                    fd.op_insert_before(newop, retop);
                    preexist = Some(newout);
                }
                Some(_) => break,
            }
        }
        if let Some(p) = preexist {
            newparam.push(p);
        }
        fd.op_set_all_input(retop, &newparam);
    }
    Ok(())
}

/// As `ActionReturnRecovery::apply`.
fn return_recovery(fd: &mut Funcdata, count: &mut i32) -> Result<()> {
    let Some(mut active) = fd.activeoutput.take() else {
        return Ok(());
    };
    let glb = fd.glb.clone();
    let maxancestor = glb.options.borrow().trim_recurse_max;
    let rets = fd.obank.returnlist.clone();
    // The trials' checks see the active output in place (onlyOpUse asks
    // whether returns are being analyzed).
    fd.activeoutput = Some(active.clone());
    for &op in &rets {
        if fd.op(op).is_dead() || fd.op(op).flags & HALT_TYPE != 0 {
            continue;
        }
        for i in 0..active.trial.len() {
            let mut trial = active.trial[i].clone();
            if trial.is_checked() {
                continue;
            }
            let slot = trial.slot as usize;
            let vn = fd.inp(op, slot);
            if crate::funcdata_varnode::AncestorRealistic::new(fd)
                .execute(op, slot, &mut trial, false)
                && fd.ancestor_op_use(maxancestor, vn, op, &mut trial, 0, 0)
            {
                trial.mark_active();
            }
            active.trial[i] = trial;
            *count += 1;
        }
    }
    fd.activeoutput = None;
    active.numpasses += 1;
    if active.numpasses > active.maxpass {
        active.isfullychecked = true;
    }
    if active.isfullychecked {
        let proto = fd.funcp.clone();
        proto.derive_output_map(&glb, &mut active)?;
        let rets = fd.obank.returnlist.clone();
        for op in rets {
            if fd.op(op).is_dead() || fd.op(op).flags & HALT_TYPE != 0 {
                continue;
            }
            build_return_output(fd, &active, op)?;
        }
        *count += 1;
    } else {
        fd.activeoutput = Some(active);
    }
    Ok(())
}
