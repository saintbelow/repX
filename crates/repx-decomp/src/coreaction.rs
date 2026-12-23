// Ported from Ghidra 12.0.3's coreaction.hh, coreaction.cc (the universal
// action and its groups) and funcdata.cc's startProcessing (Apache-2.0);
// see third_party/ghidra/NOTICE.
//! The decompiler's process: Ghidra's universal action, in Ghidra's order,
//! and the actions ported so far. An action not yet ported is in the tree
//! as [`Leaf::NotPorted`]: it does nothing, so a group that needs it gives
//! output that differs from Ghidra's, which the tests report.

use crate::action::{Action, RULE_ONCEPERFUNC, RULE_REPEATAPPLY};
use crate::address::*;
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
    NotPorted(&'static str),
}

impl Leaf {
    pub fn reset(&mut self, _fd: &mut Funcdata) {}

    pub fn apply(&mut self, fd: &mut Funcdata, count: &mut i32) -> Result<i32> {
        match self {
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

/// As `ActionDefaultParams::apply` (callee prototypes come from the
/// default model until the symbol database is ported).
fn default_params(fd: &mut Funcdata) {
    let glb = fd.glb.clone();
    let evalfp = glb.evalfp_called.unwrap_or(glb.default_model);
    for fc in fd.qlst.iter_mut() {
        if !fc.proto.has_model() {
            fc.proto = FuncProto::new_with_model(&glb, evalfp);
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
            np("directwrite", "protorecovery_a"),
            np("directwrite", "protorecovery_b"),
            np("activeparam", "protorecovery"),
            np("returnrecovery", "protorecovery"),
            np("restrictlocal", "localrecovery"),
            np("deadcode", "deadcode"),
            np("dynamicmapping", "dynamic"),
            np("restructure_varnode", "localrecovery"),
            leaf(0, "spacebase", base, Leaf::Spacebase),
            np("nonzeromask", "analysis"),
            np("infertypes", "typerecovery"),
            stackstall,
            np("redundbranch", "deadcontrolflow"),
            np("blockstructure", "blockrecovery"),
            np("constantptr", "typerecovery"),
            Action::pool(RULE_REPEATAPPLY, "oppool2", oppool2),
            np("determinedbranch", "unreachable"),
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
            np("directwrite", "protorecovery_a"),
            np("directwrite", "protorecovery_b"),
            np("deadcode", "deadcode"),
            np("donothing", "deadcontrolflow"),
            np("switchnorm", "switchnorm"),
            np("returnsplit", "returnsplit"),
            np("unjustparams", "protorecovery"),
            leaf(0, "starttypes", "typerecovery", Leaf::StartTypes),
            np("activereturn", "protorecovery"),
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
            np("prototypetypes", "protorecovery"),
            np("funclink", "protorecovery"),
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
