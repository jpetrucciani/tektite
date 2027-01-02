//! Core SSA/CFG Mid-level IR (MIR) data types and module containers.

use crate::fusion::DataFramePlan;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use tektite_syntax::ast::{ExportTarget, ParamMode};
use tektite_types::{BitStructLayout, StructInfo, Ty};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct BlockId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct LocalId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct VReg(pub u32);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MirType {
    Void,
    Bool,
    U8,
    U16,
    I32,
    U32,
    I64,
    U64,
    F32,
    F64,
    F64x2,
    I64x2,
    Ptr,
    Str,
    Vec,
    Map,
    StrMap,
    StrVec,
    Bytes,
    ByteBuf,
    IntArr,
    Enum(String),
    Slice(Box<MirType>),
    Struct(String),
    BitStruct(String),
}

impl MirType {
    #[must_use]
    pub fn from_ty(ty: &Ty) -> Self {
        match ty {
            Ty::Unit | Ty::Never => Self::Void,
            Ty::Bool => Self::Bool,
            Ty::I8 | Ty::I16 | Ty::I32 | Ty::I64 | Ty::Isize => Self::I64,
            Ty::U8 | Ty::U16 | Ty::U32 | Ty::U64 | Ty::Usize => Self::U64,
            Ty::F32 | Ty::F64 => Self::F64,
            Ty::Str => Self::Str,
            Ty::Vec(_) => Self::Vec,
            Ty::Map(_, _) => Self::Map,
            Ty::Enum(e) => Self::Enum(e.clone()),
            Ty::Option(_) => Self::Enum("Option".to_string()),
            Ty::Result(_, _) => Self::Enum("Result".to_string()),
            Ty::Slice(inner) | Ty::SliceMut(inner) => {
                let elem = match inner.as_ref() {
                    Ty::U8 | Ty::I8 => Self::U8,
                    Ty::U16 | Ty::I16 => Self::U16,
                    Ty::I32 => Self::I32,
                    Ty::U32 => Self::U32,
                    Ty::F32 => Self::F32,
                    other => Self::from_ty(other),
                };
                Self::Slice(Box::new(elem))
            }
            Ty::Path => Self::Slice(Box::new(Self::U8)),
            Ty::Struct(name) if name == "Bytes" => Self::Bytes,
            Ty::Struct(name) if name == "ByteBuf" => Self::ByteBuf,
            Ty::Struct(name) if name == "IntArr" => Self::IntArr,
            Ty::Struct(name) if name == "StrMap" => Self::StrMap,
            Ty::Struct(name) if name == "StrVec" => Self::StrVec,
            Ty::Struct(name) => Self::Struct(name.clone()),
            Ty::BitStruct(name) => Self::BitStruct(name.clone()),
            _ => Self::I64,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MirParam {
    pub local: LocalId,
    pub name: String,
    pub ty: MirType,
    pub mode: ParamMode,
    /// MVS guarantees non-aliasing for `inout` and owned/slice parameters.
    pub noalias: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MirLocal {
    pub id: LocalId,
    pub name: String,
    pub ty: MirType,
    pub mutable: bool,
    pub is_inout_ptr: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CowStrategy {
    InPlaceProven,
    CowRuntimeCheck,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CowDecision {
    pub variable: String,
    pub strategy: CowStrategy,
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum MirBinOp {
    IAdd,
    /// Proven non-overflowing signed 64-bit add (used for bounded non-negative loop IVs so
    /// C11/LLVM SCEV can prove `i >= 0`, elide bounds checks, and auto-vectorize).
    IAddNsw,
    ISub,
    IMul,
    IDiv,
    IRem,
    UDiv,
    URem,
    FAdd,
    FSub,
    FMul,
    FDiv,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    ULt,
    ULe,
    UGt,
    UGe,
    FEq,
    FNe,
    FLt,
    FLe,
    FGt,
    FGe,
    And,
    Or,
    BitAnd,
    BitOr,
    BitXor,
    Shl,
    Shr,
    UShr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum MirUnaryOp {
    INeg,
    FNeg,
    Not,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum MirSimdOp {
    F64x2Add,
    F64x2Sub,
    F64x2Mul,
    I64x2Add,
    I64x2Sub,
    I64x2Xor,
    I64x2And,
    I64x2Or,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum MirInst {
    ConstInt(VReg, i64),
    ConstFloat(VReg, f64),
    ConstBool(VReg, bool),
    ConstStr(VReg, String),
    /// Compile-time pre-compressed static web asset (`embed_asset("path")`):
    /// raw bytes + Gzip level 9 + Brotli quality 11 + BLAKE3 ETag + MIME type baked into `.rodata`.
    ConstAsset {
        dst: VReg,
        path: String,
        mime: String,
        etag: String,
        raw: Vec<u8>,
        gzip: Vec<u8>,
        brotli: Vec<u8>,
    },
    /// Address of a compiled Tektite function (passed as `i64` callback pointer).
    FnAddr(VReg, String),
    LoadLocal(VReg, LocalId),
    StoreLocal(LocalId, VReg),
    /// Address of stack slot for `inout` pass-by-pointer calls.
    AddrOfLocal(VReg, LocalId),
    /// Dereference an `inout` pointer parameter.
    LoadPtr(VReg, VReg, MirType),
    /// Store through an `inout` pointer parameter.
    StorePtr(VReg, VReg),
    BinOp(VReg, MirBinOp, VReg, VReg),
    UnaryOp(VReg, MirUnaryOp, VReg),
    CastIntToFloat(VReg, VReg),
    CastFloatToInt(VReg, VReg),
    /// Exact IEEE-754 64-bit bit-preserving `f64 -> i64` reinterpret (single `vmovq`).
    F64ToBits(VReg, VReg),
    /// Exact IEEE-754 64-bit bit-preserving `i64 -> f64` reinterpret (single `vmovq`).
    I64ToF64Bits(VReg, VReg),
    Sqrt(VReg, VReg),
    /// IEEE-754 `f64` absolute value (`fabs` / `f64.abs`).
    Fabs(VReg, VReg),
    /// 128-bit SIMD: splat scalar `f64` into both lanes of `f64x2`.
    SimdSplatF64(VReg, VReg),
    /// 128-bit SIMD: splat scalar `i64` into both lanes of `i64x2`.
    SimdSplatI64(VReg, VReg),
    /// 128-bit SIMD: load 2 contiguous `f64` lanes from `slice[idx..idx+2]` (bounds proven).
    SimdLoadF64x2 {
        dst: VReg,
        slice: LocalId,
        idx: VReg,
    },
    /// 128-bit SIMD: load 2 contiguous `i64` lanes from `slice[idx..idx+2]` (bounds proven).
    SimdLoadI64x2 {
        dst: VReg,
        slice: LocalId,
        idx: VReg,
    },
    /// 128-bit SIMD binary lane-wise operation (`f64x2` / `i64x2`).
    SimdBinOp(VReg, MirSimdOp, VReg, VReg),
    /// 128-bit SIMD horizontal sum of `f64x2` -> `f64`.
    SimdReduceAddF64(VReg, VReg),
    /// 128-bit SIMD horizontal sum of `i64x2` -> `i64`.
    SimdReduceAddI64(VReg, VReg),
    SliceLen(VReg, LocalId),
    SliceLoad {
        dst: VReg,
        slice: LocalId,
        idx: VReg,
        elem_ty: MirType,
        bounds_elided: bool,
    },
    /// Direct mutable slice element store (`SliceMut<T>`): zero handle-table lookup, optional refinement bounds elision.
    SliceStore {
        slice: LocalId,
        idx: VReg,
        val: VReg,
        elem_ty: MirType,
        bounds_elided: bool,
    },
    /// Compare `haystack[start..end] == needle` via zero-copy slice compare.
    SliceRangeEq {
        dst: VReg,
        haystack: LocalId,
        start: VReg,
        end: VReg,
        needle: LocalId,
    },
    /// Zero-copy `bitstruct` view over a `Slice<u8>` buffer pointer.
    BitStructView {
        dst: VReg,
        slice: LocalId,
        struct_name: String,
    },
    /// Endian-aware wire field load from a `bitstruct` base pointer.
    BitStructFieldLoad {
        dst: VReg,
        base_ptr: VReg,
        byte_offset: usize,
        byte_size: usize,
        big_endian: bool,
    },
    /// Compile-time constant `.rodata` integer array load (`CONST_ARR[idx]`).
    ConstArrayLoad {
        dst: VReg,
        name: String,
        idx: VReg,
    },
    /// Compile-time embedded bytes (`embed_file!`).
    EmbedBytes {
        dst: VReg,
        bytes: Vec<u8>,
    },
    StructConstruct {
        dst: VReg,
        struct_name: String,
        fields: Vec<(String, VReg)>,
    },
    StructField {
        dst: VReg,
        base: VReg,
        struct_name: String,
        field: String,
        field_index: usize,
    },
    Call {
        dst: Option<VReg>,
        callee: String,
        args: Vec<VReg>,
    },
    Assume(VReg),
    Assert {
        cond: VReg,
        line: i64,
    },
    AssertEq {
        lhs: VReg,
        rhs: VReg,
        line: i64,
    },
    ClockNow(VReg),
    ClockSleep(VReg),
    RandNext(VReg),
    TraceBegin(VReg, String),
    TraceEnd(String),
    ParquetVwap {
        dst: VReg,
        in_path: LocalId,
        out_path: LocalId,
        min_px: VReg,
    },
    PrintStr(String),
    PrintInt(VReg),
    PrintFloat(VReg),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Terminator {
    Jump(BlockId),
    Branch {
        cond: VReg,
        then_bb: BlockId,
        else_bb: BlockId,
    },
    SwitchInt {
        scrutinee: VReg,
        targets: Vec<(i64, BlockId)>,
        otherwise: BlockId,
    },
    Return(Option<VReg>),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BasicBlock {
    pub id: BlockId,
    pub insts: Vec<MirInst>,
    pub term: Terminator,
}

pub use tektite_syntax::ast::InlineHint;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodegenHints {
    #[serde(default)]
    pub inline: InlineHint,
    #[serde(default)]
    pub hot: bool,
    #[serde(default)]
    pub cold: bool,
    #[serde(default)]
    pub threaded_dispatch: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MirFunction {
    pub name: String,
    pub params: Vec<MirParam>,
    pub ret_ty: MirType,
    pub locals: Vec<MirLocal>,
    pub blocks: Vec<BasicBlock>,
    pub export: Option<ExportTarget>,
    pub pure: bool,
    pub bounds_checks_elided: usize,
    pub bounds_checks_total: usize,
    pub simd_vectorizable: bool,
    pub cow_decisions: Vec<CowDecision>,
    pub dataframe_plans: Vec<DataFramePlan>,
    pub assumptions: Vec<String>,
    #[serde(default)]
    pub source_file: String,
    #[serde(default)]
    pub source_line: u32,
    #[serde(default)]
    pub codegen_hints: CodegenHints,
    /// Declared checker parameter & return types preserved for exact C/WASM `export(c)` ABI
    /// widths (`i32`/`u32`/`f32`/`bool`) while internal MIR widens integers to 64-bit registers.
    #[serde(skip)]
    pub abi_param_tys: Vec<Ty>,
    #[serde(skip)]
    pub abi_ret_ty: Option<Ty>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MirModule {
    pub name: String,
    pub functions: Vec<MirFunction>,
    pub structs: BTreeMap<String, StructInfo>,
    pub bitstructs: BTreeMap<String, BitStructLayout>,
    #[serde(default)]
    pub const_arrays: BTreeMap<String, Vec<i64>>,
    pub tests: Vec<String>,
    #[serde(default)]
    pub test_budgets: BTreeMap<String, u64>,
    pub benches: Vec<String>,
}

impl MirModule {
    #[must_use]
    pub fn find_fn(&self, name: &str) -> Option<&MirFunction> {
        self.functions.iter().find(|f| f.name == name)
    }
}
