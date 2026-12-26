#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use tektite_span::FileId;
use tektite_syntax::ast::{
    Endianness, ExportTarget, Expr, ParamMode, TypeExpr, TypeKind, Visibility,
};

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Ty {
    Unit,
    Bool,
    I8,
    I16,
    I32,
    I64,
    Isize,
    U8,
    U16,
    U32,
    U64,
    Usize,
    F32,
    F64,
    Str,
    Path,
    Slice(Box<Ty>),
    SliceMut(Box<Ty>),
    ConstArray(Box<Ty>, usize),
    Vec(Box<Ty>),
    Map(Box<Ty>, Box<Ty>),
    Table(BTreeMap<String, Ty>),
    DynTable,
    Nullable(Box<Ty>),
    Tuple(Vec<Ty>),
    Schema(BTreeMap<String, Ty>),
    Struct(String),
    BitStruct(String),
    Enum(String),
    Option(Box<Ty>),
    Result(Box<Ty>, Box<Ty>),
    Range(Box<Ty>),
    TypeParam(String),
    Never,
    Unknown,
}

impl Ty {
    #[must_use]
    pub fn is_integer(&self) -> bool {
        matches!(
            self,
            Self::I8
                | Self::I16
                | Self::I32
                | Self::I64
                | Self::Isize
                | Self::U8
                | Self::U16
                | Self::U32
                | Self::U64
                | Self::Usize
        )
    }

    #[must_use]
    pub fn is_float(&self) -> bool {
        matches!(self, Self::F32 | Self::F64)
    }

    #[must_use]
    pub fn is_numeric(&self) -> bool {
        self.is_integer() || self.is_float()
    }

    #[must_use]
    pub fn fixed_wire_size(&self) -> Option<usize> {
        match self {
            Self::Bool | Self::I8 | Self::U8 => Some(1),
            Self::I16 | Self::U16 => Some(2),
            Self::I32 | Self::U32 | Self::F32 => Some(4),
            Self::I64 | Self::U64 | Self::F64 => Some(8),
            _ => None,
        }
    }

    #[must_use]
    pub fn c_size_align(&self) -> Option<(usize, usize)> {
        match self {
            Self::Bool | Self::I8 | Self::U8 => Some((1, 1)),
            Self::I16 | Self::U16 => Some((2, 2)),
            Self::I32 | Self::U32 | Self::F32 => Some((4, 4)),
            Self::I64 | Self::U64 | Self::Isize | Self::Usize | Self::F64 => Some((8, 8)),
            Self::Slice(_) | Self::SliceMut(_) => Some((16, 8)), // { ptr, len }
            Self::Str | Self::Path => Some((16, 8)),
            _ => None,
        }
    }

    #[must_use]
    pub fn substitute(&self, map: &BTreeMap<String, Ty>) -> Self {
        match self {
            Self::TypeParam(name) => map.get(name).cloned().unwrap_or_else(|| self.clone()),
            Self::Slice(inner) => Self::Slice(Box::new(inner.substitute(map))),
            Self::SliceMut(inner) => Self::SliceMut(Box::new(inner.substitute(map))),
            Self::ConstArray(inner, n) => Self::ConstArray(Box::new(inner.substitute(map)), *n),
            Self::Vec(inner) => Self::Vec(Box::new(inner.substitute(map))),
            Self::Map(k, v) => Self::Map(Box::new(k.substitute(map)), Box::new(v.substitute(map))),
            Self::Nullable(inner) => Self::Nullable(Box::new(inner.substitute(map))),
            Self::Option(inner) => Self::Option(Box::new(inner.substitute(map))),
            Self::Result(ok, err) => {
                Self::Result(Box::new(ok.substitute(map)), Box::new(err.substitute(map)))
            }
            Self::Range(inner) => Self::Range(Box::new(inner.substitute(map))),
            Self::Tuple(xs) => Self::Tuple(xs.iter().map(|t| t.substitute(map)).collect()),
            other => other.clone(),
        }
    }

    pub fn unify_type_params(&self, actual: &Self, map: &mut BTreeMap<String, Ty>) {
        if matches!(actual, Self::Unknown | Self::Never) {
            return;
        }
        match (self, actual) {
            (Self::TypeParam(name), concrete) => {
                map.entry(name.clone()).or_insert_with(|| concrete.clone());
            }
            (Self::Slice(a), Self::Slice(b) | Self::SliceMut(b))
            | (Self::SliceMut(a), Self::SliceMut(b))
            | (Self::Vec(a), Self::Vec(b))
            | (Self::Option(a), Self::Option(b))
            | (Self::Nullable(a), Self::Nullable(b))
            | (Self::Range(a), Self::Range(b)) => a.unify_type_params(b, map),
            (Self::Map(ak, av), Self::Map(bk, bv))
            | (Self::Result(ak, av), Self::Result(bk, bv)) => {
                ak.unify_type_params(bk, map);
                av.unify_type_params(bv, map);
            }
            _ => {}
        }
    }
}

impl fmt::Display for Ty {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unit => write!(f, "()"),
            Self::Bool => write!(f, "bool"),
            Self::I8 => write!(f, "i8"),
            Self::I16 => write!(f, "i16"),
            Self::I32 => write!(f, "i32"),
            Self::I64 => write!(f, "i64"),
            Self::Isize => write!(f, "isize"),
            Self::U8 => write!(f, "u8"),
            Self::U16 => write!(f, "u16"),
            Self::U32 => write!(f, "u32"),
            Self::U64 => write!(f, "u64"),
            Self::Usize => write!(f, "usize"),
            Self::F32 => write!(f, "f32"),
            Self::F64 => write!(f, "f64"),
            Self::Str => write!(f, "Str"),
            Self::Path => write!(f, "Path"),
            Self::Slice(inner) => write!(f, "Slice<{inner}>"),
            Self::SliceMut(inner) => write!(f, "SliceMut<{inner}>"),
            Self::ConstArray(inner, len) => write!(f, "[{inner}; {len}]"),
            Self::Vec(inner) => write!(f, "Vec<{inner}>"),
            Self::Map(k, v) => write!(f, "Map<{k}, {v}>"),
            Self::Table(cols) => {
                let s: Vec<String> = cols.iter().map(|(k, v)| format!("{k}: {v}")).collect();
                write!(f, "Table<{{ {} }}>", s.join(", "))
            }
            Self::DynTable => write!(f, "DynTable"),
            Self::Nullable(inner) => write!(f, "{inner}?"),
            Self::Tuple(elems) => {
                let s: Vec<String> = elems.iter().map(ToString::to_string).collect();
                write!(f, "({})", s.join(", "))
            }
            Self::Schema(cols) => {
                let s: Vec<String> = cols.iter().map(|(k, v)| format!("{k}: {v}")).collect();
                write!(f, "{{ {} }}", s.join(", "))
            }
            Self::Struct(n) | Self::BitStruct(n) | Self::Enum(n) => write!(f, "{n}"),
            Self::Option(inner) => write!(f, "Option<{inner}>"),
            Self::Result(ok, err) => write!(f, "Result<{ok}, {err}>"),
            Self::Range(inner) => write!(f, "Range<{inner}>"),
            Self::TypeParam(n) => write!(f, "{n}"),
            Self::Never => write!(f, "!"),
            Self::Unknown => write!(f, "_"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StructInfo {
    pub name: String,
    pub is_linear: bool,
    pub is_repr_c: bool,
    pub derives: Vec<String>,
    pub fields: Vec<(String, Ty, bool)>, // (name, ty, has_default)
    pub layout_bytes: Option<usize>,
    pub layout_align: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BitStructLayout {
    pub name: String,
    pub endian: Endianness,
    pub size_bytes: usize,
    pub fields: Vec<BitFieldOffset>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BitFieldOffset {
    pub name: String,
    pub ty: Ty,
    pub byte_offset: usize,
    pub byte_size: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TypeAliasInfo {
    pub name: String,
    pub base_ty: Ty,
    pub refinements: Vec<Expr>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FnInfo {
    pub name: String,
    pub params: Vec<(ParamMode, String, Ty)>,
    pub ret_ty: Ty,
    pub error_types: Vec<Ty>,
    pub needs: Vec<String>,
    pub where_clauses: Vec<Expr>,
    #[serde(default)]
    pub ensures_clauses: Vec<Expr>,
    #[serde(default)]
    pub decreases: Option<Expr>,
    #[serde(default)]
    pub is_total: bool,
    pub export: Option<ExportTarget>,
    pub visibility: Visibility,
    pub def_file: FileId,
    #[serde(default)]
    pub generic_params: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DerivedMetadata {
    pub struct_name: String,
    pub derives: Vec<String>,
    pub json_schema: serde_json::Value,
    pub mcp_tool_schema: Option<serde_json::Value>,
    pub cli_flags: Vec<CliFlagSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CliFlagSpec {
    pub name: String,
    pub ty: String,
    pub required: bool,
}

#[derive(Debug, Clone, Default)]
pub struct TypeEnv {
    pub structs: BTreeMap<String, StructInfo>,
    pub bitstructs: BTreeMap<String, BitStructLayout>,
    pub enums: BTreeMap<String, Vec<String>>,
    pub enum_has_payload: BTreeSet<String>,
    pub enum_variant_types: BTreeMap<(String, String), Vec<Ty>>,
    pub traits: BTreeMap<String, Vec<String>>,
    pub effects: BTreeMap<String, BTreeMap<String, Ty>>,
    pub aliases: BTreeMap<String, TypeAliasInfo>,
    pub functions: BTreeMap<String, FnInfo>,
    pub extern_fns: BTreeMap<String, FnInfo>,
    pub const_scalars: BTreeMap<String, (Ty, i64)>,
    pub const_strs: BTreeMap<String, String>,
    pub const_arrays: BTreeMap<String, (Ty, Vec<i64>)>,
    pub imported_namespaces: BTreeSet<String>,
    pub std_namespaces: BTreeSet<String>,
}

impl TypeEnv {
    #[must_use]
    pub fn resolve_type(&self, expr: &TypeExpr) -> Ty {
        self.resolve_type_with_generics(expr, &BTreeSet::new())
    }

    #[must_use]
    pub fn resolve_type_with_generics(&self, expr: &TypeExpr, generics: &BTreeSet<String>) -> Ty {
        let base = match &expr.kind {
            TypeKind::Tuple(elems) if elems.is_empty() => Ty::Unit,
            TypeKind::Tuple(elems) => Ty::Tuple(
                elems
                    .iter()
                    .map(|e| self.resolve_type_with_generics(e, generics))
                    .collect(),
            ),
            TypeKind::Array { elem, len } => {
                let inner = self.resolve_type_with_generics(elem, generics);
                Ty::ConstArray(Box::new(inner), *len)
            }
            TypeKind::Schema(cols) => {
                let map = cols
                    .iter()
                    .map(|(k, v)| (k.clone(), self.resolve_type_with_generics(v, generics)))
                    .collect();
                Ty::Schema(map)
            }
            TypeKind::Table(inner) => match self.resolve_type_with_generics(inner, generics) {
                Ty::Schema(cols) => Ty::Table(cols),
                _ => Ty::Table(BTreeMap::new()),
            },
            TypeKind::Named { name, args } => {
                if generics.contains(name) {
                    return if expr.nullable {
                        Ty::Nullable(Box::new(Ty::TypeParam(name.clone())))
                    } else {
                        Ty::TypeParam(name.clone())
                    };
                }
                match name.as_str() {
                    "bool" => Ty::Bool,
                    "i8" => Ty::I8,
                    "i16" => Ty::I16,
                    "i32" => Ty::I32,
                    "i64" => Ty::I64,
                    "isize" => Ty::Isize,
                    "u8" => Ty::U8,
                    "u16" => Ty::U16,
                    "u32" => Ty::U32,
                    "u64" => Ty::U64,
                    "usize" => Ty::Usize,
                    "f32" => Ty::F32,
                    "f64" => Ty::F64,
                    "Str" => Ty::Str,
                    "Path" => Ty::Path,
                    "DynTable" => Ty::DynTable,
                    "Option" => Ty::Option(Box::new(args.first().map_or(Ty::Unknown, |a| {
                        self.resolve_type_with_generics(a, generics)
                    }))),
                    "Result" => Ty::Result(
                        Box::new(args.first().map_or(Ty::Unknown, |a| {
                            self.resolve_type_with_generics(a, generics)
                        })),
                        Box::new(args.get(1).map_or(Ty::Unknown, |a| {
                            self.resolve_type_with_generics(a, generics)
                        })),
                    ),
                    "Bytes" => Ty::Struct("Bytes".to_string()),
                    "ByteBuf" => Ty::Struct("ByteBuf".to_string()),
                    "IntArr" => Ty::Struct("IntArr".to_string()),
                    "Slice" => Ty::Slice(Box::new(args.first().map_or(Ty::Unknown, |a| {
                        self.resolve_type_with_generics(a, generics)
                    }))),
                    "SliceMut" => Ty::SliceMut(Box::new(args.first().map_or(Ty::Unknown, |a| {
                        self.resolve_type_with_generics(a, generics)
                    }))),
                    "Vec" => Ty::Vec(Box::new(args.first().map_or(Ty::Unknown, |a| {
                        self.resolve_type_with_generics(a, generics)
                    }))),
                    "Map" => Ty::Map(
                        Box::new(args.first().map_or(Ty::Unknown, |a| {
                            self.resolve_type_with_generics(a, generics)
                        })),
                        Box::new(args.get(1).map_or(Ty::Unknown, |a| {
                            self.resolve_type_with_generics(a, generics)
                        })),
                    ),
                    other => {
                        if let Some(alias) = self.aliases.get(other) {
                            alias.base_ty.clone()
                        } else if self.bitstructs.contains_key(other) {
                            Ty::BitStruct(other.to_string())
                        } else if self.enums.contains_key(other) {
                            Ty::Enum(other.to_string())
                        } else {
                            Ty::Struct(other.to_string())
                        }
                    }
                }
            }
        };
        if expr.nullable {
            Ty::Nullable(Box::new(base))
        } else {
            base
        }
    }

    #[must_use]
    pub fn is_linear_type(&self, ty: &Ty) -> bool {
        match ty {
            Ty::Struct(name) => {
                if matches!(
                    name.as_str(),
                    "MappedFile" | "File" | "Socket" | "Arena" | "SqliteDb"
                ) {
                    return true;
                }
                self.structs.get(name).is_some_and(|s| s.is_linear)
            }
            _ => false,
        }
    }
}
