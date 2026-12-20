" Vim syntax file for Tektite (.tek)
" Install: copy editors/vim/{ftdetect,syntax} into ~/.vim/ or ~/.config/nvim/

if exists("b:current_syntax")
  finish
endif

syn match tektiteShebang "^#!.*$"
syn match tektiteDirective "^\s*//!.*$"
syn match tektiteLineComment "//.*$"
syn region tektiteBlockComment start="/\*" end="\*/"

syn keyword tektiteKeyword pub fn struct linear bitstruct enum type effect import as let var
syn keyword tektiteControl if else match for in while return defer break continue catch with par test bench
syn keyword tektiteCap needs where inout sink trusted
syn keyword tektiteDecorator derive endian export repr
syn keyword tektiteBool true false null
syn keyword tektiteType i8 i16 i32 i64 isize u8 u16 u32 u64 usize f32 f64 bool Str Path Slice Vec Map

syn match tektiteUserType "\<[A-Z][A-Za-z0-9_]*\>"
syn match tektiteFunction "\<[a-z_][A-Za-z0-9_]*\>\ze\s*("
syn match tektiteNumber "\<\(0x[0-9a-fA-F_]\+\|[0-9][0-9_]*\(\.[0-9_]\+\)\?\)\>"
syn region tektiteString start=+"+ skip=+\\\\\|\\"+ end=+"+

hi def link tektiteShebang PreProc
hi def link tektiteDirective PreProc
hi def link tektiteLineComment Comment
hi def link tektiteBlockComment Comment
hi def link tektiteKeyword Keyword
hi def link tektiteControl Conditional
hi def link tektiteCap StorageClass
hi def link tektiteDecorator Macro
hi def link tektiteBool Boolean
hi def link tektiteType Type
hi def link tektiteUserType Type
hi def link tektiteFunction Function
hi def link tektiteNumber Number
hi def link tektiteString String

let b:current_syntax = "tektite"
