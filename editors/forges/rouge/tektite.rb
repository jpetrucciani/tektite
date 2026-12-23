# -*- coding: utf-8 -*- #
# frozen_string_literal: true

module Rouge
  module Lexers
    class Tektite < RegexLexer
      title 'Tektite'
      desc 'The Tektite systems programming language (https://tektite.gemologic.dev)'
      tag 'tektite'
      aliases 'tek'
      filenames '*.tek'
      mimetypes 'text/x-tektite'

      def self.detect?(text)
        return true if text.shebang?('tektite')
      end

      def self.declarations
        @declarations ||= Set.new %w(
          pub fn const struct linear bitstruct enum type effect trait impl
          extern import as let var
        )
      end

      def self.keywords
        @keywords ||= Set.new %w(
          if else match for in while return defer break continue catch with
          par test bench
        )
      end

      def self.contracts
        @contracts ||= Set.new %w(
          needs where inout sink trusted total requires ensures invariant
          decreases old
        )
      end

      def self.constants
        @constants ||= Set.new %w(true false null)
      end

      def self.builtin_types
        @builtin_types ||= Set.new %w(
          i8 i16 i32 i64 isize u8 u16 u32 u64 usize f32 f64 bool
          Str Path Slice Vec Map Bytes ByteBuf IntArr StrMap StrVec
          Option Result Table
        )
      end

      state :root do
        rule %r/\A#![^\n]*/, Comment::Hashbang
        rule %r(//![^\n]*), Comment::Special
        rule %r(///[^\n]*), Comment::Doc
        rule %r(//[^\n]*), Comment::Single
        rule %r(/\*), Comment::Multiline, :comment
        rule %r/\s+/, Text::Whitespace

        rule %r/f"/, Str::Affix, :fstring
        rule %r/"/, Str::Double, :string

        rule %r/\b0[xX][0-9a-fA-F_]+\b/, Num::Hex
        rule %r/\b0[bB][01_]+\b/, Num::Bin
        rule %r/\b[0-9][0-9_]*(\.[0-9][0-9_]*([eE][+-]?[0-9_]+)?|[eE][+-]?[0-9_]+)\b/, Num::Float
        rule %r/\b[0-9][0-9_]*\b/, Num::Integer

        rule %r/\b(derive|endian|export|repr|cmd|budget)(?=\s*\()/, Name::Decorator

        rule %r/\b[a-zA-Z_][a-zA-Z0-9_]*\b/ do |m|
          name = m[0]
          if self.class.declarations.include?(name)
            token Keyword::Declaration
          elsif self.class.keywords.include?(name)
            token Keyword
          elsif self.class.contracts.include?(name)
            token Keyword::Reserved
          elsif self.class.constants.include?(name)
            token Keyword::Constant
          elsif self.class.builtin_types.include?(name)
            token Keyword::Type
          elsif name =~ /\A[A-Z][A-Z0-9_]{2,}\z/
            token Name::Constant
          elsif name =~ /\A[A-Z]/
            token Name::Class
          else
            token Name
          end
        end

        rule %r/->|=>|::|\.\.=?|\?\?|==|!=|<=|>=|&&|\|\||<<|>>|\+=|-=|\*=|\/=|[=+\-*\/%!<>&|^?]/, Operator
        rule %r/[()\[\]{},;:.]/, Punctuation
      end

      state :comment do
        rule %r([^/*]+), Comment::Multiline
        rule %r(/\*), Comment::Multiline, :comment
        rule %r(\*/), Comment::Multiline, :pop!
        rule %r([/*]), Comment::Multiline
      end

      state :string do
        rule %r/\\x[0-9a-fA-F]{2}|\\[nrt\\"0e]|\\./, Str::Escape
        rule %r/"/, Str::Double, :pop!
        rule %r/[^"\\]+/, Str::Double
      end

      state :fstring do
        rule %r/\{\{|\}\}|\\x[0-9a-fA-F]{2}|\\[nrt\\"0e]|\\./, Str::Escape
        rule %r/\{/, Str::Interpol, :fstring_expr
        rule %r/"/, Str::Double, :pop!
        rule %r/[^"\\{}]+/, Str::Double
      end

      state :fstring_expr do
        rule %r/\}/, Str::Interpol, :pop!
        mixin :root
      end
    end
  end
end
