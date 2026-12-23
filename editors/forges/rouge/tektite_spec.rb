# -*- coding: utf-8 -*- #
# frozen_string_literal: true

describe Rouge::Lexers::Tektite do
  let(:subject) { Rouge::Lexers::Tektite.new }

  describe 'guessing' do
    include Support::Guessing

    it 'guesses by filename' do
      assert_guess :filename => 'main.tek'
    end

    it 'guesses by mimetype' do
      assert_guess :mimetype => 'text/x-tektite'
    end

    it 'guesses by shebang' do
      assert_guess :source => "#!/usr/bin/env tektite\npub fn main() -> i64 { return 0 }\n"
    end
  end
end
