-- Neovim 0.10+ native LSP & filetype setup for Tektite (.tek)
-- Source this file from your init.lua: dofile("/path/to/tektite/editors/neovim/tektite.lua")

vim.filetype.add({
  extension = {
    tek = "tektite",
  },
})

vim.api.nvim_create_autocmd("FileType", {
  pattern = "tektite",
  callback = function(args)
    vim.lsp.start({
      name = "tektite-lsp",
      cmd = { "tektite", "lsp" },
      root_dir = vim.fs.root(args.buf, { "tektite.toml", ".git" }) or vim.fn.getcwd(),
    })
  end,
})
