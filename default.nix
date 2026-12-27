{ pkgs ? import
    (fetchTarball {
      # nixup: pin=jpetrucciani/nix;
      name = "jpetrucciani-2026-12-16";
      url = "https://github.com/jpetrucciani/nix/archive/5521ba2d57d56b9f59cb80abe10a449eb7bd1652.tar.gz";
      sha256 = "19k5zjbph3cikv88sh71rjm8rhbj6jk6283rss7b4bjaqi6bm1vr";
    })
    { overlays = [ _rust ]; }
, _rust ? import
    (fetchTarball {
      name = "oxalica-2026-12-16";
      url = "https://github.com/oxalica/rust-overlay/archive/e26da0b6ef2c5113ebfbfb137d1df67d9804a19b.tar.gz";
      sha256 = "1ypv2wkar0k3ydfghywl20124yhbiac505dxki7b5sfkwzqpjhvr";
    })
}:
let
  name = "tektite";
  target = "x86_64-unknown-linux-musl";
  rust = pkgs.rust-bin.selectLatestNightlyWith (toolchain: toolchain.default.override {
    extensions = [ "rust-src" "rustc-dev" "rust-analyzer" ];
    targets = [ target ];
  });

  uvEnv = pkgs.uv-nix.mkEnv {
    inherit name; python = pkgs.python314;
    workspaceRoot =
      let
        fs = pkgs.lib.fileset;
      in
      fs.toSource {
        root = ./.;
        fileset = fs.unions [
          ./uv.lock
          ./pyproject.toml
          ./README.md
        ];
      };
    pyprojectOverrides = final: prev: { };
  };

  envVars = {
    NIXUP = "0.0.15";
  } // pkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
    CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS = "-C link-arg=-fuse-ld=mold";
    CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUSTFLAGS = "-C link-arg=-fuse-ld=mold";
  } // uvEnv.uvEnvVars;
  tools = with pkgs; {
    cli = [
      (jfmt {
        extraGlobalExcludes = [
          "docs/public/studio/*"
          "docs/public/studio/**"
        ];
      })
      nixup
    ];
    go = [
      go
      go-tools
      gopls
    ];
    python = [
      uv
      uvEnv
    ];
    rust = [
      cargo-nextest
      cargo-zigbuild
      zig
      rust
      pkg-config
      openssl
    ] ++ pkgs.lib.optionals pkgs.stdenv.hostPlatform.isLinux [
      mold
    ];
    verify = [
      nodejs_22
      pnpm
    ] ++ pkgs.lib.optionals pkgs.stdenv.hostPlatform.isLinux [
      qemu-user
    ];
    scripts = pkgs.lib.attrsets.attrValues scripts;
  };

  scripts = with pkgs; { };
  paths = pkgs.lib.flatten [ (builtins.attrValues tools) ];
  env = pkgs.buildEnv {
    inherit name paths; buildInputs = paths;
  };
in
(env.overrideAttrs (old: {
  inherit name;
  env = (old.env or { }) // envVars;
})) // { inherit scripts; }
