# First-class Nix helper (`buildTek`) for nixpkgs overlays & jix (zero-IFD via tektite.lock).
{ lib
, stdenv
, tektite
, fetchgit
}:

{ pname
, version
, src
, bin ? null
, bins ? null
, target ? null
, static ? false
, doCheck ? true
, allowCapabilities ? [ ]
, extraBuildArgs ? [ ]
, extraCheckArgs ? [ ]
, meta ? { }
}:
let
  lockPath = src + "/tektite.lock";
  lock =
    if builtins.pathExists lockPath
    then builtins.fromTOML (builtins.readFile lockPath)
    else { package = [ ]; };
  lockedPackages = lock.package or [ ];
  # Enforce capability ceilings at Nix evaluation time against `allowCapabilities`.
  disallowedCaps = lib.flatten (builtins.map
    (pkg:
      builtins.map
        (cap: "${pkg.name}:${cap}")
        (builtins.filter (cap: !(builtins.elem cap allowCapabilities)) (pkg.capabilities or [ ]))
    )
    lockedPackages);
  checkedPackages =
    assert lib.assertMsg (disallowedCaps == [ ])
      "buildTek(${pname}): locked dependencies require ungranted capabilities: ${lib.concatStringsSep ", " disallowedCaps} (grant via allowCapabilities)";
    lockedPackages;
  gitPackages = builtins.filter
    (pkg: lib.hasPrefix "git+" (pkg.source or ""))
    checkedPackages;
  extractRev = srcStr:
    let
      parts = lib.splitString "rev=" srcStr;
      after = if builtins.length parts > 1 then builtins.elemAt parts 1 else "";
    in
    builtins.head (lib.splitString "&" after);
  depFlags = builtins.map
    (pkg:
      let
        nixHash = pkg.nix_hash or pkg.hash;
        fetched =
          assert lib.assertMsg (lib.hasPrefix "sha256-" nixHash)
            "buildTek(${pname}): locked git dependency `${pkg.name}` is missing a `sha256-...` Nix NAR hash (`nix_hash`); re-run `tektite add` without `--no-fetch`";
          fetchgit {
            url = lib.removePrefix "git+" (builtins.head (lib.splitString "?" pkg.source));
            rev = extractRev pkg.source;
            hash = nixHash;
          };
      in
      "--dep ${lib.escapeShellArg "${pkg.name}=${fetched}"}"
    )
    gitPackages;
  binList =
    if bins != null then bins
    else if bin != null then [ bin ]
    else [ ];
  targetFlag = lib.optionalString (target != null) "--target=${lib.escapeShellArg target}";
  staticFlag = lib.optionalString static "--static";
  depFlagsStr = lib.concatStringsSep " " depFlags;
  extraBuildStr = lib.concatStringsSep " " (builtins.map lib.escapeShellArg extraBuildArgs);
  extraCheckStr = lib.concatStringsSep " " (builtins.map lib.escapeShellArg extraCheckArgs);
  buildCmds =
    if binList == [ ] then
      ''tektite build --release ${targetFlag} ${staticFlag} ${depFlagsStr} ${extraBuildStr}''
    else
      lib.concatMapStringsSep "\n"
        (b: ''tektite build --release --bin ${lib.escapeShellArg b} ${targetFlag} ${staticFlag} ${depFlagsStr} ${extraBuildStr}'')
        binList;
in
stdenv.mkDerivation {
  inherit pname version src doCheck meta;

  nativeBuildInputs = [ tektite ];

  TEKTITE_OFFLINE = "1";
  TEKTITE_CPU = "generic";

  checkPhase = ''
    runHook preCheck
    export TEKTITE_CACHE_DIR="$TMPDIR/tektite-cache"
    tektite test . ${depFlagsStr} ${extraCheckStr}
    runHook postCheck
  '';

  buildPhase = ''
    runHook preBuild
    export TEKTITE_CACHE_DIR="$TMPDIR/tektite-cache"
    ${buildCmds}
    runHook postBuild
  '';

  installPhase = ''
    runHook preInstall
    mkdir -p $out/bin
    for f in target/release/*; do
      if [ -f "$f" ] && [ -x "$f" ]; then
        cp "$f" "$out/bin/"
      fi
    done
    runHook postInstall
  '';
}
