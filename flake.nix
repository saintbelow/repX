{
  description = "Reverse engineering: disassembler, decompiler and a debugger that steps both ways";
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" "x86_64-darwin" "aarch64-darwin" ];
      each = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in {
      packages = each (pkgs: rec {
        default = repx;
        repx = pkgs.rustPlatform.buildRustPackage {
          pname = "repx";
          version = (builtins.fromTOML (builtins.readFile ./Cargo.toml)).workspace.package.version;
          src = self;
          cargoLock.lockFile = ./Cargo.lock;
          cargoBuildFlags = [ "-p" "repx-cli" ];
          # The test suite needs a terminal, a compiler and loopback sockets.
          doCheck = false;
          meta = { homepage = "https://github.com/saintbelow/repX"; license = pkgs.lib.licenses.mit; mainProgram = "repx"; };
        };
      });
    };
}
