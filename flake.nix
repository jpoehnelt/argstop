{
  description = "Command-level and flag-level permissions for CLIs that AI agents run";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      systems = [
        "aarch64-darwin"
        "x86_64-darwin"
        "aarch64-linux"
        "x86_64-linux"
      ];
      forAllSystems = f:
        nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      packages = forAllSystems (pkgs: rec {
        argstop = pkgs.rustPlatform.buildRustPackage {
          pname = "argstop";
          version = "0.2.0";
          src = ./.;
          cargoLock.lockFile = ./Cargo.lock;
          cargoBuildFlags = [
            "-p" "argstop"
            "-p" "argstop-shim"
          ];
          doCheck = false;
          meta = with pkgs.lib; {
            description = "Typed CLI contracts, PATH shims, and Ed25519 approval broker for AI agents";
            homepage = "https://jpoehnelt.github.io/argstop/";
            license = licenses.asl20;
            mainProgram = "argstop";
          };
        };
        default = argstop;
      });
    };
}
