# Development shell with the tool for the definitions, the link checker and Python.
{
  description = "The Mach protocol between Big Sur's SkyLight and WindowServer";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    # Checks, formats and exports the definitions. Its nixpkgs is its own, so that it is built as it was tested.
    skylight-idl.url = "github:SugarplumProject/skylight-idl";
  };

  outputs =
    { nixpkgs, skylight-idl, ... }:
    let
      systems = [
        "aarch64-darwin"
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShellNoCC {
          packages = with pkgs; [
            git
            just
            lychee
            python3
            skylight-idl.packages.${stdenv.hostPlatform.system}.default
          ];
        };
      });

      formatter = forAllSystems (pkgs: pkgs.nixfmt);
    };
}
