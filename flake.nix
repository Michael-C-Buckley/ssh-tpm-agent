{
  description = "SSH agent for TPM 2.0 keys with hybrid ssh-mldsa87-p384 support";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems =
        f:
        nixpkgs.lib.genAttrs systems (
          system:
          f {
            inherit system;
            pkgs = nixpkgs.legacyPackages.${system};
          }
        );
    in
    {
      overlays.default = final: _prev: {
        ssh-tpm-agent = final.callPackage ./package.nix { };
      };

      packages = forAllSystems (
        { pkgs, ... }:
        let
          pkg = pkgs.callPackage ./package.nix { };
        in
        {
          default = pkg;
          ssh-tpm-agent = pkg;
        }
      );

      devShells = forAllSystems (
        { pkgs, ... }:
        {
          default = pkgs.mkShell {
            packages = [
              pkgs.go_1_27
              pkgs.openssl
              pkgs.pkg-config
              pkgs.asciidoctor
              pkgs.openssh
            ];
          };
        }
      );
    };
}
