{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    rust-overlay = {
      url = "github:oxalica/rust-overlay/19e0e6c951a7a8a7d3232c64e58d26b89df44c60";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    flower-src = {
      url = "github:ipsomachina/flower/02eef992bc7d285e9a2655a7ab7c751e66418f80";
      flake = false;
    };
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs =
    {
      flake-utils,
      flower-src,
      rust-overlay,
      nixpkgs,
      ...
    }:
      {
        nixosModules.default = import ./nix/module.nix;
      }
      // flake-utils.lib.eachDefaultSystem (
      system:
      let
        pkgs = import nixpkgs { inherit system; };
        previewPkgs = import nixpkgs {
          inherit system;
          overlays = [ rust-overlay.overlays.default ];
        };
        rustToolchain = previewPkgs.rust-bin.stable."1.99.1".minimal.override {
          targets = [ "wasm32-unknown-unknown" ];
        };
      in
      rec {
        packages.default = (previewPkgs.makeRustPlatform {
          cargo = rustToolchain;
          rustc = rustToolchain;
        }).buildRustPackage {
          pname = "xmitd";
          version = "0.1.0";
          src = ./.;
          cargoLock = {
            lockFile = ./Cargo.lock;
            allowBuiltinFetchGit = true;
          };
          nativeBuildInputs = with previewPkgs; [ cmake pkg-config ];
          cargoBuildFlags = [ "-p" "xmitd" ];
          cargoTestFlags = [ "--workspace" ];
          meta.mainProgram = "xmitd";
        };
        devShells.default = devShells.preview;
        devShells.preview = previewPkgs.mkShell {
          name = "xmit-preview";
          XMIT_FLOWER_SRC = "${flower-src}";
          packages = with previewPkgs; [
            rustToolchain
            bun
            caddy
            clickhouse
            cmake
            curl
            git
            jq
            mailpit
            nodejs
            openssl
            pkg-config
            pnpm
            process-compose
          ];
        };
      }
    );
}
