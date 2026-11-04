{ pkgs }:
pkgs.kanidm_1_11.overrideAttrs (
  final: _old: {
    version = "1.12.0";

    src = pkgs.fetchFromGitHub {
      owner = "kanidm";
      repo = "kanidm";
      rev = "a52b723ce8efb1f4d0a6bc2a2c36b4071f95317d";
      hash = "sha256-8Pbv/MMx2cOvw49vVGjWKX8a4D8tsqTZRh+drUmUyXo=";
    };

    cargoDeps = pkgs.rustPlatform.fetchCargoVendor {
      inherit (final) src;
      name = "kanidm-1.12.0-vendor";
      hash = "sha256-Ea0gulSb11aQE3LZXxDepiLP2Drt06OjeiXjwyOE+1A=";
    };
  }
)
