{ pkgs }:
pkgs.kanidm_1_11.overrideAttrs (
  final: _old: {
    version = "1.12.2";

    src = pkgs.fetchFromGitHub {
      owner = "kanidm";
      repo = "kanidm";
      rev = "dc87d9a14a3ebbf041240b9d908b877d789bd59e";
      hash = "sha256-VzK2ucKyZIxuMur3uNvAXgDWYVLqkfbi7VftrDAqD3Y=";
    };

    cargoDeps = pkgs.rustPlatform.fetchCargoVendor {
      inherit (final) src;
      name = "kanidm-1.12.2-vendor";
      hash = "sha256-gd+lUaV7ree5AenpBS5HjkqEEnN7NTFlXLDN82YAl+g=";
    };
  }
)
