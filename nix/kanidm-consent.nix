{
  pkgs,
  container ? true,
  uiVersion ? null,
  portalUrl ? "https://auth.slugsec.club",
}:
let
  base = import ./kanidm.nix { inherit pkgs; };
  assets = ../service/branding/kanidm-1.12.2;
  patchNames = [
    "consent-recipient"
    "credential-conflict"
    "page-load"
    "usage-events"
    "admin-delete"
    "reference-resolve"
    "unix-directory"
    "given-name"
  ];
  themeScript = assets + "/upstream-style.js";
  genericUiVersion = builtins.hashString "sha256" (
    builtins.readFile (assets + "/page-load.patch") + builtins.readFile themeScript
  );
  interfaceScript = "<script\n\t\t\tsrc=\"/pkg/interface.js?v=((crate::https::cache_buster::get_cache_buster_key()))\"\n\t\t\tdefer></script>";

  patchLabels = builtins.listToAttrs (
    map (name: {
      name = "identity.${name}.patch-sha256";
      value = builtins.hashFile "sha256" (assets + "/${name}.patch");
    }) patchNames
  );

  package = base.overrideAttrs (old: {
    patches = (old.patches or [ ]) ++ map (name: assets + "/${name}.patch") patchNames;

    env =
      old.env
      // pkgs.lib.optionalAttrs container {
        KANIDM_BUILD_PROFILE = "container_generic";
      };

    postPatch =
      (if container then "" else old.postPatch)
      + ''
        substituteInPlace server/core/templates/navbar.html \
          --replace-fail '__IDENTITY_PORTAL_URL__' ${pkgs.lib.escapeShellArg portalUrl}
      ''
      + pkgs.lib.optionalString (uiVersion == null) ''
        cp ${themeScript} server/core/static/style.js
        substituteInPlace server/core/templates/base.html server/core/templates/base_htmx.html \
          --replace-fail ${pkgs.lib.escapeShellArg interfaceScript} ""
        substituteInPlace server/core/src/https/cache_buster.rs \
          --replace-fail 'option_env!("KANIDM_PKG_VERSION_HASH")' \
          ${pkgs.lib.escapeShellArg "Some(\"${genericUiVersion}\")"}
      ''
      + pkgs.lib.optionalString (uiVersion != null) ''
        substituteInPlace server/core/src/https/cache_buster.rs \
          --replace-fail 'option_env!("KANIDM_PKG_VERSION_HASH")' \
          ${pkgs.lib.escapeShellArg "Some(\"${uiVersion}\")"}
      '';
    cargoBuildFlags = [
      "--package"
      "daemon"
    ];
    preFixup = "";
    doCheck = false;
  });

  image = pkgs.dockerTools.buildLayeredImage {
    name = "identity/kanidm-consent";
    tag = package.version;

    contents = [
      package
      pkgs.cacert
    ];

    extraCommands = ''
      mkdir -p sbin data
      ln -s ${package}/bin/kanidmd sbin/kanidmd
      cp -r ${package}/ui/hpkg hpkg
      chmod 755 hpkg
      touch hpkg/override.css hpkg/background.webp
    '';

    config = {
      Cmd = [
        "/sbin/kanidmd"
        "server"
      ];

      WorkingDir = "/data";
      Env = [
        "RUST_BACKTRACE=1"
        "SSL_CERT_FILE=/etc/ssl/certs/ca-bundle.crt"
      ];
      ExposedPorts = {
        "8443/tcp" = { };
        "3636/tcp" = { };
      };

      Healthcheck = {
        Test = [
          "CMD"
          "/sbin/kanidmd"
          "scripting"
          "healthcheck"
        ];
        Interval = 60000000000;
        Timeout = 10000000000;
        StartPeriod = 60000000000;
        StartInterval = 5000000000;
        Retries = 3;
      };

      Labels = {
        "com.kanidm.version" = package.version;
        "identity.usage-events.version" = "1";
        "identity.credential-update-compare.version" = "1";
        "org.opencontainers.image.version" = package.version;
        "org.opencontainers.image.source" = "https://github.com/kanidm/kanidm";
        "org.opencontainers.image.revision" = "dc87d9a14a3ebbf041240b9d908b877d789bd59e";
        "org.opencontainers.image.licenses" = "MPL-2.0";
      }
      // patchLabels;
    };
  };
in
{
  inherit
    base
    package
    image
    patchLabels
    ;
}
