{ config, lib, pkgs, ... }:

let
  inherit (lib) mkEnableOption mkIf mkOption types;
  cfg = config.services.xmitdNative;
  flower = cfg.flower;
  nativeBin = lib.getExe cfg.package;
  daemon = command: {
    wantedBy = [ "multi-user.target" ];
    wants = [ "network-online.target" ];
    after = [ "network-online.target" ] ++ lib.optional flower.enable "xmitd-flower.service";
    serviceConfig = {
      ExecStart = command;
      DynamicUser = true;
      NoNewPrivileges = true;
      EnvironmentFile = cfg.environmentFiles;
      Restart = "on-failure";
      RestartSec = "2s";
    };
  };
  nativeWithArgs = subcommand: args: daemon (lib.escapeShellArgs ([
    "${pkgs.coreutils}/bin/env"
    "XMIT_NATIVE_WRITE=${if cfg.writable then "1" else "0"}"
    nativeBin
    subcommand
  ] ++ args));
  native = subcommand: nativeWithArgs subcommand [ ];
  timer = command: (native command) // {
    wantedBy = [ ];
    serviceConfig = (native command).serviceConfig // {
      ExecStart = lib.escapeShellArgs [
        "${pkgs.coreutils}/bin/env" "XMIT_NATIVE_WRITE=1" nativeBin command "--apply"
      ];
      Type = "oneshot";
      Restart = "no";
    };
  };
in
{
  options.services.xmitdNative = {
    enable = mkEnableOption "the Rust xmitd catalog gateway";
    package = mkOption {
      type = types.package;
      description = "Rust xmitd package from the xmitd flake.";
    };
    environmentFiles = mkOption {
      type = types.listOf types.str;
      default = [ "/var/lib/xmitd-native/runtime.env" ];
      description = "Catalog credentials, origin, object-store settings, and loopback listeners.";
    };
    writable = mkEnableOption "writes to the authoritative Flower catalog";
    serveDNS = mkEnableOption "the Rust authoritative DNS service";
    serveEdge = mkEnableOption "direct HTTP, HTTPS and HTTP/3 on XMIT_EDGE_IP";
    renewCertificates = mkEnableOption "production certificate renewal from the Flower catalog";
    prune = mkEnableOption "periodic catalog retention and expiration cleanup";
    collect = mkEnableOption "periodic object collection after the storage cutover";
    monitor = mkEnableOption "the Rust availability and recovery monitor";
    flower = {
      enable = mkEnableOption "a local Flower cluster member for xmitd";
      package = mkOption {
        type = types.package;
        description = "Package containing cargo-flower from the xmitd-pinned Flower revision.";
      };
      memberID = mkOption { type = types.ints.positive; };
      bootstrap = mkOption {
        type = types.listOf types.str;
        description = "Initial Flower members as id=IP:PORT.";
      };
      raftAddress = mkOption {
        type = types.str;
        description = "Member's Raft listener on the private fleet network.";
      };
      environmentFile = mkOption {
        type = types.str;
        default = "/var/lib/xmitd-native/flower.env";
        description = "Shared admin and peer tokens, plus optional TLS and backup settings.";
      };
    };
  };

  config = mkIf cfg.enable {
    assertions = [{
      assertion = cfg.writable || !(cfg.renewCertificates || cfg.prune || cfg.collect);
      message = "xmitdNative maintenance writers require the authoritative Flower catalog.";
    }];

    systemd.services.xmitd-native = if cfg.serveEdge then
      lib.recursiveUpdate (native "edge") {
        serviceConfig = {
          AmbientCapabilities = [ "CAP_NET_BIND_SERVICE" ];
          CapabilityBoundingSet = [ "CAP_NET_BIND_SERVICE" ];
        };
      }
    else native "native";
    systemd.services.xmitd-native-dns = mkIf cfg.serveDNS (
      let service = native "dns"; in service // {
        serviceConfig = service.serviceConfig // {
          AmbientCapabilities = [ "CAP_NET_BIND_SERVICE" ];
          CapabilityBoundingSet = [ "CAP_NET_BIND_SERVICE" ];
        };
      }
    );
    systemd.services.xmitd-native-certificate-watch = mkIf cfg.renewCertificates
      (nativeWithArgs "certificates" [ "--watch" "--apply" ]);
    systemd.services.xmitd-native-renew = mkIf cfg.renewCertificates (timer "certificates");
    systemd.services.xmitd-native-prune = mkIf cfg.prune (timer "prune");
    systemd.services.xmitd-native-gc = mkIf cfg.collect (timer "gc");
    systemd.services.xmitd-native-monitor = mkIf cfg.monitor (native "monitor");
    systemd.services.xmitd-flower = mkIf flower.enable {
      wantedBy = [ "multi-user.target" ];
      wants = [ "network-online.target" ];
      after = [ "network-online.target" ];
      serviceConfig = {
        ExecStart = lib.escapeShellArgs ([
          "${flower.package}/bin/cargo-flower" "flower" "serve"
          "--dir" "/var/lib/xmitd-flower"
          "--id" (toString flower.memberID)
          "--http" "127.0.0.1:18400"
          "--raft" flower.raftAddress
          "--admin-ui" "false"
        ] ++ lib.concatMap (member: [ "--bootstrap" member ]) flower.bootstrap);
        DynamicUser = true;
        StateDirectory = "xmitd-flower";
        StateDirectoryMode = "0700";
        EnvironmentFile = flower.environmentFile;
        NoNewPrivileges = true;
        Restart = "on-failure";
        RestartSec = "2s";
      };
    };

    systemd.timers.xmitd-native-renew = mkIf cfg.renewCertificates {
      wantedBy = [ "timers.target" ];
      timerConfig = { OnBootSec = "2min"; OnUnitInactiveSec = "10min"; };
    };
    systemd.timers.xmitd-native-prune = mkIf cfg.prune {
      wantedBy = [ "timers.target" ];
      timerConfig = { OnCalendar = "daily"; Persistent = true; };
    };
    systemd.timers.xmitd-native-gc = mkIf cfg.collect {
      wantedBy = [ "timers.target" ];
      timerConfig = { OnCalendar = "daily"; Persistent = true; RandomizedDelaySec = "30min"; };
    };
  };
}
