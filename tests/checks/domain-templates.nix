# Template units are checked through the instances the system names,
# under the instance's name (what selinux-audit compares with): one
# named in a Wants= line, one in a .wants/ directory with a drop-in of
# its own, getty@tty1 (Wants=autovt@tty1, an alias of getty@). A
# template no instance of which is named is not in the report.
{
  pkgs,
  system,
  minimal,
}:
let
  withTemplates = (minimal system).extendModules {
    modules = [
      (
        { pkgs, ... }:
        {
          systemd = {
            services = {
              "probe@".serviceConfig.ExecStart = "${pkgs.nginx}/bin/nginx -c /etc/probe/%i.conf";
              "probe@two" = {
                overrideStrategy = "asDropin";
                wantedBy = [ "multi-user.target" ];
                serviceConfig.ExecStart = [
                  ""
                  "${pkgs.coreutils}/bin/sleep %I"
                ];
              };
              "lonely@".serviceConfig.ExecStart = "${pkgs.nginx}/bin/nginx";
            };
            targets.multi-user.wants = [ "probe@one.service" ];
          };
        }
      )
    ];
  };
  report = withTemplates.config.security.selinux.domainReport;
in
pkgs.runCommand "selinux-domain-templates" { nativeBuildInputs = [ pkgs.jq ]; } ''
  r=${report}/report.json
  cat ${report}/report.txt
  jq -e '."probe@one.service".domain == "httpd_t"' $r
  jq -e '."probe@two.service".program | test("coreutils")' $r
  jq -e '."getty@tty1.service".domain == "getty_t"' $r
  # no template, and no alias, under its own name
  jq -e 'keys | map(select(test("^(lonely|probe|getty|autovt)@\\.|^autovt@"))) == []' $r
  if grep -E 'lonely@|autovt@' ${report}/report.txt; then exit 1; fi
  touch $out
''
