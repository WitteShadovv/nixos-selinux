# Login mappings, and what confined logins may use: the Nix daemon and PAM sessions.
{
  lib,
  system,
  minimal,
  trips,
  warns,
}:
let
  # nixForConfinedLogins = false: bob by his own mapping, dave by
  # his group's; alice and root are not confined
  confined =
    extra:
    ((minimal system).extendModules {
      modules = [
        {
          users.users = {
            alice = {
              isNormalUser = true;
              uid = 1000;
            };
            bob = {
              isNormalUser = true;
              uid = 1001;
              extraGroups = [ "wheel" ];
            };
            dave = {
              isNormalUser = true;
              uid = 1003;
              extraGroups = [ "builders" ];
            };
          };
          users.groups.builders = { };
          security.selinux.logins = {
            bob = "user_u";
            "%builders" = "staff_u";
          };
          security.selinux.nixForConfinedLogins = false;
        }
        extra
      ];
    }).config;
  allowed = (confined { }).nix.settings.allowed-users;
  # the assertion itself fails, not any other evaluation error
  lets =
    extra:
    lib.any (a: !a.assertion && lib.hasInfix "use the Nix daemon after all" a.message)
      (confined extra).assertions;
in
# A login in two mapped groups: with a uid the policy build refuses
# it, so it needs a mapping of its own; without one the first group
# wins, with a warning when they differ. A normal user's group is
# users by default.
assert
  let
    clash = trips "is in the mapped groups %users, %wheel";
    shadow = warns "alice is in the mapped groups %users, %wheel";
    alice = uid: logins: {
      users.users.alice = {
        isNormalUser = true;
        inherit uid;
        extraGroups = [ "wheel" ];
      };
      security.selinux.logins = logins;
    };
    both = {
      "%users" = "user_u";
      "%wheel" = "staff_u";
    };
    same = {
      "%users" = "staff_u";
      "%wheel" = "staff_u";
    };
  in
  clash (alice 1000 both)
  && clash (alice 1000 same)
  && !(clash (alice null both))
  && shadow (alice null both)
  && !(clash (alice null same))
  && !(shadow (alice null same))
  && !(clash (alice 1000 (both // { alice = "staff_u"; })))
  && !(clash (alice 1000 { "%wheel" = "staff_u"; }));
# sudoers cannot hold these names
assert trips "ALL is a reserved word of sudoers" { security.selinux.logins.ALL = "staff_u"; };
assert trips "has a line break or a tab" {
  security.selinux.logins."%a\nDefaults:x y" = "staff_u";
};
assert trips "means something else to sudoers" {
  security.selinux.logins."%:domain admins" = "staff_u";
};
assert lib.elem "alice" allowed && lib.elem "root" allowed;
assert !(lib.elem "bob" allowed) && !(lib.elem "dave" allowed);
assert !(lets { });
# the owner's own list stays as it is, and with nobody confined the
# setting is not touched
assert
  let
    allowedBy =
      extra: ((minimal system).extendModules { modules = [ extra ]; }).config.nix.settings.allowed-users;
    own = [
      "root"
      "alice"
    ];
  in
  (confined { nix.settings.allowed-users = own; }).nix.settings.allowed-users == own
  && (confined { nix.settings.allowed-users = lib.mkDefault own; }).nix.settings.allowed-users == own
  && allowedBy { } == [ "*" ]
  && allowedBy { nix.settings.allowed-users = [ "@wheel" ]; } == [ "@wheel" ]
  # (a login that is not declared can be mapped too)
  && !(lib.elem "*" (allowedBy {
    security.selinux.logins.__default__ = "user_u";
  }));
# another setting letting a confined login in after all
assert lets { nix.settings.allowed-users = [ "*" ]; };
assert lets { nix.settings.trusted-users = [ "@wheel" ]; };
assert lets { nix.settings.extra-allowed-users = [ "dave" ]; };
# a string is a list of names to Nix
assert lets { nix.settings.extra-trusted-users = "root bob"; };
# nix.extraOptions comes after the settings in nix.conf, and the
# last allowed-users or trusted-users line wins
assert lets { nix.extraOptions = "allowed-users = *"; };
assert lets { nix.extraOptions = "trusted-users = root @wheel"; };
assert lets { nix.extraOptions = "max-jobs = 2\n\textra-allowed-users\t=  root dave  # builds\n"; };
# a comment does not, nor a list without them
assert
  !(lets {
    nix.extraOptions = "# allowed-users = *\ntrusted-users = root alice # not bob\n";
  });
# A PAM service that starts sessions without pam_selinux is named
# while anyone is confined; security.selinux.pamServices adds it.
# run0 (with polkit) and cockpit have it as login and sshd do,
# cockpit also when nobody is confined.
assert
  let
    pamWarnings =
      extra: lib.filter (lib.hasInfix "starts sessions without pam_selinux") (confined extra).warnings;
    cockpit = {
      services.cockpit.enable = true;
      security.polkit.enable = true;
    };
    other.security.pam.services.other.startSession = true;
    added = lib.recursiveUpdate other { security.selinux.pamServices = [ "other" ]; };
    pamOf = config: service: lib.hasInfix "pam_selinux.so" config.security.pam.services.${service}.text;
  in
  pamWarnings { } == [ ]
  && map (lib.hasInfix "PAM service other ") (pamWarnings other) == [ true ]
  && pamWarnings added == [ ]
  && pamWarnings cockpit == [ ]
  && pamOf (confined cockpit) "systemd-run0"
  && pamOf ((minimal system).extendModules { modules = [ cockpit ]; }).config "cockpit";
true
