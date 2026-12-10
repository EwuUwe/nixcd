lib: branch:
let
  # Matches orchestrator/src/naming.rs (`sanitize_branch_label`).
  lower = lib.toLower branch;
  parts = builtins.filter (x: builtins.isString x && x != "") (builtins.split "[^a-z0-9]+" lower);
  trimmed = lib.concatStringsSep "-" parts;
  hash = builtins.substring 0 6 (builtins.hashString "sha256" branch);
  prefix = lib.removeSuffix "-" (builtins.substring 0 56 trimmed);
in
if trimmed == "" then
  throw "nixcd.lib.sanitizeBranch: branch '${branch}' sanitizes to an empty DNS label"
else if builtins.stringLength trimmed <= 63 then
  trimmed
else
  "${prefix}-${hash}"
