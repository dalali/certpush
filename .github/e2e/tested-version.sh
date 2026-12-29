# Source from real-software setup scripts. Only a short numeric release is
# public; package revisions and API/tool output stay off the log.

single_version_line() {
  case "$1" in
    *'
'*) return 1 ;;
  esac
  [ "${#1}" -le 96 ]
}

report_tested_version() {
  candidate=$1
  if single_version_line "$candidate" &&
     printf '%s\n' "$candidate" | LC_ALL=C grep -Eq '^[0-9]{1,4}(\.[0-9]{1,4}){0,3}$'; then
    printf 'tested version: %s\n' "$candidate"
  else
    printf 'tested version: unavailable\n'
  fi
}

# dpkg-query's format is exactly "installed <version>". Debian epochs and
# recognized packaging revisions (e.g. -1ubuntu0.1, +deb12u1) aren't
# upstream releases. Reject prerelease and unrecognized suffixes rather than
# changing their meaning to the corresponding stable version.
tested_package_version() {
  record=$1
  if single_version_line "$record"; then
    printf '%s\n' "$record" | LC_ALL=C sed -nE \
      's/^installed ([0-9]+:)?([0-9]{1,4}(\.[0-9]{1,4}){0,3})(-[0-9]+((ubuntu|pve)[0-9]+(\.[0-9]+)*)?)?(\+deb[0-9]+u[0-9]+)?$/\2/p'
  fi
}

tested_adguard_version() {
  jq -er '.version | if type == "string" then sub("^v"; "") else empty end'
}

tested_npm_version() {
  jq -er '.version | [.major, .minor, .revision] |
    select(all(.[]; type == "number" and . >= 0 and . <= 9999 and floor == .)) |
    map(tostring) | join(".")'
}
