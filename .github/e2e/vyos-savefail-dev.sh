#!/bin/bash
# Dev-only check: a failed save after a good commit puts back the running
# configuration as it was, the router's own unsaved change included.
set -x
S="ssh -p 8022 -i $HOME/.ssh/certpush_vyos -o UserKnownHostsFile=$HOME/.ssh/certpush_vyos_known_hosts -o BatchMode=yes vyos@127.0.0.1"
show() { $S '/bin/vbash -ic "show configuration commands"' 2>/dev/null | grep -E 'https certificates|banner'; }
fp() { echo | openssl s_client -connect 127.0.0.1:8443 -servername vyos.certpush.test 2>/dev/null | openssl x509 -noout -fingerprint -sha256; }
cat > /tmp/banner.sh <<'V'
source /opt/vyatta/etc/functions/script-template
configure
set system login banner pre-login certpush-unsaved
commit
exit
V
$S 'f=$(mktemp); cat > "$f"; /bin/vbash "$f"; rm -f "$f"' < /tmp/banner.sh
show; F0=$(fp); echo "before: $F0"
openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=vyos.certpush.test -keyout /tmp/l.key -out /tmp/l.crt -days 2 2>/dev/null
$S 'cat > /config/auth/certpush.crt' < /tmp/l.crt
$S 'cat > /config/auth/certpush.key' < /tmp/l.key
mkdir -p cmd/vyosreload
cat > cmd/vyosreload/main.go <<'GO'
package main

import (
	"fmt"
	"os"

	"github.com/dalali/certpush/devices/sshdev"
)

func main() {
	os.Setenv("CERTPUSH_SSH_HOST", "x:22")
	os.Setenv("CERTPUSH_SSH_PASSWORD", "x")
	c, err := sshdev.PresetConfigFromEnv("vyos")
	if err != nil {
		panic(err)
	}
	fmt.Print(c.ReloadCmd)
}
GO
env -u CERTPUSH_SSH_HOST go run ./cmd/vyosreload > /tmp/reload.sh
if [ "$1" = probe ]; then
  cat > /tmp/probe.sh <<'V'
source /opt/vyatta/etc/functions/script-template
configure
echo "A"
cli-shell-api showCfg --show-active-only > /tmp/p1 2>/tmp/p1.err; echo "showCfg rc=$? size=$(wc -c < /tmp/p1) head=$(head -c 60 /tmp/p1 | tr '\n' ' ') err=$(head -c 120 /tmp/p1.err)"
save /tmp/p2 > /tmp/p2.out 2>&1; echo "save-file rc=$? size=$(wc -c < /tmp/p2 2>/dev/null) out=$(head -c 120 /tmp/p2.out)"
echo "B"
type save | head -5
exit
V
  $S 'f=$(mktemp); cat > "$f"; /bin/vbash "$f"; echo "probe rc=$?"; rm -f "$f"' < /tmp/probe.sh 2>&1
  exit 0
fi
if [ "$1" = debug ]; then
  out=$($S "$(cat /tmp/reload.sh)" 2>&1); echo "rc=$? out=$out"; show; sleep 5; fp; exit 0
fi
$S 'R=$(readlink -f /config/config.boot); echo "real path $R"; findmnt -T "$R" | tail -1; sudo chattr +i "$R"; echo "chattr rc=$?"; sudo sh -c "echo >> $R" 2>/dev/null; echo "root append rc=$?"'
out=$($S "$(cat /tmp/reload.sh)" 2>&1); rc=$?
echo "rc=$rc out=$out"
$S 'sudo chattr -i "$(readlink -f /config/config.boot)"'
show; sleep 10; F1=$(fp); echo "after: $F1"
[ $rc -ne 0 ] && echo "$out" | grep -q 'change was undone' || { echo "FAIL: no undo message"; exit 1; }
show | grep -q certpush-unsaved || { echo "FAIL: the unsaved change is gone"; exit 1; }
[ "$F0" = "$F1" ] || { echo "FAIL: the served certificate changed"; exit 1; }
echo DEV-CHECK-OK
