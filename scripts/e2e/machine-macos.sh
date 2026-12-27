#!/usr/bin/env bash
# `xqua machine` on a real macOS, as root: setup, jobs, clean-up, and remove.
#
#   scripts/e2e/machine-macos.sh <path of the xqua binary>
#
# It makes and deletes users, services, firewall rules, and mounts. So it runs only on
# a machine that GitHub makes for one job and then throws away. The organization in it
# is a name in a file: it has no key, so nothing asks GitHub for a runner. The runner
# program is an archive that this script makes.
#
# Every check runs, also after a failed one. The script fails at the end.
set -uo pipefail

if [ "${GITHUB_ACTIONS:-}" != true ] || [ "${RUNNER_ENVIRONMENT:-}" != github-hosted ] ||
  [ "$(uname -s)" != Darwin ]; then
  echo "machine-macos: this runs only on a Mac hosted by GitHub" >&2
  exit 2
fi
[ -x "${1:-}" ] || { echo "machine-macos: name the xqua binary" >&2; exit 2; }
XQUA="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
sudo -n true || exit 2

WORK=/private/var/xqua-e2e
STATE=/private/var/db/xqua-machine
KEEPER=/private/var/db/xqua-supervisor
HELPER=dev.xqua.machine.helper
FAILED=0

step() { printf '\n== %s\n' "$*"; }
pass() { printf 'ok    %s\n' "$*"; }
fail() { printf 'FAIL  %s\n' "$*"; FAILED=$((FAILED + 1)); }
# check <text> <command...>
check() { local text=$1; shift; if "$@"; then pass "$text"; else fail "$text"; fi; }
# equal <text> <expected> <found>
equal() {
  if [ "$2" = "$3" ]; then pass "$1"; return; fi
  fail "$1"
  diff <(printf '%s\n' "$2") <(printf '%s\n' "$3") | sed 's/^/      /'
}
# limit <command...>: some of these programs can wait for ever.
limit() { /usr/bin/perl -e 'alarm 60; exec @ARGV or exit 127' "$@" < /dev/null; }
show() { printf '$ %s\n' "$*"; limit "$@" 2>&1 | sed 's/^/    /'; }

sudo mkdir -m 755 "$WORK"
sudo chown "$(id -u):$(id -g)" "$WORK"
cd "$WORK" || exit 1

# What setup and remove must leave as it was.
folders() { ls -ldO /Users /Applications /Library/Caches /Users/Shared /private/tmp /private/var/tmp; }
# The number of entries and the time change by themselves.
flags() { folders | awk '{print $1, $3, $4, $5, $NF}'; }
state() {
  echo "users:"; dscl . -list /Users UniqueID
  echo "groups:"; dscl . -list /Groups PrimaryGroupID
  echo "services:"; ls -1 /Library/LaunchDaemons
  echo "firewall:"; sudo pfctl -s info 2>/dev/null | sed -n 's/^\(Status: [A-Za-z]*\).*/\1/p'
  sudo pfctl -a com.apple/xqua -s rules 2>/dev/null
  echo "folders:"; flags
}

# One request to the helper, as the supervisor.
cat > ask.pl <<'PERL'
use strict; use warnings; use IO::Socket::UNIX;
my $socket = IO::Socket::UNIX->new(Peer => "/private/var/db/xqua-machine/helper.sock")
  or die "helper: $!\n";
print $socket pack("V", length $ARGV[0]), $ARGV[0]; $socket->flush;
read($socket, my $head, 4) == 4 or die "no answer\n";
read($socket, my $text, unpack("V", $head)); print "$text\n";
PERL
ask() { sudo -u xqua-supervisor -g xqua-supervisor /usr/bin/perl "$WORK/ask.pl" "$1"; }
do_ask() { local answer; answer=$(ask "$1"); [ "$answer" = '"done"' ] || { echo "      $answer"; false; }; }
phase() {
  ask '{"request":"status"}' 2>/dev/null | python3 -c '
import json, sys
try: users = json.load(sys.stdin)["status"]["users"]
except Exception: print("none"); sys.exit()
user = users[sys.argv[1]]; phase = user["phase"]
name = phase if isinstance(phase, str) else next(iter(phase))
print(name, json.dumps(user) if name == "Blocked" or user["problem"] else "")' "$1"
}
# wait_for <user> <phase> <seconds>
wait_for() {
  local found end=$((SECONDS + $3))
  while [ "$SECONDS" -lt "$end" ]; do
    found=$(phase "$1")
    [ "${found%% *}" = "$2" ] && return 0
    sleep 0.5
  done
  echo "      it is: $found"
  return 1
}
# run_job <user> <script>: a new home, and a runner in it that is the script.
run_job() {
  cat "$2" > "$WORK/job.sh"
  do_ask "{\"request\":\"prepare\",\"user\":$(identity "$1")}" && wait_for "$1" Ready 120 &&
    do_ask "{\"request\":\"start\",\"name\":\"$1\",\"registration\":\"eHF1YQ==\",\"xcode\":null}"
}
clean() { do_ask "{\"request\":\"clean\",\"name\":\"$1\"}"; }
record() { sudo cat "$STATE/record.json"; }
identity() { record | python3 -c 'import json,sys; print(json.dumps(json.load(sys.stdin)["users"][sys.argv[1]]["identity"]))' "$1"; }
uid() { dscl . -read "/Users/$1" UniqueID | awk '{print $2}'; }
# Processes with this effective or real user id. Those that have ended do not count.
alive() { ps -ax -o uid= -o ruid= -o stat= | awk -v id="$1" '($1 == id || $2 == id) && $3 !~ /^Z/' | wc -l | tr -d ' '; }
until_file() { local i; for i in $(seq 240); do sudo test -e "$1" && return 0; sleep 0.5; done; return 1; }

# image <name> [volume] [format]: a small disk image with a file that must survive everything.
image() {
  mkdir "src-$1" && echo "canary $1" > "src-$1/canary" && chmod 777 "src-$1" && chmod 666 "src-$1/canary"
  # It fails now and then, which says nothing about the machine.
  for _ in 1 2 3 4 5; do
    limit hdiutil create -ov -srcfolder "src-$1" -fs "${3:-HFS+}" -volname "${2:-xqe2e-$1}" -format UDRW "$1.dmg" && break
    sleep 3
  done
  chmod 666 "$1.dmg"
}
canary() {
  mkdir -p "$WORK/look" && limit hdiutil attach -quiet -nobrowse -readonly -mountpoint "$WORK/look" "$WORK/$1.dmg" || return 1
  local text; text=$(cat "$WORK/look/canary" 2>/dev/null)
  limit hdiutil detach -quiet -force "$WORK/look"
  [ "$text" = "canary $1" ]
}

step "this Mac"
show sw_vers
folders
show mount
BEFORE=$(state)
FLAGS=$(flags)

step "setup"
check "setup" sudo "$XQUA" machine setup --yes
equal "setup changes no shared folder" "$FLAGS" "$(flags)"
check "setup again" sudo "$XQUA" machine setup --yes
equal "nor does the second one" "$FLAGS" "$(flags)"
check "join" sudo "$XQUA" machine join --runner github --pool mini --jobs 2
sudo tee -a "$KEEPER/xqua/machine/machine.toml" > /dev/null <<'TOML'

[[github]]
org = "ExampleOrg"
app_id = 1
installation_id = 1
group = "Default"
TOML
check "setup with an organization" sudo "$XQUA" machine setup --yes
show id xqua-supervisor
SUPERVISOR=$(ps -ax -o uid= -o command= | awk '$1 == 60990' | wc -l | tr -d ' ')
check "the supervisor runs as its own user" [ "$SUPERVISOR" -ge 1 ]
USERS=$(record | python3 -c 'import json,sys; print(*json.load(sys.stdin)["users"])')
# shellcheck disable=SC2086
set -- $USERS
equal "four job users" 4 "$#"
[ $# -eq 4 ] || exit 1
A=$1 B=$2
for user in "$@"; do show id "$user"; done
# From here on this script asks the helper.
sudo launchctl bootout system/dev.xqua.machine.supervisor
sleep 2

step "runner program"
# Not a shell: a shell gives up an effective group that is not the real one.
mkdir program && cat > program/run.sh <<'PERL'
#!/usr/bin/perl
use POSIX; my ($user, $group) = ($>, (split / /, $))[0]);
open my $out, ">", "$ENV{HOME}/first"; print $out "first program: user $< $user group ", (split / /, $()[0], " $group, ";
print $out "wheel file ", (open(my $in, "<", "/private/var/xqua-e2e/wheel") ? "read" : "refused"), "\n"; close $out;
$ENV{PATH} = $1 if $ENV{PATH} =~ /(.*)/s; delete @ENV{qw(IFS CDPATH ENV BASH_ENV)};
exec "/bin/sh", "/private/var/xqua-e2e/job.sh";
PERL
chmod 755 program/run.sh
mkdir program/many
(cd program/many && seq 4000 | xargs touch)
tar -czf program.tgz -C program .
SUM=$(shasum -a 256 program.tgz | cut -d' ' -f1)
KEEP="sudo -u xqua-supervisor -g xqua-supervisor"
$KEEP mkdir -p "$KEEPER/xqua/machine/program"
$KEEP tee "$KEEPER/xqua/machine/program/$SUM.archive" < program.tgz > /dev/null
printf '{"v":1,"version":"1.0.0","sha256":"%s","checked_at":%s}' "$SUM" "$(date +%s)" |
  $KEEP tee "$KEEPER/xqua/machine/program/program.json" > /dev/null

step "network"
for _ in $(seq 60); do
  CHECKED=$(ask '{"request":"status"}' | python3 -c 'import json,sys; print(json.load(sys.stdin)["status"]["facts"]["network_checked_at"])')
  [ "$CHECKED" != None ] && break
  sleep 2
done
check "the helper's own check of the network is good" [ "$CHECKED" != None ]
[ "$CHECKED" != None ] || show sudo cat "$STATE/helper.log"
show sudo pfctl -a com.apple/xqua -s rules
OWN=$(ipconfig getifaddr en0 || ifconfig | awk '$1 == "inet" && $2 !~ /^127/ {print $2; exit}')
python3 -m http.server 18080 --bind 0.0.0.0 --directory "$WORK/src-none" > /dev/null 2>&1 &
SERVER=$!
sleep 2
check "other users reach the address of this Mac" nc -z -G 5 -w 5 "$OWN" 18080

step "a job: ids, files, network"
echo "for wheel only" > wheel
chmod 640 wheel
sudo chown root:wheel wheel
printf 'OWN=%s\n' "$OWN" > names
cat > ids.sh <<'SH'
. /private/var/xqua-e2e/names
cd "$HOME"
{
  cat first
  echo "ps $(ps -o uid= -o ruid= -o svuid= -o gid= -o rgid= -o svgid= -p $$ | xargs)"
  /usr/bin/perl -e 'print "groups ", join(" ", sort { $a <=> $b } keys %{{ map { $_ => 1 } split / /, "$( $)" }}), "\n"'
  /usr/bin/perl -MPOSIX -e 'for ([0, "gid"], [0, "uid"]) { my $r = $_->[1] eq "gid" ? POSIX::setgid(0) : POSIX::setuid(0); print "become root by $_->[1]: ", ($r ? "yes" : "no"), "\n" }'
  if cat /private/var/xqua-e2e/wheel > /dev/null 2>&1; then echo "wheel file: read"; else echo "wheel file: refused"; fi
  nc -z -G 5 -w 5 "$OWN" 18080; echo "own address: $?"
  nc -z -G 5 -w 5 127.0.0.1 18080; echo "loopback: $?"
  nc -z -G 5 -w 10 www.apple.com 443; echo "internet: $?"
  id
} > ids 2>&1
echo done > finished
SH
check "the job starts" run_job "$A" ids.sh
IDA=$(uid "$A")
check "the job ends" until_file "/Users/$A/finished"
IDS=$(sudo cat "/Users/$A/ids")
printf '%s\n' "$IDS" | sed 's/^/    /'
has() { printf '%s\n' "$IDS" | grep -qx "$1"; }
check "real, effective, and saved ids are the job user's" has "ps $IDA $IDA $IDA 61000 61000 61000"
check "nor does its first program run in another group" has "first program: user $IDA $IDA group 61000 61000, wheel file refused"
# macOS adds everyone, localaccounts, and what is shared with them to every user.
check "it is not in wheel, staff, or admin" [ "$(printf '%s\n' "$IDS" | grep '^groups ' | grep -cE ' (0|20|80)( |$)')" = 0 ]
check "it cannot become root" [ "$(printf '%s\n' "$IDS" | grep -c '^become root by .*: no$')" = 2 ]
check "it cannot read a file for wheel" has "wheel file: refused"
check "it does not reach the address of this Mac" has "own address: 1"
check "it reaches loopback" has "loopback: 0"
check "it reaches the internet" has "internet: 0"
check "other users still reach the address of this Mac" nc -z -G 5 -w 5 "$OWN" 18080
check "clean" clean "$A"
check "its slot is empty" wait_for "$A" Empty 120
check "its home is gone" sudo test ! -e "/Users/$A"
equal "the clean-up changes no shared folder" "$FLAGS" "$(flags)"

step "output of the programs that the helper reads"
printf '$ ps -axo uid=,ruid=,stat=\n'; ps -axo uid=,ruid=,stat= | head -4 | cat -A 2>/dev/null || ps -axo uid=,ruid=,stat= | head -4
printf '$ ps -ax -o uid= -o ruid= -o stat=\n'; ps -ax -o uid= -o ruid= -o stat= | head -4
printf '$ crontab -u %s -l\n' "$A"; limit sudo crontab -u "$A" -l; echo "exit $?"
printf '$ atq, as the job user\n'; limit sudo -u "$A" atq; echo "exit $?"

step "a job that leaves everything behind"
for name in volumes below new at other guest; do image "$name" || fail "image $name"; done
limit hdiutil attach -nobrowse other.dmg
# Root and the job have a volume with the same name, by both ways to attach one.
image twin-root xqe2e-twin || fail "image twin-root"
image twin-job xqe2e-twin || fail "image twin-job"
image bare || fail "image bare"
image apfs xqe2e-apfs APFS || fail "image apfs"
show sudo diskutil image attach "$WORK/twin-root.dmg"
show sudo hdiutil attach -nomount "$WORK/bare.dmg"
# volume <image>, disk <image>: where it is.
info() { sudo hdiutil info -plist | plutil -convert json -o - - | python3 -c '
import json, sys
for image in json.load(sys.stdin)["images"]:
  if image.get("image-path", "").endswith("/" + sys.argv[1] + ".dmg"):
    disks = image["system-entities"]
    print(disks[0]["dev-entry"] if sys.argv[2] == "disk" else next((d["mount-point"] for d in disks if "mount-point" in d), ""))' "$1" "$2"; }
TWIN=$(info twin-root volume)
sleep 9999 &
OTHER=$!
cat > mess.sh <<'SH'
cd "$HOME"
exec > log 2>&1
set -x
E=/private/var/xqua-e2e
hdiutil attach -nobrowse $E/volumes.dmg
mkdir mnt && hdiutil attach -nobrowse -mountpoint "$HOME/mnt" $E/below.dmg
diskutil image attach $E/new.dmg
diskutil image attach $E/twin-job.dmg
diskutil image attach $E/apfs.dmg
echo '* * * * * /usr/bin/true' | crontab -
crontab -l
echo /usr/bin/true | at now + 1 hour
atq; echo "atq $?"
/usr/bin/perl -MPOSIX -e 'exit if fork; setsid; $SIG{TERM} = $SIG{HUP} = "IGNORE"; for (1..3) { fork } sleep 9999'
mkdir -p /Users/Shared/left-$$ /private/tmp/left-$$ && touch /Users/Shared/left-$$/f /private/tmp/left-$$/f
chflags uchg /private/tmp/left-$$/f /private/tmp/left-$$
mkdir -p closed/in && touch closed/in/f && chmod 000 closed/in && ln -s /nowhere closed/link && mkfifo closed/pipe
/usr/bin/perl -MIO::Socket::UNIX -e 'IO::Socket::UNIX->new(Local => "closed/socket", Listen => 1) or die "socket: $!"'
chflags -h uchg closed/link closed/pipe closed/socket closed/in closed
ls -lO closed
mount
touch ready && chmod 644 ready log
chflags uchg "$HOME"
sleep 9999
SH
check "the job starts" run_job "$A" mess.sh
check "it is ready" until_file "/Users/$A/ready"
sudo sed 's/^/    /' "/Users/$A/log"
printf '$ crontab -u %s -l\n' "$A"; limit sudo crontab -u "$A" -l; echo "exit $?"
printf '$ mount\n'; mount | grep xqe2e
sudo hdiutil info -plist | plutil -convert json -o - - | python3 -c 'import json, sys
for image in json.load(sys.stdin)["images"]:
  print("   ", image["owner-uid"], image.get("image-path", "")[-40:], [disk["dev-entry"] for disk in image["system-entities"]])'
ps -ax -o user= -o command= | grep -i diskimage | grep -v grep | cut -c1-150
check "clean" clean "$A"
check "its slot is empty" wait_for "$A" Empty 240
check "its home is gone" sudo test ! -e "/Users/$A"
equal "no process of it is left" 0 "$(alive "$IDA")"
check "it has no crontab" bash -c "! sudo crontab -u $A -l 2>/dev/null | grep -q ."
equal "nothing of it is left in shared folders" "" "$(sudo find /Users/Shared /private/tmp /private/var/tmp /Library/Caches -user "$IDA" 2>/dev/null)"
equal "none of its mounts is left" "" "$(mount | grep -E 'xqe2e-(volumes|below|new)|on /Users/xq')"
equal "no volume of it is left" "" "$(mount | grep "mounted by $A")"
check "the volume of root with the same name is there" test -f "$TWIN/canary"
as_job() { limit sudo -u "$A" -g xqua-jobs "$@"; }
no() { ! "$@"; }
check "macOS lets no job user unmount it" no as_job /sbin/umount -f "$TWIN"
eject() { as_job "$STATE/bin/xqua" machine eject "$1"; }
check "xqua as this user does not detach its image" no eject "$(info twin-root disk)"
check "nor one of root without a volume" no eject "$(info bare disk)"
check "nor as root" no sudo "$STATE/bin/xqua" machine eject "$(info bare disk)"
# All job users have one group, which may read such a disk.
sudo -u "$B" -g xqua-jobs hdiutil attach -nomount "$WORK/below.dmg"
ls -l "$(info below disk)"
check "nor one of another job user" no eject "$(info below disk)"
check "that one is still attached" [ -n "$(info below disk)" ]
check "its own user detaches it" limit sudo -u "$B" -g xqua-jobs "$STATE/bin/xqua" machine eject "$(info below disk)"
equal "it is detached" "" "$(info below disk)"
check "the images of root are still attached" [ -n "$(info bare disk)" -a -f "$TWIN/canary" ]
check "a file in an image with APFS survives" canary apfs
check "a file in the image of the job with the same name survives" canary twin-job
equal "the clean-up changes no shared folder" "$FLAGS" "$(flags)"
check "a file in the image in /Volumes survives" canary volumes
check "a file in the image below the home survives" canary below
check "a file in the image of diskutil survives" canary new
equal "none of its images is attached" "" "$(sudo hdiutil info | grep -E 'xqua-e2e/(volumes|below|new|twin-job|apfs)' )"
equal "it has no job of at" "" "$(limit sudo atq | grep "$A")"
check "the mount of another user is there" test -f /Volumes/xqe2e-other/canary
check "the process of another user runs" kill -0 "$OTHER"

step "a job that mounts an image at its home"
cat > at.sh <<'SH'
E=/private/var/xqua-e2e
cd /
hdiutil attach -nobrowse -mountpoint "$HOME" $E/at.dmg > /private/tmp/at-log 2>&1
echo "exit $?" >> /private/tmp/at-log
touch /private/tmp/at-ready
sleep 9999
SH
check "the job starts" run_job "$B" at.sh
check "it is ready" until_file /private/tmp/at-ready
sudo sed 's/^/    /' /private/tmp/at-log
printf '$ mount\n'; mount | grep xq
check "clean" clean "$B"
check "its slot is empty" wait_for "$B" Empty 240
check "its home is gone" sudo test ! -e "/Users/$B"
equal "its mount is not left" "" "$(mount | grep 'on /Users/xq')"
check "a file in the image at the home survives" canary at

step "somebody else mounts an image at the home of a job"
cat > wait.sh <<'SH'
touch "$HOME/ready"
sleep 9999
SH
check "the job starts" run_job "$B" wait.sh
check "it is ready" until_file "/Users/$B/ready"
show sudo hdiutil attach -nobrowse -mountpoint "/Users/$B" "$WORK/guest.dmg"
check "clean" clean "$B"
check "its slot is blocked" wait_for "$B" Blocked 240
printf '      %s\n' "$(phase "$B")"
check "that mount stays" test -f "/Users/$B/canary"
GUEST=$(mount | awk -v at="/Users/$B" '$3 == at {print $1}')
show sudo hdiutil detach -force "$GUEST"
check "a file in that image survives" canary guest
check "clean again" clean "$B"
check "its slot is empty" wait_for "$B" Empty 240

step "a job has a link to a locked file of somebody else"
echo kept > linked && chmod 666 linked
cat > link.sh <<'SH'
mkdir -p "$HOME/deep/er" && ln /private/var/xqua-e2e/linked "$HOME/deep/er/linked"
echo "exit $?" > "$HOME/ready"
mkdir "$HOME/own" && touch "$HOME/own/f" && chflags uchg "$HOME/own/f" "$HOME/own"
sleep 9999
SH
check "the job starts" run_job "$B" link.sh
check "it is ready" until_file "/Users/$B/ready"
sudo cat "/Users/$B/ready"
chflags uchg linked
check "clean" clean "$B"
check "its slot is blocked" wait_for "$B" Blocked 240
printf '      %s\n' "$(phase "$B")"
equal "the file is still locked" uchg "$(stat -f %Sf linked)"
check "the whole path is named" grep -qF "/Users/$B/deep/er/linked" <<< "$(phase "$B")"
# What the guide says, on the name in the home.
check "unlock" sudo chflags -R nouchg,noschg "/Users/$B"
SLOT=$(identity "$B" | python3 -c 'import json,sys; u=json.load(sys.stdin); print("gh-ci-%s--%s--slot%s" % (u["trust"], u["org"], u["slot"]))')
check "xqua machine unblock $SLOT" sudo "$XQUA" machine unblock "$SLOT"
check "its slot is empty" wait_for "$B" Empty 240
equal "the file is as before" kept "$(cat linked)"

step "the helper is ended in the middle"
stop_helper() { sudo launchctl kill SIGKILL "system/$HELPER"; }
check "prepare" do_ask "{\"request\":\"prepare\",\"user\":$(identity "$B")}"
sleep 0.2
stop_helper
sleep 3
check "half a home is removed" wait_for "$B" Empty 180
check "there is no home" sudo test ! -e "/Users/$B"
cat > many.sh <<'SH'
cd "$HOME" && mkdir many-more && cd many-more
for d in $(seq 40); do mkdir $d; (cd $d; seq 1000 | xargs touch); done
echo done > "$HOME/finished"
sleep 9999
SH
check "a job with many files starts" run_job "$B" many.sh
check "it has written them" until_file "/Users/$B/finished"
check "clean" clean "$B"
sleep 0.5
stop_helper
sleep 3
check "the clean-up goes on" wait_for "$B" Empty 240
check "its home is gone" sudo test ! -e "/Users/$B"

step "remove"
show sudo tail -40 "$STATE/helper.log"
kill "$SERVER"
check "remove" sudo "$XQUA" machine remove --yes
equal "everything is as before" "$BEFORE" "$(state)"
for path in "$STATE" "$KEEPER"; do check "$path is gone" sudo test ! -e "$path"; done
check "the mount of another user is there" test -f /Volumes/xqe2e-other/canary
check "the volume of root is there" test -f "$TWIN/canary"
check "the process of another user runs" kill -0 "$OTHER"
kill "$OTHER"
IDS=/private/var/db/xqua-machine-ids.json
equal "the file with the ids stays, for root only" "0 100600" "$(sudo stat -f '%u %p' "$IDS")"

step "set up again, with another organization"
check "setup" sudo "$XQUA" machine setup --yes > /dev/null
check "join" sudo "$XQUA" machine join --runner github --pool mini --jobs 2
sudo tee -a "$KEEPER/xqua/machine/machine.toml" > /dev/null <<'TOML'

[[github]]
org = "OtherOrg"
app_id = 1
installation_id = 1
group = "Default"

[[github]]
org = "ExampleOrg"
app_id = 1
installation_id = 1
group = "Default"
TOML
check "setup with both" sudo "$XQUA" machine setup --yes > /dev/null
equal "a user of the first one has its id again" "$IDA" "$(uid "$A")"
LOWEST=$(dscl . -list /Users UniqueID | awk '$1 ~ /^xq/ && $2 > 61000 && $2 < 62000 {print $2}' | sort -n | sed -n '5p')
equal "the users of the other one have new ids" 61005 "$LOWEST"
CACHE="$STATE/caches/private/exampleorg"
sudo mkdir -p "$CACHE/aa" && echo aa | sudo tee "$CACHE/current" > /dev/null
check "leave" sudo "$XQUA" machine leave ExampleOrg
check "its caches are not used any more" sudo test ! -e "$CACHE/current"
check "setup" sudo "$XQUA" machine setup --yes > /dev/null
check "its caches are deleted" sudo test ! -e "$CACHE"
check "remove" sudo "$XQUA" machine remove --yes > /dev/null
equal "everything is as before" "$BEFORE" "$(state)"

step "a person has the id of an old job user"
sudo dscl . -create /Users/xqe2e-kim UniqueID "$IDA"
sudo dscl . -create /Users/xqe2e-kim PrimaryGroupID 20
sudo dscl . -create /Users/xqe2e-kim UserShell /bin/sh
sudo dscl . -create /Users/xqe2e-kim NFSHomeDirectory /var/empty
sudo -u xqe2e-kim sleep 9999 &
sleep 1
equal "a program of this person runs" 1 "$(alive "$IDA")"
check "setup" sudo "$XQUA" machine setup --yes > /dev/null
check "join" sudo "$XQUA" machine join --runner github --pool mini --jobs 2
sudo tee -a "$KEEPER/xqua/machine/machine.toml" > /dev/null <<'TOML'

[[github]]
org = "ExampleOrg"
app_id = 1
installation_id = 1
group = "Default"
TOML
ANSWER=$(sudo "$XQUA" machine setup --yes 2>&1)
check "setup is refused" [ $? -ne 0 ]
printf '%s\n' "$ANSWER" | tail -1
check "it names the account" grep -q 'xqe2e-kim' <<< "$ANSWER"
check "the id is not in the record" no grep -q "$IDA" <<< "$(record)"
check "remove" sudo "$XQUA" machine remove --yes > /dev/null
equal "the program of this person runs" 1 "$(alive "$IDA")"
sudo pkill -9 -u xqe2e-kim sleep
sudo dscl . -delete /Users/xqe2e-kim
equal "everything is as before" "$BEFORE" "$(state)"

printf '\n%s checks failed\n' "$FAILED"
[ "$FAILED" -eq 0 ]
