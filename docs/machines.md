# Machines for GitHub Actions

A Mac of your own can run the GitHub Actions jobs of several organizations. Each job gets an operating system user that serves only its organization and its class (public or private repository), and a new home. After the job, its processes and files are removed.

This is a preview. So far it was tried on one kind of Mac only: a throwaway one with macOS 26, with a script in place of GitHub's runner program. `setup`, the start and the clean-up of jobs, the firewall, and `remove` work there. These have not been tried on a real Mac yet: a real job from GitHub, `connect`, `tools add`, a restart of the Mac, and macOS 27. Begin with a Mac and with repositories that can wait.

This needs a Mac with Apple silicon, and an administrator. Other systems answer `machine.unsupported_os`.

Read [What is protected](#what-is-protected) before you connect a repository. Run only the code of people you trust.

## Set up a Mac

Install `xqua`, then type:

```sh
sudo xqua machine setup
sudo xqua machine join --runner github --pool mini --jobs 3
sudo xqua connect github ExampleOrg
sudo xqua machine setup
sudo xqua machine tools add rust
sudo xqua machine tools add xcode --from ~/Downloads/Xcode_27.0.xip
xqua machine check
```

- `setup` shows what it changes and asks. `--yes` answers for you. The second run makes the users for the jobs of the new organization.
- `join` says how many jobs run at the same time and which label this machine has. `--pool` is `mac` and `--jobs` is `1` unless you set them. The label must not be one of GitHub's own, such as `macos-26`, because jobs for GitHub's Macs would then come here.
- `connect` is described [below](#add-an-organization).
- `tools add` is optional. Jobs that need no Rust and no Xcode run without it.
- `check` names everything that keeps this Mac from taking jobs, and exits 2 if there is something. Some minutes can pass after `setup` until the runner program is downloaded and all checks are done.

Nobody has to be logged in, and jobs start again after a restart of the Mac. If FileVault is on, somebody must unlock the disk after a restart first. Turn off sleep in the system settings.

### Who may do what

Everything that changes something needs `sudo`. `xqua machine ls`, `check` and `tools ls` only read, and work without `sudo` for administrators. Other users cannot see the report, because it names repositories.

The keys of the organizations belong to the user `xqua-supervisor`, and only that user and root can read them. It is no administrator, has no password, and runs no jobs. Commands such as `connect` and `join` start as root and continue as that user.

## Add an organization

You must be an owner of the organization.

```sh
sudo xqua connect github ExampleOrg
sudo xqua machine setup
```

1. A page opens in your browser. It comes from this Mac and only this Mac can open it. Press its button.
2. GitHub asks you to create a private GitHub App for the organization. The App may manage the runners of the organization and read its Actions. It gets no webhook and cannot read code.
3. GitHub asks you to install the App. Choose the repositories whose jobs this Mac may run.

The key of the App stays on this Mac. If you do not finish within 10 minutes, run the same command again. It goes on where it stopped.

Run it again also to connect anew, for example after the App was deleted. The old connection works until GitHub confirms the new one, and the runner groups stay unless you name others.

If GitHub refuses the key, the clock of the Mac may be wrong. Turn on the automatic time in the system settings and run the command again.

`--no-browser` only prints the address of the page. A Mac that you reach through SSH needs a forwarded port for it, with the number from the printed address: `ssh -L 50123:127.0.0.1:50123 <mac>`.

### Runner groups

GitHub decides with runner groups which repositories can use a runner. Without an option, the group is `Default`. The groups must exist.

| Option | Used for |
| --- | --- |
| `--group <GROUP>` | All jobs without a group of their own class |
| `--public-group <GROUP>` | Jobs of public repositories |
| `--private-group <GROUP>` | Jobs of private and internal repositories |

GitHub does not send jobs of public repositories to a group unless the group allows it: Organization settings, Actions, Runner groups, "Allow public repositories". `xqua machine ls` and `check` name the repositories of the App that a group keeps out, and what to change.

## Labels

A job names the machine with `runs-on`. For `--pool mini`:

| Repository | `runs-on` |
| --- | --- |
| Public | `mini`, `[self-hosted, mini]`, `[self-hosted, macOS, ARM64]` |
| Private or internal | `mini-private` only, with tools if needed |
| With Rust | `[mini, rust]` or `[mini-private, rust]` |
| With Xcode 27 | `[mini, xcode-27]` or `[mini-private, xcode-27]` |

```yaml
jobs:
  test:
    runs-on: [mini, rust]
```

Runners of private jobs have no general label such as `self-hosted`, so a job never gets on one by accident. A job with a label that this Mac lacks is not taken, and `xqua machine ls` names the label.

## Which jobs are accepted

A job must come from the repository itself, not from a fork, and its workflow must have been started by one of these events:

- `push`
- `pull_request`
- `schedule`
- `workflow_dispatch`
- `repository_dispatch`
- `release`

All other events need GitHub's runners, for example `pull_request_target`, `issue_comment`, `workflow_run`, and `merge_group`. They can start your code with content from outside, or GitHub does not say what started them.

A waiting job that is not accepted stays in the queue at GitHub, and `ls` names it. A runner can still get such a job, because GitHub decides which one it sends. Then the machine stops it before its first step. `ls` shows the last 20 of these refusals with the reason until the service starts again. The reason is also printed in the log of the job, but GitHub may show it only while the page is open, and later reports only that the runner was lost.

## Daily use

| Command | What it does |
| --- | --- |
| `xqua machine ls` | Shows jobs, organizations, and problems. `--json` for programs. |
| `xqua machine check` | Names what keeps this Mac from taking jobs. |
| `sudo xqua machine drain` | Finishes the present jobs and takes no new ones, also after a restart. |
| `sudo xqua machine resume` | Takes jobs again. |
| `sudo xqua machine unblock <SLOT>` | Tries a clean-up that failed again. `ls` shows the name of the slot. |
| `sudo xqua machine join --runner github --jobs 4` | Changes the number of jobs. Run `setup` after it if there are more. |
| `sudo xqua machine join --runner github --job-minutes 240` | Changes how long a job may run. |
| `sudo xqua machine leave ExampleOrg` | Disconnects one organization, or all without a name. |
| `sudo xqua machine tools add rust` | Installs the present stable Rust, or updates it. |
| `sudo xqua machine tools add xcode --from <FILE>` | Adds a version of Xcode. |
| `xqua machine tools ls` | Lists the labels of the installed tools. |

Do not copy `/private/var/db/xqua-supervisor` to another Mac, for example with a backup or Migration Assistant. Both Macs would then use the same machine id, and each would remove the runners of the other one. Set up the other Mac by itself.

After an upgrade of `xqua`, run `sudo xqua machine setup` again. The services use their own copy of the program. Running jobs go on.

A job is stopped after 120 minutes, unless `join --job-minutes` says something else.

`leave` deletes the key of the organization on this Mac. Its build caches are not used any more, and the next `setup` deletes them. The users of its jobs stay until `remove`, and no job uses them meanwhile. If an organization with the same name is connected later, it gets the same users with the same ids, also if the name has another owner at GitHub by then. Their homes are empty. The App at GitHub stays until you delete it there; `leave` prints the page.

The logs are `/private/var/db/xqua-machine/helper.log` and `/private/var/db/xqua-supervisor/supervisor.log`. Only root can read them.

### A blocked slot

If a clean-up fails, no job gets this slot until a later try works. `ls` says why, and the name of the slot. The machine tries again by itself. After you have solved the problem, do not wait for that:

```sh
sudo xqua machine unblock <SLOT>
```

- **A volume or a disk image is left.** `ls` names a folder, such as `/Volumes/Name`, or a disk, such as `/dev/disk7`. Look with `mount` and `hdiutil info` whose it is and whether somebody still needs it. Then type `sudo umount "/Volumes/Name"` for a folder, or `sudo hdiutil detach /dev/disk7` for a disk.
- **A file is locked** and belongs to somebody else, or it has a second name outside the home or inside it (a hard link). `ls` shows its whole path. xqua does not unlock it, because it is the same file at every one of its names. If it may be unlocked, type `sudo chflags -R nouchg,noschg /Users/<USER>` with the folder of the job user from that path. The clean-up then deletes only the name in that folder. The file stays under its other name, now unlocked.
- **Another account has the user id** of the job user. xqua does nothing to that account. Give it another id, or delete it if nobody needs it.

### Tools

`tools add rust` runs `rustup` as a job user in a new home, never as root. The result becomes a part of the home of every new job. A slot must be free for it. Jobs that install another toolchain get it for themselves only.

`tools add xcode` needs the `.xip` archive from <https://developer.apple.com/download/all/>. It checks Apple's signature, asks you to accept Apple's license, and installs the app as `/Applications/Xcode-<version>.app`. Versions stay next to each other, and the label has the first number of the version. Afterwards it tests the older versions again, because all versions share some system files, and names those that no longer work. To delete a version, delete its app.

## Go back

```sh
sudo xqua machine drain
xqua machine ls
sudo xqua machine remove
```

`remove` stops running jobs. It deletes all users that `setup` made, their files, both services, the firewall rules, the caches, and the keys. macOS can show a dialog that asks whether Terminal may administer this computer. Allow it, otherwise macOS does not delete the users. Through SSH nobody sees the dialog, so run `remove` at the Mac. If it fails, run it again.

Three things stay:

- The installed versions of Xcode.
- The Apps at GitHub. `remove` prints the pages where you delete them.
- The small file `/private/var/db/xqua-machine-ids.json`. It has the user id of every job user that this Mac had. A file that a job left somewhere still has that id, so no other user must get it: only the same organization, class, and slot gets it again. If another account of this Mac has the id by then, `setup` stops and names that account. Keep the file if you may set up this Mac again.

If `setup` says that this file is damaged, put it back from a backup. Without a backup, look for files of deleted users with `sudo find -x / -nouser`, delete those that jobs left, and then move the damaged file away. `setup` makes a new one from the job users that exist.

## What is protected

- **Files**: a job cannot read the home of another job or the homes of other users that are closed to others. Its own home is deleted after it.
- **Processes**: all processes of a job end with it, also those in the background. Disk images that it attached are detached with the rights of its own user, which do not reach those of others. If that fails, the slot takes no jobs until its clean-up works. That is also so if somebody else has mounted something in the home of the job, or if a volume of the job cannot be detached. `ls` then names what to detach by hand.
- **Organizations and classes**: users, homes, and build caches are never shared between two organizations, or between public and private repositories.
- **Build caches**: a job gets a copy. Changes are kept only after a successful `push`, `schedule` or `workflow_dispatch` job on the default branch.
- **Forks**: jobs of pull requests from forks are refused, and so are jobs whose origin GitHub does not name.
- **Local network**: over TCP and UDP, jobs reach the internet and the name servers of the Mac, but no private IPv4 and IPv6 addresses and not the network addresses of the Mac itself. The limits of this are [below](#what-is-not-protected). If the firewall rules cannot be loaded or checked, no job starts. A connection to a closed address is not refused at once: a program waits until its own time limit.
- **Keys**: no job user can read the key of an App. A job gets a registration that works for one job.
- **Changes to the Mac**: job users are no administrators and are not in the group `staff`.

## What is not protected

All jobs share one macOS and its kernel. Users separate people who make mistakes, not attackers: a flaw in macOS can let a job out. Connect only repositories whose authors you trust. In a public repository, also require approval for workflows of outside contributors at GitHub.

- **Loopback** (`127.0.0.1`, `::1`): open, because tests use local ports. A job reaches the local ports of other jobs and of the services of this Mac. Protect such services with a password.
- **`fe80` addresses, ping, and Bonjour**: the firewall of macOS does not limit them reliably for single users. A job can find devices in the local network with them.
- **Devices with a public address**: with IPv6, most devices in a home or office have a public address. To the firewall of the Mac they are a part of the internet, so a job can reach them. Close them in your router and on the devices.
- **Names of the organizations**: every job can see the names of all organizations that are connected to this Mac, because they are in the list of the users.
- **Command lines**: every user of a Mac sees the arguments of all running programs. Do not pass secrets as arguments in a workflow. Use environment variables or standard input.
- **Files that everyone may read**: a job can read them, for example in `/Applications`, `/opt/homebrew` or `/Users/Shared`.
- **Places that everyone may write to**: a job can also write there, for example in `/Users/Shared`, `/tmp`, or a folder with too open permissions. Its files in `/tmp`, `/var/tmp`, `/Users/Shared`, and `/Library/Caches` are removed after it. A folder of a job goes with everything in it, also with files that somebody else put there. A change to a file of somebody else stays.
- **Shared load**: jobs share processors, memory, and disk. One job can slow others down.
- **The internet**: a job can send everything that it can read.
