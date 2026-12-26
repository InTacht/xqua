# Machines for GitHub Actions

A Mac of your own can run the GitHub Actions jobs of several organizations. Each job gets an operating system user that serves only its organization and its class (public or private repository), and a new home. After the job, its processes and files are removed.

This needs macOS on Apple silicon or Intel, and an administrator. Other systems answer `machine.unsupported_os`.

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
- `join` says how many jobs run at the same time and which label this machine has. `--pool` is `mac` and `--jobs` is `1` unless you set them.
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

Run it again also to connect anew, for example after the App was deleted. The old connection works until GitHub confirms the new one.

`--no-browser` only prints the address of the page. A Mac that you reach through SSH needs a forwarded port for it, with the number from the printed address: `ssh -L 50123:127.0.0.1:50123 <mac>`.

### Runner groups

GitHub decides with runner groups which repositories can use a runner. Without an option, the group is `Default`. The groups must exist.

| Option | Used for |
| --- | --- |
| `--group <GROUP>` | All jobs without a group of their own class |
| `--public-group <GROUP>` | Jobs of public repositories |
| `--private-group <GROUP>` | Jobs of private and internal repositories |

GitHub does not send jobs of public repositories to a group unless the group allows it: Organization settings, Actions, Runner groups, "Allow public repositories".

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

## Daily use

| Command | What it does |
| --- | --- |
| `xqua machine ls` | Shows jobs, organizations, and problems. `--json` for programs. |
| `xqua machine check` | Names what keeps this Mac from taking jobs. |
| `sudo xqua machine drain` | Finishes the present jobs and takes no new ones, also after a restart. |
| `sudo xqua machine resume` | Takes jobs again. |
| `sudo xqua machine unblock <SLOT>` | Tries a clean-up that failed again. `ls` shows the name of the slot. |
| `sudo xqua machine join --runner github --jobs 4` | Changes the number of jobs. Run `setup` after it. |
| `sudo xqua machine leave ExampleOrg` | Disconnects one organization, or all without a name. |
| `sudo xqua machine tools add rust` | Installs the present stable Rust, or updates it. |
| `sudo xqua machine tools add xcode --from <FILE>` | Adds a version of Xcode. |
| `xqua machine tools ls` | Lists the labels of the installed tools. |

After an upgrade of `xqua`, run `sudo xqua machine setup` again. The services use their own copy of the program. Running jobs go on.

A job ends after 120 minutes. To change that, set `job_minutes` in `/private/var/db/xqua-supervisor/xqua/machine/machine.toml`. `max_jobs` in the entry of an organization limits its jobs at the same time.

The logs are `/private/var/db/xqua-machine/helper.log` and `/private/var/db/xqua-supervisor/supervisor.log`. Only root can read them.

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

Two things stay: the installed versions of Xcode, and the Apps at GitHub. `remove` prints the pages where you delete the Apps.

## What is protected

- **Files**: a job cannot read the home of another job or the homes of other users that are closed to others. Its own home is deleted after it.
- **Processes**: all processes of a job end with it, also those in the background. If that fails, the slot takes no jobs until its clean-up works.
- **Organizations and classes**: users, homes, and build caches are never shared between two organizations, or between public and private repositories.
- **Build caches**: a job gets a copy. Changes are kept only after a successful `push`, `schedule` or `workflow_dispatch` job on the default branch.
- **Forks**: jobs of pull requests from forks are refused, and so are jobs whose origin GitHub does not name.
- **Local network**: jobs reach the internet and the name servers of the Mac, but no private addresses and not the network addresses of the Mac itself (TCP and UDP). If the firewall rules cannot be loaded or checked, no job starts.
- **Keys**: no job user can read the key of an App. A job gets a registration that works for one job.
- **Changes to the Mac**: job users are no administrators and are not in the group `staff`.

## What is not protected

All jobs share one macOS and its kernel. Users separate people who make mistakes, not attackers: a flaw in macOS can let a job out. Connect only repositories whose authors you trust. In a public repository, also require approval for workflows of outside contributors at GitHub.

- **Loopback** (`127.0.0.1`, `::1`): open, because tests use local ports. A job reaches the local ports of other jobs and of the services of this Mac. Protect such services with a password.
- **`fe80` addresses, ping, and Bonjour**: the firewall of macOS does not limit them reliably for single users. A job can find devices in the local network with them.
- **Command lines**: every user of a Mac sees the arguments of all running programs. Do not pass secrets as arguments in a workflow. Use environment variables or standard input.
- **Files that everyone may read**: a job can read them, for example in `/Applications`, `/opt/homebrew` or `/Users/Shared`.
- **Shared load**: jobs share processors, memory, and disk. One job can slow others down.
- **The internet**: a job can send everything that it can read.
