# The reference VM

A disposable Ubuntu 26.04 guest with a known package set and a snapshot to go back to.
Tests marked `vm` or `sudo` run in it ([CONTRIBUTING.md](../CONTRIBUTING.md)), never on
your own machine. [`scripts/reference_vm.py`](../scripts/reference_vm.py) builds the guest
through libvirt from
[`targets/ubuntu-26.04/reference-vm.toml`](../targets/ubuntu-26.04/reference-vm.toml),
restores the snapshot, and checks that the guest is in the recorded state.

The script never uses `sudo` on the host, never deletes or overwrites a guest or a volume,
and refuses the name `nl-shell-26.04` (the first guest, which was made by hand) and any
guest it did not build itself.

## What the host needs

- KVM and libvirt, with `virsh`, `virt-install`, `xorriso`, `ssh` and `ssh-keygen` on `PATH`.
- Your user in the `libvirt` group, so that `virsh -c qemu:///system list --all` works
  without `sudo`.
- An active storage pool (`images` in the examples) and the active network `default`.
- About 3 GB free under `~/.local/state` during a build: the installer image is copied out
  of the pool there to be checked, and removed again.
- During a build, network access from the guest to the Ubuntu archive and the Python
  package index.

The installer is a volume in the pool. To put it there, once:

```bash
iso=ubuntu-26.04-live-server-amd64.iso
curl -fLO "https://releases.ubuntu.com/26.04/$iso" &&
  virsh -c qemu:///system vol-create-as images "$iso" "$(stat -c %s "$iso")" --format raw &&
  virsh -c qemu:///system vol-upload --pool images "$iso" "$iso"
```

The three commands are chained on purpose: if the download fails, or a volume of that name
is already in the pool, nothing is uploaded over it.

You do not have to check the download yourself. `build` reads the volume back through
libvirt and stops unless its SHA-256 is the one pinned in `reference-vm.toml`, which is
the value in <https://releases.ubuntu.com/26.04/SHA256SUMS>.

## Build

Pick a name for the guest; `nl-shell-ref` is used below. A name that is a number or has the
form of a UUID is refused: `virsh` would read it as a domain ID or UUID and could address
another guest. Read what a build would do first.
The dry run prints every command and the answers the installer gets, and runs nothing:

```bash
python3 scripts/reference_vm.py build nl-shell-ref --pool images \
    --media-volume ubuntu-26.04-live-server-amd64.iso --dry-run
```

Then build:

```bash
python3 scripts/reference_vm.py build nl-shell-ref --pool images \
    --media-volume ubuntu-26.04-live-server-amd64.iso
```

This takes a while, mostly the installer. While it runs you can watch the installer's
console from a second terminal with `virsh -c qemu:///system console nl-shell-ref` (leave
with `Ctrl+]`). The steps:

1. **Media.** Reads the installer volume through libvirt, compares its SHA-256 with the
   pinned one, and takes the installer's kernel and initrd out of the checked copy.
2. **Credentials.** Makes a key pair for this guest in
   `~/.local/state/nl-shell/reference-vm/nl-shell-ref/` (`$XDG_STATE_HOME` if set; mode
   0700), and writes the installer's answers next to it (`seed/user-data`). The answers
   hold the public key and no password: the guest's one login, `nlvm`, has a locked
   password, accepts only this key, and may use `sudo` without a password.
3. **Volumes.** Creates the disk `nl-shell-ref.qcow2` and uploads three small files the
   installer boots from: `nl-shell-ref-vmlinuz`, `nl-shell-ref-initrd` and
   `nl-shell-ref-seed.iso`.
4. **Install.** Boots the installer's kernel with `autoinstall` on its command line, so it
   asks nothing, as a guest that disappears when the installer powers off. Then defines
   the real guest around the installed disk and writes its build id into the guest's
   libvirt metadata.
5. **Package set.** Over SSH: turns automatic updates off, installs the Ubuntu packages
   listed in `reference-vm.toml`, and installs the Python requirements of `pyproject.toml`
   into the virtual environment `~/nl-shell-venv`. If any of this fails there is no
   snapshot.
6. **Snapshot.** Shuts the guest down and takes the snapshot `clean`.
7. **Record.** Starts the guest from that state, computes the two hashes (below) and
   stores them in the state directory under `snapshots/clean.json`. `build` prints them:

   ```
   guest: nl-shell-ref
   media sha256: dec49008…
   snapshot: clean
   packages sha256: …
   etc sha256: …
   ```

Snapshot and record are part of `build`; there is no separate command for either. To look
at them afterwards:

```bash
virsh -c qemu:///system snapshot-list nl-shell-ref
python3 -m json.tool ~/.local/state/nl-shell/reference-vm/nl-shell-ref/snapshots/clean.json | head
```

If a build fails, the message names the step. What the build had created by then stays in
place and blocks a second build of the same name: remove it as described under
[Removing a guest](#removing-a-guest), or build under another name.

## Known state

"Known state" is measured. Two SHA-256 values are computed as root in the guest, by the
same program at recording and at checking:

- **packages**: the output of `dpkg-query -W`, sorted in the C locale;
- **etc**: every path under `/etc` in byte order, symlinks not followed, each with its
  type, mode, owner and group, and the SHA-256 of a file's content or the target of a
  symlink. No timestamps.

The check is against the snapshot's own record. It does not say that two builds are equal:
package versions come from the Ubuntu archive on the day of the build, so a later build can
differ. It also does not cover files outside `/etc` and the package list.

```bash
python3 scripts/reference_vm.py verify nl-shell-ref
```

`verify` starts the guest if it is shut off. Exit status 0 means both hashes equal the
record. Status 3 means a difference: it names `packages`, `etc` or both, prints the
recorded and the current hash, and lists the entries that differ. Status 1 means it could
not check. Status 4 means the guest is not one this script built.

To see a difference, change both parts:

```bash
python3 scripts/reference_vm.py ssh nl-shell-ref -- \
    sudo env DEBIAN_FRONTEND=noninteractive apt-get install -y hello
python3 scripts/reference_vm.py ssh nl-shell-ref -- \
    sudo touch /etc/nl-shell-reference-vm-was-here
python3 scripts/reference_vm.py verify nl-shell-ref; echo "exit status $?"
```

The last command prints `packages: MISMATCH …`, `etc: MISMATCH …` and `exit status 3`.

## Restore

```bash
python3 scripts/reference_vm.py restore nl-shell-ref
python3 scripts/reference_vm.py verify nl-shell-ref; echo "exit status $?"
```

`restore` reverts the guest to the snapshot `clean` and leaves it shut off; everything done
in the guest since then is gone. `verify` then reports `exit status 0`. Restore before each
run that needs a clean guest. `--snapshot NAME` chooses another snapshot; a snapshot or a
guest that does not exist is an error and changes nothing.

## Running the tests in the guest

`NL_SHELL_TEST_VM=1` is set only inside the guest, in the quoted command that runs there.
Never export it in a host shell: on your own machine it would let `sudo` tests reach your
real `sudo`.

Copy the tree you want to test. This takes the files git tracks and new files that are not
ignored, as they are on disk, so uncommitted changes are included:

```bash
git ls-files -z --cached --others --exclude-standard \
  | tar --null --files-from=- --ignore-failed-read -cf - \
  | python3 scripts/reference_vm.py ssh nl-shell-ref -- \
      'rm -rf nl-shell && mkdir nl-shell && tar -xf - -C nl-shell'
```

The test dependencies are already there: `build` installed them into `~/nl-shell-venv`,
and the tests import nl-shell from the copied `src/`. Run the ordinary suite, then the
tests that need the VM:

```bash
python3 scripts/reference_vm.py ssh nl-shell-ref -- \
    'cd nl-shell && ~/nl-shell-venv/bin/python -m pytest -q'
python3 scripts/reference_vm.py ssh nl-shell-ref -- \
    'cd nl-shell && NL_SHELL_TEST_VM=1 ~/nl-shell-venv/bin/python -m pytest -q -m vm'
```

`ssh NAME -- COMMAND…` works like plain `ssh`: the words after `--` are joined and run by
the guest's shell, stdin and stdout pass through, and the exit status is the command's.
Afterwards, `restore` puts the guest back.

A change to `pyproject.toml` or to the package list needs a new build; the snapshot does
not follow the repository.

## Removing a guest

The script has no delete command. By hand, for a guest this script built (or started to
build):

```bash
virsh -c qemu:///system destroy nl-shell-ref                       # only if it is running
virsh -c qemu:///system undefine nl-shell-ref --snapshots-metadata # only if it is defined
for volume in nl-shell-ref.qcow2 nl-shell-ref-seed.iso nl-shell-ref-vmlinuz nl-shell-ref-initrd; do
    virsh -c qemu:///system vol-delete --pool images "$volume"
done
rm -r ~/.local/state/nl-shell/reference-vm/nl-shell-ref
```

Check the name twice before you run these: they are the only destructive commands on this
page, and `virsh` does not know which guests are disposable. The three small volumes are
needed only during the install and may be deleted as soon as a build has finished.

## What is not part of it

- **A password account.** The guest has no password at all. The real-`sudo` test of the
  password passthrough (#75) needs an account with one and sets that up itself.
- **The harvest hash.** The harvest script (#23) will later record what is installed in
  more detail, and its hash then replaces the two hashes above.
- **The first guest, `nl-shell-26.04`.** It was made by hand before this script existed.
  The script refuses that name in every subcommand.
