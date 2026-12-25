# se-pkcs11: plain ECDSA SSH keys in the Mac's Secure Enclave

SSH from macOS with a key that lives in the Secure Enclave, used as a plain
`ecdsa-sha2-nistp384` or `ecdsa-sha2-nistp256` key. Works with the `ssh` that
comes with macOS, can ask for Touch ID, and needs no FIDO (`sk-`) support on
the server.

## Why

macOS can keep SSH keys in the Secure Enclave, but it hands them to OpenSSH
as FIDO security keys (through `/usr/lib/ssh-keychain.dylib`), and for ECDSA
that means P-256 only: `sk-ecdsa-sha2-nistp256@openssh.com`. `sc_auth` can
also create a P-384 key in the enclave, but ssh then has no way to use it.

`se-pkcs11.dylib` is a small PKCS#11 module that fills this gap. OpenSSH
loads it with `PKCS11Provider` and sees the enclave's keys as ordinary ECDSA
keys: a P-384 key is simply `ecdsa-sha2-nistp384`, and a P-256 key is
`ecdsa-sha2-nistp256`. The private key never leaves the enclave.

## Setup

You need a Mac with a Secure Enclave and macOS 14 or later, the first version
whose `sc_auth` can create keys there. Building from source also needs the
Xcode Command Line Tools (`xcode-select --install`).

### 1. Install the module

```sh
git clone https://github.com/blennuria/se-pkcs11.git
cd se-pkcs11
make
sudo make install    # copies se-pkcs11.dylib to /usr/local/lib
```

Or download a build from [Releases](https://github.com/blennuria/se-pkcs11/releases):

```sh
shasum -a 256 -c se-pkcs11.dylib.sha256
gh attestation verify se-pkcs11.dylib --repo blennuria/se-pkcs11
xattr -d com.apple.quarantine se-pkcs11.dylib    # only if a browser downloaded it
sudo install -d /usr/local/lib
sudo install -m 755 se-pkcs11.dylib /usr/local/lib/
```

The checksum only catches a broken download. The second command, which needs
the [GitHub CLI](https://cli.github.com), proves that GitHub Actions built the
file from this repository. Releases up to v0.3.0 have no such proof.

### 2. Create a key

```sh
sc_auth create-ctk-identity -l ssh-p384 -k p-384-ne -t bio
```

- `-k p-384-ne` creates a P-384 key that cannot be exported from the
  enclave. Use `p-256-ne` for P-256. Always use a `-ne` type: the other
  types can be exported, so they do not stay in the enclave, and the module
  cannot tell them apart.
- `-t bio` makes every signature ask for Touch ID. `-t none` never asks.
- `-l` sets the label, which becomes the comment of the public key.

The key exists only in this Mac's enclave and cannot be backed up. Keep
another way into your servers in case you lose the Mac or delete the key.

### 3. List the key

The module offers only the keys listed in `~/.ssh/se-pkcs11.conf`. Find the
hash of the new key:

```sh
sc_auth list-ctk-identities
```

```
Key Type Public Key Hash                          Prot Label    ...
p-384-ne 3C9F0E5D8A2B7C41E6D09F18A3B5C7D2E4F60819 bio  ssh-p384 ...
```

Check that its Key Type ends in `-ne`, then put the hash, one per line, in
the `[keys]` section of `~/.ssh/se-pkcs11.conf`:

```
[keys]
3C9F0E5D8A2B7C41E6D09F18A3B5C7D2E4F60819   # ssh-p384
```

`#` starts a comment. If the file is missing or unreadable, or lists no key of
this Mac, the module offers no keys and prints the reason to stderr. To use
another file, set `SE_PKCS11_CONFIG` to its path.

### 4. Export the public key

```sh
ssh-keygen -D /usr/local/lib/se-pkcs11.dylib > ~/.ssh/se-p384.pub
```

This writes one line per listed key, ending with its label. Add the line to
`~/.ssh/authorized_keys` on your servers, or wherever you register SSH keys.

ssh reads only the first key of a `.pub` file. If you list several keys, write
each to a file of its own, picked by its label:

```sh
ssh-keygen -D /usr/local/lib/se-pkcs11.dylib | grep ' ssh-p384$' > ~/.ssh/se-p384.pub
```

### 5. Configure ssh

In `~/.ssh/config`:

```
Host *
    PKCS11Provider /usr/local/lib/se-pkcs11.dylib
    IdentityFile ~/.ssh/se-p384.pub
    IdentitiesOnly yes
```

Now `ssh <host>` signs with the enclave key. With a `-t bio` key, every new
connection asks for Touch ID. The prompt names the key: `ctkcardtoken is trying
to sign with the SSH key "ssh-p384"`, where `ctkcardtoken` is the part of macOS
that holds the key. To be asked less often, add to the same block:

```
    ControlMaster auto
    ControlPath ~/.ssh/cm-%C
    ControlPersist 10m
```

New connections to a host then reuse an open one, which stays up for 10
minutes after the last of them closes, and need no signature.

This configuration also changes how ssh treats your other keys:

- With an `IdentityFile` line, ssh no longer tries its default keys, such as
  `~/.ssh/id_ed25519`. Add an `IdentityFile` line for each key you still use,
  or replace `Host *` by the hosts that this key is for.
- Where `PKCS11Provider` is set, the ssh of macOS ignores `UseKeychain`. The
  setup with ssh-agent below does not have this effect.

## ssh-agent

To use the keys through `ssh-agent` instead, for example to forward the
agent, add the module to it. ssh then needs no `PKCS11Provider` line.

```sh
ssh-add -P -s /usr/local/lib/se-pkcs11.dylib
```

`-P` skips the prompt for a PIN, which the module does not have. It is new in
OpenSSH 10.6 (see `ssh -V`). Older versions always ask, and two variables
answer them with an empty PIN:

```sh
SSH_ASKPASS=/usr/bin/true SSH_ASKPASS_REQUIRE=force ssh-add -s /usr/local/lib/se-pkcs11.dylib
```

[`local.se-pkcs11-add.plist`](local.se-pkcs11-add.plist) is a LaunchAgent that
runs the second command, which works with any version, at every login:

```sh
cp local.se-pkcs11-add.plist ~/Library/LaunchAgents/
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/local.se-pkcs11-add.plist
```

Its output goes to `~/Library/Logs/se-pkcs11-add.log`. To undo it, run
`launchctl bootout gui/$(id -u)/local.se-pkcs11-add` and delete the file.

The agent differs from the direct setup in three ways:

- It loads modules only from `/usr/lib` and `/usr/local/lib`.
- The module sees the agent's environment, not your shell's, so
  `SE_PKCS11_CONFIG` set in your shell does not reach it.
- Keys and `~/.ssh/se-pkcs11.conf` are read when the module is added. After
  changing either, run `ssh-add -e /usr/local/lib/se-pkcs11.dylib` and add
  the module again.

A `-t bio` key asks for Touch ID at every signature in the agent too. To be
asked less often, add to `~/.ssh/se-pkcs11.conf`:

```
[touch-id]
reuse = yes
```

One approval then covers all signatures with that key until macOS wants
Touch ID again, about 10 minutes after the touch, including signatures
requested by a host you forward the agent to.

A `-t none` key signs silently for anyone who can reach the agent, including
hosts you forward it to. Restrict such a key when you add the module:
`ssh-add -t <seconds>` makes the keys expire, and `ssh-add -h <host>` allows
them for that host only.

## Troubleshooting

- `ssh -v <host>` shows whether the module was loaded: look for
  `manufacturerID <se-pkcs11>` and `have 1 keys`. The line
  `reexec to ssh-apple-pkcs11` is normal on macOS.
- `cannot read public key from pkcs11` from `ssh-keygen -D` means the module
  offered no keys. Compare your hash with `sc_auth list-ctk-identities` and
  look for messages that start with `se-pkcs11:`.
- `C_Sign failed: 80` means the Touch ID prompt was cancelled. After any other
  `C_Sign failed`, look for `se-pkcs11: cannot sign with key`, which gives the
  reason.
- `UNPROTECTED PRIVATE KEY FILE` about the `.pub` file, after a signature
  failed, is harmless: ssh goes on to try that file as a private key.
  `chmod 600 ~/.ssh/se-p384.pub` shortens the warning to one line.
- `agent refused operation` means the Touch ID prompt was cancelled or the
  module failed inside ssh-agent, whose messages do not reach your terminal.
  The system log has them:

  ```sh
  log show --last 5m --predicate 'eventMessage BEGINSWITH "se-pkcs11: "'
  ```

## Limits

- Tested on macOS 27.3 on Apple silicon, with the system OpenSSH 10.6p1 and
  Homebrew's 10.6p2. Not tested: Intel Macs.
- P-256 and P-384 keys only, at most 16 of them. `sc_auth` makes P-521 keys
  only exportable (there is no `p-521-ne`), so they do not stay in the
  enclave, and the module skips them.
- Only the part of PKCS#11 that OpenSSH uses is implemented.
- The key list is not a security boundary: other programs running as you can
  reach the same keys through macOS.

## Development

The module is one file, `se-pkcs11.c`; its header comment explains how it
works. `make test` runs the tests, which sign only with throwaway keys in
memory, so nothing prompts. `pkcs11.h` is taken unmodified from
[openssh-portable](https://github.com/openssh/openssh-portable) (tag
`V_10_6_P2`) and carries its own license notice.

GitHub Actions builds and tests every push, and pushing a `v*` tag publishes a
release. The tag has to match `LIB_VERSION_MAJOR` and `LIB_VERSION_MINOR` in
`se-pkcs11.c`: `v0.4.0` for version 0.4. The released binary is universal
(arm64 and x86_64).

## License

MIT, see [`LICENSE`](https://github.com/blennuria/se-pkcs11/blob/main/LICENSE). `pkcs11.h` keeps its own notice.
