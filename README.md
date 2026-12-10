# se-pkcs11

SSH with a key that lives in the Mac's Secure Enclave, used as a plain
`ecdsa-sha2-nistp384` key.

## Why

macOS can keep SSH keys in the Secure Enclave, but it hands them to OpenSSH
as FIDO security keys (through `/usr/lib/ssh-keychain.dylib`), and for ECDSA
that means P-256 only: `sk-ecdsa-sha2-nistp256@openssh.com`. `sc_auth` can
also create a P-384 key in the enclave, but ssh then has no way to use it.

`se-pkcs11.dylib` is a small PKCS#11 module that fills this gap. OpenSSH
loads it with `PKCS11Provider` and sees the enclave's keys as ordinary ECDSA
keys, so a P-384 key is simply `ecdsa-sha2-nistp384`. The private key stays
in the enclave, signing can require Touch ID, and the server does not need to
support `sk-` keys. P-256 keys work the same way.

## Setup

You need a Mac with a Secure Enclave and a macOS whose `sc_auth` has the
`create-ctk-identity` command (see `man sc_auth`). Building from source also
needs the Xcode Command Line Tools (`xcode-select --install`).

### 1. Install the module

```sh
make
sudo make install    # copies se-pkcs11.dylib to /usr/local/lib
```

Or download a build from [Releases](../../releases):

```sh
shasum -a 256 -c se-pkcs11.dylib.sha256
xattr -d com.apple.quarantine se-pkcs11.dylib    # only if a browser downloaded it
sudo install -m 755 se-pkcs11.dylib /usr/local/lib/
```

### 2. Create a key

```sh
sc_auth create-ctk-identity -l ssh-p384 -k p-384-ne -t bio
```

- `-k p-384-ne` creates a P-384 key that cannot be exported from the
  enclave. Use `p-256-ne` for P-256.
- `-t bio` makes every signature ask for Touch ID. `-t none` never asks.
- `-l` sets the label, which becomes the comment of the public key.

### 3. Export the public key

Find the hash of the new key:

```sh
sc_auth list-ctk-identities
```

```
Key Type Public Key Hash                          Prot Label    ...
p-384-ne 3C9F0E5D8A2B7C41E6D09F18A3B5C7D2E4F60819 bio  ssh-p384 ...
```

Then write its public key to a file:

```sh
SE_PKCS11_KEYS=<hash> ssh-keygen -D /usr/local/lib/se-pkcs11.dylib > ~/.ssh/se-p384.pub
```

Add that line to `~/.ssh/authorized_keys` on your servers, or wherever you
register SSH keys.

### 4. Configure ssh

In `~/.ssh/config`:

```
Host *
    PKCS11Provider /usr/local/lib/se-pkcs11.dylib
    IdentityFile ~/.ssh/se-p384.pub
    IdentitiesOnly yes
```

Now `ssh <host>` signs with the enclave key. With a `-t bio` key, every new
connection asks for Touch ID. To be asked less often, let connections to the
same host share one session with `ControlMaster`:
[`ssh_config.example`](ssh_config.example) shows how.

## Choosing keys

By default the module offers every EC key that `sc_auth` created. To offer
only some of them, put their hashes in `~/.ssh/se-pkcs11.conf`:

```
3C9F0E5D8A2B7C41E6D09F18A3B5C7D2E4F60819   # ssh-p384
```

Hashes are separated by whitespace, `;` or `,`, and `#` starts a comment.
Three environment variables override the defaults:

| Variable | Meaning |
|---|---|
| `SE_PKCS11_KEYS` | The list itself, for example `hash1;hash2`. Takes precedence over the file. |
| `SE_PKCS11_KEYS_FILE` | Path of the list file. Default: `~/.ssh/se-pkcs11.conf`. |
| `SE_PKCS11_TOKEN` | Take keys from tokens whose ID starts with this. Default: `com.apple.ctkcard`, where `sc_auth` keeps its keys. `*` means every token, smart cards included. |

If the list cannot be used, because the file is unreadable or contains no
valid hash, the module offers no keys and prints the reason to stderr. An
empty list, like no list, means all keys.

## ssh-agent

To use the keys through `ssh-agent` instead, for example to forward the
agent, add the module to it. ssh then needs no `PKCS11Provider` line.

```sh
SSH_ASKPASS=/usr/bin/true SSH_ASKPASS_REQUIRE=force ssh-add -s /usr/local/lib/se-pkcs11.dylib
```

`ssh-add -s` always asks for a PIN. The module has none, and the two
variables answer the prompt with an empty one.
[`local.se-pkcs11-add.plist`](local.se-pkcs11-add.plist) is a LaunchAgent that
runs this command at every login:

```sh
cp local.se-pkcs11-add.plist ~/Library/LaunchAgents/
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/local.se-pkcs11-add.plist
```

To undo it, run `launchctl bootout gui/$(id -u)/local.se-pkcs11-add` and
delete the file.

The agent differs from the direct setup in three ways:

- It loads modules only from `/usr/lib` and `/usr/local/lib`.
- The module sees the agent's environment, not your shell's. Choose keys
  with `~/.ssh/se-pkcs11.conf`, not with the variables.
- Keys and the key list are read when the module is added. After changing
  either, run `ssh-add -e /usr/local/lib/se-pkcs11.dylib` and add the module
  again.

A `-t bio` key asks for Touch ID at every signature in the agent too. To be
asked less often, add a line to `~/.ssh/se-pkcs11.conf`:

```
touch-id-reuse=30
```

One approval then covers all signatures with that key for the next 30
seconds, including those requested by a host you forward the agent to. The
default, 0, asks every time.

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
- `C_Sign failed: 6` means macOS refused to sign, for example because the
  Touch ID prompt was cancelled.

## Limits

- Tested on macOS 27.2 on Apple silicon, with the system OpenSSH 10.5p1.
  Not tested: Intel Macs, P-521 keys, and signing with keys of other tokens
  (`SE_PKCS11_TOKEN='*'`).
- EC keys only, at most 16 of them.
- Only the part of PKCS#11 that OpenSSH uses is implemented.
- The key list is not a security boundary: other programs running as you can
  reach the same keys through macOS.

## Development

The module is one file, `se-pkcs11.c`; its header comment explains how it
works. `make test` runs the tests, which never sign, so nothing prompts.
`pkcs11.h` is taken unmodified from
[openssh-portable](https://github.com/openssh/openssh-portable) (tag
`V_10_6_P2`) and carries its own license notice. GitHub Actions builds and
tests every push, and pushing a `v*` tag publishes a release. The released
binary is universal (arm64 and x86_64) and runs on macOS 12 or later.
