# Installing shoossh on a Debian server

This guide sets up a Debian or Ubuntu server to accept shoossh logins. The server runs a small verifier, which `sshd` asks about each login. The verifier checks the user's pass from Microsoft Entra ID and the server's grants. OpenSSH itself isn't replaced.

The steps:

1. [Set up Entra](#1-set-up-entra), once for your organisation.
2. [Install the packages](#2-install-the-packages) on the server.
3. [Grant access](#3-grant-access) to the people who should log in.
4. [Try it on a test port](#4-try-it-on-a-test-port-optional), if you want to be safe.
5. [Turn off `authorized_keys`](#5-turn-off-authorized_keys-optional), so shoossh is the only way in with a key.

## 1. Set up Entra

Register shoossh in Microsoft Entra ID first, as described in [Registering shoossh with your identity provider](idp_registration.md). It's done once for the whole organisation. You need these values from it:

- the **directory (tenant) ID**;
- the **application (client) ID**;
- the **Application ID URI**, such as `api://<application-id>`;
- the names of any **app roles** you want this server to require.

## 2. Install the packages

Download `shoossh_<version>_<arch>.deb` and `shoossh-verifier_<version>_all.deb` from the [latest release](https://github.com/shoossh-org/shoossh/releases/latest), with `SHA256SUMS` to check them (`sha256sum -c SHA256SUMS --ignore-missing`). To build them yourself instead, run `packaging/debian/build.sh amd64 arm64` on any Debian machine with Go and `dpkg-deb`; it doesn't need root, and writes them to `dist/`.

Copy them to the server and install them:

```
sudo apt install ./shoossh_<version>_amd64.deb ./shoossh-verifier_<version>_all.deb
```

`shoossh-verifier` asks about the server:

| Question | What to enter |
|---|---|
| Entra directory (tenant) ID | the tenant ID from step 1 |
| API audiences | the Application ID URI and the application ID, separated by a space, so the server accepts both v1 and v2 tokens |
| Allowed client application IDs | the application ID, to accept only passes obtained by shoossh. Optional |
| Required app roles | for example `SSH.Prod`: logins need one of these roles. Optional |
| App role that relaxes the UPN check | for example `SSH.UPNChange`, for people who've been renamed. Optional |
| Only allow logins to accounts in this group | for example `shoossh-users`, so each account is opted in. Optional |
| App role needed for privileged accounts | for example `SSH.Privileged`, needed for root, system accounts and members of groups that give root without a password, such as `docker`. Optional |
| Allow privileged accounts only while privileged access is on? | **Yes** to make people with the role switch privileged access on in the tray, for a while, before logging in to those accounts. Default no |
| Configure sshd to use the shoossh verifier? | **Yes**, unless you're trying it on a test port first (step 4) |
| Keep accepting keys in authorized_keys? | **Yes** for now; see step 5 |

It then:

- creates the `shoossh` system user and the `shoossh-users` group;
- writes `/etc/shoossh/verifier.conf`, after checking it;
- installs a sudo rule that lets the verifier read users' grant files through a small helper;
- adds `/etc/ssh/sshd_config.d/shoossh.conf` and reloads `sshd`, if you said yes. If `sshd` already has an `AuthorizedKeysCommand`, it leaves `sshd` alone and says so.

To change the answers later:

```
sudo dpkg-reconfigure shoossh-verifier
```

You can also edit `/etc/shoossh/verifier.conf` by hand. Your changes are kept, and `sudo shoossh verify --check-config` checks the file.

### Many servers

To install without questions, preseed the answers. Put them in `answers.txt`:

```
shoossh-verifier shoossh-verifier/tenant string <tenant-id>
shoossh-verifier shoossh-verifier/audiences string api://<application-id> <application-id>
shoossh-verifier shoossh-verifier/clients string <application-id>
shoossh-verifier shoossh-verifier/require_roles string SSH.Prod
shoossh-verifier shoossh-verifier/login_groups string shoossh-users
shoossh-verifier shoossh-verifier/privileged_roles string SSH.Privileged
shoossh-verifier shoossh-verifier/privileged_switch boolean true
shoossh-verifier shoossh-verifier/configure_sshd boolean true
shoossh-verifier shoossh-verifier/authorized_keys boolean true
```

```
sudo debconf-set-selections answers.txt
sudo DEBIAN_FRONTEND=noninteractive apt install ./shoossh_<version>_amd64.deb ./shoossh-verifier_<version>_all.deb
```

## 3. Grant access

Nobody can log in until the server has a grant for them. A grant names one person, by their Entra identity, and the account they may use. Each person finds their identity with `shoossh status` on their own computer:

```
Identity:       <tenant-id>:<object-id> alice@example.com
```

There are two ways to grant access (see [Granting access](../README.md#granting-access)).

**Server-wide**, by the administrator. Add an `allow` line to `/etc/shoossh/verifier.conf` for each person and account:

```
allow  root   <tenant-id>:<object-id> alice@example.com
allow  deploy <tenant-id>:<object-id> bob@example.com
```

**Per account**, by the account's owner. Add the person's identity line to that account's `~/.shoossh/authorized_identities`. For root, as root:

```
install -d -m 700 /root/.shoossh
echo '<tenant-id>:<object-id> alice@example.com' >> /root/.shoossh/authorized_identities
```

The folder and the file must be owned by the account, or by root, and must not be writable by anyone else; otherwise they're ignored.

**Requiring privileged access for a grant.** Put `privilege="required"` before the identity, in either place, and that person can use the grant only while they've switched on privileged access in shoossh, and hold the privileged role if the server sets one:

```
allow  deploy privilege="required" <tenant-id>:<object-id> bob@example.com
```

```
privilege="required" <tenant-id>:<object-id> alice@example.com
```

It applies to that person on that account, whichever of their grants lets them in. Other people's grants aren't affected.

If you set a login group, add each account to it as well, root included if root should be reachable:

```
sudo usermod -aG shoossh-users root
```

Grants take effect at the next login; nothing needs restarting.

## 4. Try it on a test port (optional)

To try shoossh without any risk to your own access, install `shoossh-sshd-test` too, and answer **No** to *Configure sshd to use the shoossh verifier?*. It runs a second `sshd` on port 2222 that accepts shoossh logins only, and leaves port 22 alone:

```
sudo apt install ./shoossh_<version>_amd64.deb ./shoossh-verifier_<version>_all.deb ./shoossh-sshd-test_<version>_all.deb
ssh -p 2222 <account>@<server>
```

Open port 2222 in the server's firewall, if it has one. Once logins work, remove the test package and configure the main `sshd`:

```
sudo apt remove shoossh-sshd-test
sudo dpkg-reconfigure shoossh-verifier
```

## 5. Turn off `authorized_keys` (optional)

`sshd` checks `~/.ssh/authorized_keys` before it asks shoossh. While that's on, a key listed there logs in without Entra, without your grants and roles, and without a record in shoossh's log. To make shoossh the only way to log in with a key:

```
sudo dpkg-reconfigure shoossh-verifier
```

Answer **No** to *Keep accepting keys in users' authorized_keys files?*. This turns `authorized_keys` off for every account, root included. It also shows a login banner saying that keys aren't used on this server. You can change the banner's text in `/etc/shoossh/sshd-banner`.

**Make sure your own shoossh login works first,** and keep a session open while you change this, so you can't lock yourself out. Passwords and other login methods aren't changed.

## Checking and troubleshooting

Every login decision is written to `/var/log/shoossh.log`:

- `ALLOW` names the person, the account, where they came from, and the grant that let them in;
- `DENY` gives the reason, such as no grant, an expired pass, or a missing role.

`sshd`'s own view is in `journalctl -u ssh`, or `journalctl -u shoossh-sshd-test` for the test port.

| Symptom | Likely cause |
|---|---|
| `Permission denied (publickey)`, and `DENY ... no grant lets ...` in the log | the person has no grant for that account |
| `DENY ... the token's UPN is ...` | the person was renamed: update the grant, or assign them the UPN-change role meanwhile |
| `DENY` naming a role | the person lacks a role the server requires; assign it in Entra, and it applies within the hour |
| nothing in `shoossh.log` | `sshd` isn't asking shoossh: check `/etc/ssh/sshd_config.d/shoossh.conf`, and `sudo sshd -T \| grep authorizedkeyscommand` |
| a key in `authorized_keys` still works | that's expected unless step 5 is done |

## Removing it

```
sudo apt remove shoossh-verifier shoossh       # stops sshd asking shoossh; keeps the configuration
sudo apt purge shoossh-verifier                # also removes the configuration, cache and log
```

More detail on every setting is in [Technical details](technical.md).
