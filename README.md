# shoossh

**A zero-trust broker for SSH: your servers trust Microsoft Entra ID, not the computers people connect from.**

With shoossh, people log in to SSH servers with their Microsoft Entra account instead of SSH keys. They sign in with their normal work account, MFA included, when they log on to their computer. After that, `ssh`, PuTTY and WinSCP just work, and access follows the account: disable someone in Entra, or take away their role, and their SSH access ends with it.

## Zero trust: the host trusts Entra, not the client

The only trust in shoossh is between the identity provider, Microsoft Entra ID, and the host. Everything in between, including the user's computer and shoossh's own client, only carries messages:

- **The host trusts only what Entra signed.** Each login carries a short-lived pass that Entra signed. The host checks that signature against Entra's published keys, then checks its own list of who may log in as which account. Nothing else counts.
- **The client isn't trusted.** Anything the user's computer says about itself proves nothing, and the host ignores it. The computer can't grant itself access, pick the accounts it may use, or extend its pass.
- **A stolen pass is useless.** Entra ties each pass to a key held on the user's computer, and the host checks that the connection is signed by that same key.
- **Nothing to trust in the middle.** There's no shoossh server, no SSH certificate authority to run and protect, and no secret on the host. Each host decides on its own, from Entra's signature and its own grants.
- **Every login is checked afresh:** who the person is, whether their pass is current, whether it belongs to this connection's key, whether they hold the roles the host requires, and whether this account is granted to them.

## Why

SSH keys are easy to start with and hard to manage:

- **They never expire.** A key added to `authorized_keys` years ago still works today.
- **They get copied.** Private keys end up on old laptops, in backups and in shared folders, and there's no way to tell.
- **Nobody knows who has access.** Keys in `authorized_keys` files say little about whose they are, and on shared accounts like `root` you can't tell who logged in.
- **Leaving isn't the end.** When someone leaves, their access lasts until somebody finds and removes every one of their keys, on every server.

Your organisation already manages people in Microsoft Entra ID, with MFA, Conditional Access and joiner and leaver processes. shoossh puts SSH under that same control.

## What you get

- **One sign-in, with MFA.** A browser sign-in to Microsoft when the tray app starts, often with no prompt if the browser is already signed in. Entra's policies apply, such as MFA, compliant devices and sign-in frequency.
- **Nothing long-lived to steal.** The credential a server sees lasts about an hour, and is renewed quietly in the background. On Windows the key is created inside the computer's TPM chip and can't be copied off it.
- **Central control.** Disable an account, or remove an Entra app role, and new logins stop within the hour, on every server. Roles can be time-limited with Privileged Identity Management.
- **Explicit access.** Each server lists exactly which people may log in as which accounts, by their permanent Entra identity rather than a name that could be reused. Logging in as `root` works like any other account, if it's granted.
- **A clear record.** Every login is logged with the person's identity and where they came from, even when several people share `root`. The session knows who logged in, too.
- **Windows and Linux clients.** The shoossh agent runs on both. It hands your SSH client the current pass and signs each login, so users keep typing `ssh root@server`.
- **Nothing new to learn.** Both ends use standard OpenSSH, and PuTTY and WinSCP work as before on Windows.

## How it works, briefly

```mermaid
%%{init: {"flowchart": {"curve": "basis", "nodeSpacing": 40, "rankSpacing": 70}}}%%
flowchart LR
    subgraph PC["Your Windows or Linux computer"]
        T("shoossh agent and tray app<br/>holds the key")
        C("ssh, PuTTY, WinSCP")
    end
    E(["Microsoft Entra ID<br/>sign-in, MFA, roles"])
    subgraph SRV["Linux server"]
        D("OpenSSH server")
        V("shoossh verifier<br/>who may log in as which account")
    end

    T -- "1 Sign in once" --> E
    E -- "1 Short-lived pass, tied to the key" --> T
    T -- "2 Pass, and proof of the key" --> C
    C -- "2 Connect" --> D
    D -- "3 Check this login" --> V
    E == "Trust: only Entra's signature counts" ==> V

    classDef client fill:#e8f0fe,stroke:#5b8bd9,color:#1a2b4a
    classDef idp fill:#fff3dc,stroke:#d99a2b,color:#4a3210
    classDef host fill:#e7f5ec,stroke:#4ea672,color:#163a24
    class T,C client
    class E idp
    class D,V host
    style PC fill:#f6f9ff,stroke:#c3d3ee,color:#1a2b4a
    style SRV fill:#f4fbf6,stroke:#bfe0ca,color:#163a24
    linkStyle default stroke:#8a94a6,stroke-width:1.5px
    linkStyle 5 stroke:#d99a2b,stroke-width:3px
```

1. **On your computer**, Windows or Linux, the shoossh agent signs you in to Microsoft once, and keeps a short-lived pass from Entra up to date in the background. It's tied to a key that never leaves your computer.
2. **When you connect**, your SSH client presents that pass to the server, and proves it holds the key.
3. **On the server**, shoossh checks the pass with Microsoft's published keys and checks the server's list of who may log in as which account. Then OpenSSH lets you in, or doesn't.

The thick arrow is the only trust in the system. Servers fetch Entra's public signing keys and cache them, but don't contact Microsoft for each login, so logins keep working if Microsoft is briefly unreachable.

## Granting access

Granting access is what shoossh is for. Nobody can log in to a server until it has a **grant** for them. A grant names one person and one account on that server: *this person may log in as `root`*. The person is named by their Entra identity, which is their tenant ID and object ID, plus their user name (UPN). These IDs are permanent and never reused, so a grant can't pass to someone else who later gets the same name.

Each person can find their own identity with `shoossh status` on their computer, as a line ready to paste:

```
Identity:       <tenant-id>:<object-id> alice@example.com
```

A server reads grants from two places.

### Server-wide grants, managed by the administrator

`/etc/shoossh/verifier.conf` lists grants for any account on the server, one `allow` line each:

```
allow  root   <tenant-id>:<object-id> alice@example.com
allow  deploy <tenant-id>:<object-id> bob@example.com
```

Only root can change this file. Use it when access is decided centrally: write it with your configuration management tool, or preseed it when the package is installed on many servers.

### Per-account grants, managed by the account's owner

`~/.shoossh/authorized_identities` in an account's home folder lists who may log in as that account, much like `~/.ssh/authorized_keys`:

```
# who may log in as me
<tenant-id>:<object-id> alice@example.com  laptop
<tenant-id>:<object-id> carol@example.com  covering while I'm away
```

The account's owner decides who goes in it, so people can share their own account without asking an administrator. For root, this is `/root/.shoossh/authorized_identities`. The file is ignored if anyone other than the owner, or root, could change it, as `sshd` does with `authorized_keys`. An administrator can turn these files off for the whole server.

### Limits that apply to every grant

A grant is necessary, but it isn't always enough. A server can also require any of these, and no grant gets around them:

- **an Entra app role** for any login at all, such as `SSH.Prod` for production servers;
- **membership of a group**, such as `shoossh-users`, for the account being logged in to, so the server opts accounts in;
- **an extra Entra app role for privileged accounts**, such as root, system accounts and members of `sudo`, so it can be time-limited with Privileged Identity Management.

Removing a role in Entra takes effect on every server within the hour. The user name in a grant must also still match. When someone is renamed, an app role can let them in while their grants are updated.

## What setting it up involves

Step-by-step guides: [Registering shoossh with Entra](docs/idp_registration.md), [Installing the client](docs/client_installation.md) on Windows and Linux, and [Installing the server](docs/server_installation.md) on Debian and Ubuntu.


- **In Entra:** one app registration, which shoossh signs in with and which exposes the API your servers accept. See [Registering shoossh](docs/idp_registration.md).
- **On each Windows computer:** install the MSI. It needs no administrator rights, and settings can be pushed by Group Policy or Intune. The tray app starts the agent at logon, for OpenSSH, PuTTY and WinSCP, and keeps the key in the TPM.
- **On each Linux computer:** install the `shoossh` package. On a desktop, the tray app runs the agent. KDE is supported, and GNOME is supported with the AppIndicator extension. Without a desktop, run `shoossh agent` on its own. Point `SSH_AUTH_SOCK` at the agent, and `ssh` uses it.
- **On each Linux server:** install the Debian package, which asks a few questions and configures `sshd`. A test package can run shoossh on a separate port first, so you can't lock yourself out.
- **Grant access:** server-wide, per account, or both, as described in [Granting access](#granting-access).
- **Close the side door:** `sshd` still accepts keys in `authorized_keys` unless you turn them off. Once shoossh works, the package can do that, with a login banner telling people why their key isn't accepted.

## Status

shoossh is a **working prototype**. The whole flow works against a real Entra tenant, from Windows and Linux computers to Linux servers. It has not had a security review, and no licence has been chosen yet.

## Learn more

- [Registering shoossh with your identity provider](docs/idp_registration.md): the Entra app registration, app roles and Conditional Access.
- [Installing the client](docs/client_installation.md): the agent and tray app on Windows and Linux.
- [Installing the server](docs/server_installation.md): the Debian packages, grants and troubleshooting.
- [Technical details](docs/technical.md): the design, the security choices behind it, and every setting.
