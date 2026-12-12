# shoossh

**Log in to your SSH servers with your Microsoft Entra account, instead of SSH keys.**

People sign in with their normal work account, MFA included, when they log on to their computer. After that, `ssh`, PuTTY and WinSCP just work, and access follows the account: disable someone in Entra, or take away their role, and their SSH access ends with it.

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
- **Nothing new to learn.** Both ends use standard OpenSSH. Users keep typing `ssh root@server`, and PuTTY and WinSCP work as before.

## How it works, briefly

1. **On your computer**, the shoossh tray app signs you in to Microsoft once, and keeps a short-lived pass from Entra up to date in the background. It's tied to a key that never leaves your computer.
2. **When you connect**, your SSH client presents that pass to the server, and proves it holds the key.
3. **On the server**, shoossh checks the pass with Microsoft's published keys and checks the server's list of who may log in as which account. Then OpenSSH lets you in, or doesn't.

Servers don't contact Microsoft for each login, so logins keep working if Microsoft is briefly unreachable.

## What setting it up involves

- **In Entra:** two app registrations, one for the shoossh client and one for the API your servers accept.
- **On each Windows computer:** install the MSI. It needs no administrator rights, and settings can be pushed by Group Policy or Intune.
- **On each Linux server:** install the Debian package, which asks a few questions and configures `sshd`. A test package can run shoossh on a separate port first, so you can't lock yourself out.
- **Grant access:** add a line per person to the server's configuration, or let users list who may log in as them, as with `authorized_keys`.
- **Close the side door:** `sshd` still accepts keys in `authorized_keys` unless you turn them off, so do that once shoossh works.

## Status

shoossh is a **working prototype**. The whole flow works against a real Entra tenant, from Windows and Linux computers to Linux servers. It has not had a security review, and no licence has been chosen yet.

## Learn more

The [technical details](docs/technical.md) cover the design, the security choices behind it, and full setup steps for Entra, Windows and Linux.
