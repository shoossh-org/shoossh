# shoosh (shoossh)

**SSH sign-in with short-lived, proof-of-possession access tokens, backed by a TPM key on Windows.**

A Windows SSH agent signs you in once, renews short-lived proof-of-possession (PoP) access tokens in the background, and presents them to the SSH host inside an SSH certificate. One TPM-backed key serves both [DPoP](https://datatracker.ietf.org/doc/html/rfc9449) and SSH, and the private key never leaves the TPM.

Client and server both keep stock OpenSSH. shoosh adds two components:

- **A TPM-aware Windows SSH agent**
- **A server-side token verifier**

> **Status:** design stage. This README describes the proposed system.

## Flow

![Sequence diagram: initial sign-in, background renewal, and each new SSH connection between the Windows SSH agent, Windows CNG and TPM, identity provider, OpenSSH client, and SSH host and token verifier](mermaid-diagram.png)

## How it works

### 1. Create the key

The agent uses Windows CNG and the Microsoft Platform Crypto Provider to create a non-exportable, TPM-backed key. Windows performs signing for the agent, and the TPM protects the private key.
([CNG key storage providers](https://learn.microsoft.com/en-us/windows/win32/seccertenroll/cng-key-storage-providers))

### 2. Sign in once

The agent opens the browser for an OIDC sign-in.

- The **ID token** is signed evidence of who authenticated. The agent uses it to complete sign-in and to show account details in its interface.
- When the agent exchanges the authorization code, it signs a DPoP proof with the TPM key. With the identity provider (e.g. Auth0) configured for DPoP and refresh tokens, the provider issues:
  - a **key-bound access token** for the SSH verifier
  - a **key-bound refresh token** for the agent

([ID tokens](https://learn.microsoft.com/en-us/entra/identity-platform/id-tokens))

### 3. Renew in the background

The agent stores the refresh token locally and proves possession of the same TPM key on every refresh. When the provider issues a new access token, the agent updates the SSH certificate it offers.

A copied refresh token can't be used on another computer, because it is bound to a key that only this machine's TPM holds.

The agent's tray app shows credential status and prompts you to sign in again when silent renewal stops working.
([Auth0: DPoP](https://auth0.com/docs/secure/sender-constraining/demonstrating-proof-of-possession-dpop))

### 4. Connect with stock OpenSSH

The agent gives the SSH client a certificate that contains the current PoP access token. On the host, the verifier runs through `AuthorizedKeysCommand` and:

1. checks the token's signature, issuer, audience and expiry
2. checks for the `ssh.login` permission
3. checks that the token's key thumbprint matches the certificate's public key
4. applies the Unix-account policy to map the user to a local account

OpenSSH then checks the normal login signature, which proves possession of that same key for this specific connection.
([opkssh](https://github.com/openpubkey/opkssh) is prior art for this approach.)

## Token roles

| Token         | Bound to TPM key | Goes to        | Purpose                                         |
|---------------|------------------|----------------|-------------------------------------------------|
| ID token      | –                | Agent          | Sign-in and account details in the agent UI     |
| Access token  | Yes (DPoP)       | SSH host       | Short-lived authorization, carried in SSH cert  |
| Refresh token | Yes (DPoP)       | Stays on agent | Silent renewal of access tokens                 |

## Why one key for both DPoP and SSH

Because the access token is bound to the same key that signs the SSH login:

- The verifier can confirm that the token belongs to the key in the certificate, through the thumbprint match.
- Stock OpenSSH supplies the per-connection proof of possession, through the login signature.
- No changes to the OpenSSH client or server are needed. The verifier plugs in through `AuthorizedKeysCommand`.

## Components

| Component      | Runs on   | Responsibility                                                                   |
|----------------|-----------|----------------------------------------------------------------------------------|
| Agent          | Windows   | TPM key, OIDC sign-in, DPoP refresh, SSH certificate, SSH agent, tray status UI  |
| Token verifier | SSH host  | Token validation, key-thumbprint binding, Unix-account mapping                   |
