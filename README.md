# shoosh (shoossh)

**SSH sign-in with short-lived, proof-of-possession access tokens, backed by a TPM key on Windows.**

A Windows SSH agent signs you in once, renews short-lived proof-of-possession (PoP) access tokens in the background, and presents them to the SSH host inside an SSH certificate. One TPM-backed key serves both [DPoP](https://datatracker.ietf.org/doc/html/rfc9449) and SSH, and the private key never leaves the TPM.

Client and server both keep stock OpenSSH. shoosh adds two components:

- **A TPM-aware Windows SSH agent**
- **A server-side token verifier**

> **Status:** design stage. This README describes the proposed system.

## Flow

```mermaid
sequenceDiagram
    participant A as Windows SSH agent
    participant T as Windows CNG and TPM
    participant I as Identity provider
    participant C as OpenSSH client
    participant H as SSH host and token verifier

    rect rgb(232, 240, 252)
        Note over A,I: Initial sign-in
        A->>T: Create a non-exportable signing key
        T-->>A: Public key and key handle
        A->>I: Open browser for user sign-in
        I-->>A: Return authorization code via browser redirect
        A->>T: Sign DPoP proof with TPM key
        T-->>A: DPoP signature
        A->>I: Exchange authorization code with DPoP proof
        I-->>A: ID token and key-bound access and refresh tokens
        Note over A: Use ID token for sign-in details and keep refresh token locally
    end

    rect rgb(236, 246, 238)
        Note over A,I: Background renewal before expiry
        A->>T: Sign fresh DPoP proof with the same key
        T-->>A: DPoP signature
        A->>I: Send refresh token and signed proof
        I-->>A: New PoP access token and replacement refresh token if rotated
        A->>A: Update SSH certificate with the new access token
    end

    rect rgb(250, 241, 230)
        Note over C,H: Each new SSH connection
        C<<->>H: Exchange keys and establish SSH session ID
        C->>A: List available SSH identities
        A-->>C: SSH certificate containing current PoP access token
        opt Public-key probe
            C->>H: Offer the certificate
            H-->>C: PK_OK if the certificate is acceptable
        end
        C->>A: Request signature over session ID and login request
        A->>T: Sign with the same TPM key
        T-->>A: SSH signature
        A-->>C: SSH signature
        C->>H: Send certificate and signed login request
        H->>H: Check token audience, expiry, SSH scope, and account policy
        H->>H: Match token thumbprint to certificate key and verify SSH signature
        H-->>C: Accept or reject login
    end
```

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

## Trying it: the `shoosh` sign-in tool

The first piece is a command-line tool that runs steps 2 and 3 against Microsoft Entra ID. It uses a software key for now. The key is used only through Go's `crypto.Signer` interface, so a TPM-backed signer can replace it without changing anything else.

```
go build ./cmd/shoosh
```

**Entra app registrations.** You need two:

1. **The API.** In its *Expose an API* page, set an Application ID URI (for example `api://shoosh-ssh`) and add a scope named `ssh.login`.
2. **The client.** Add a *Mobile and desktop applications* platform with the redirect URI `http://localhost/login-callback`. Entra ignores the port of a `localhost` redirect URI, so this covers every port shoosh tries. Set *Allow public client flows* to **Yes**. Under *API permissions*, add the API's `ssh.login` scope.

**Step 1: sign in.** This opens the browser, then saves the refresh token and the key under your user config directory:

```
shoosh login --tenant <directory-tenant-id> --client-id <client-app-id>
```

**Step 2: get a PoP access token for the API.** The token is printed on stdout:

```
shoosh token --api-scope api://shoosh-ssh/ssh.login
```

You can do both in one go with `shoosh login ... --api-scope api://shoosh-ssh/ssh.login`. `shoosh status` shows who is signed in and the key's thumbprint.

**Proof-of-possession schemes.** `--scheme dpop` (the default) uses standard DPoP (RFC 9449). `--scheme shr` uses Entra's older signed-HTTP-request PoP (`token_type=pop`, `req_cnf`), the scheme MSAL uses. shoosh checks that each API token comes back with the expected `token_type`, and with a `cnf` claim naming the key. If Entra issues a plain bearer token instead, shoosh refuses it and says why. `--allow-unbound` prints the token anyway, which helps when diagnosing app setup.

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
