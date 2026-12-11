# minica

A small X.509 certificate authority for testing: issue Root / Subordinate / Leaf
certificates with RSA, ECDSA, or ML-DSA keys, and dump certificate contents.
Private keys are written to passphrase-protected PKCS#12 (`.pfx`) files.

## Requirements

- **.NET 10 SDK** (`net10.0`).
- **ML-DSA** (post-quantum, FIPS 204) additionally needs a platform provider that implements it:
  a recent Windows build with CNG ML-DSA support, or OpenSSL 3.5+ on Linux.
  RSA and ECDSA work everywhere .NET 10 runs. The tool checks `MLDsa.IsSupported`
  and gives a clear error if the provider is missing.
- MiniCA flags **P-256 (`nistP256`) as deprecated**, but still allows it.
  The ECDSA default remains `nistP384`.

## Build

```
dotnet build -c Release
# or run directly:
dotnet run -- -Root -Subject "CN=Test Root CA"
```

## Modes

| Flag       | Action                                    | Needs `-Issuer` |
|------------|-------------------------------------------|-----------------|
| `-Root`    | create a self-signed Root CA              | no              |
| `-Subord`  | create a Subordinate (issuing) CA         | yes             |
| `-Leaf`    | create an end-entity certificate          | yes             |
| `-Dump`    | print a `.cer` / `.pfx`                   | no              |
| `-Tree`    | visualize certificate relationships in a folder (`-Graph` alias, optional `-Recursive`, `-Password`) | no |
| `-Sign`    | Authenticode-sign a file, including `.ps1` (Windows only; requires `-Certificate`) | no |

Run `minica -Help` for the full option list.

## Interactive CertToolbox

Start the Spectre.Console text interface in a terminal:

```powershell
dotnet run -- -Interactive
# or, after building:
.\bin\Release\net10.0\minica.exe -Interactive
```

Use the arrow keys and Enter to choose an action:

```text
--------------------------------------------------------------------------------
 __  __ _       _  ____    _
|  \/  (_)_ __ (_)/ ___|  / \
| |\/| | | '_ \| | |     / _ \
|_|  |_|_|_| |_|_|\____|/_/ \_\
--------------------------------------------------------------------------------
Certificate testing toolbox. For testing and educational purposes only. DO NOT use in production

> Create a root CA
  Create an issuing CA
  Create a leaf certificate
  Build a complete test chain
  Inspect a certificate
  Visualize certificate relationships
  Start an HTTPS test server
  Clean up certificates and keys
  Sign a file with Authenticode
  Exit
```

Leaf creation has localhost HTTPS, TLS server, TLS client, code signing,
and custom leaf presets. The code signing preset sets `codeSigning` EKU and
`digitalSignature`-only key usage, skips TLS DNS/IP SAN prompts, and only asks
for publisher subject, key algorithm, lifetime, optional CRL distribution point,
and output path. Other leaf presets guide you through subjects, keys, validity,
and SANs, with optional advanced key usage, EKU, path length, and CRL
distribution settings. Review the
certificate and a password-free PowerShell command before creating it. Existing
output files require a separate replacement confirmation. Passphrases are masked
and confirmed.

File pickers show each file's creation timestamp in UTC, including encrypted
signing PFX files. This is the filesystem creation date, not the certificate's
`NotBefore` validity date.
Certificate entries also list their EKUs (for example, `serverAuth, clientAuth`
or `codeSigning`), or `not present` when the extension is absent. Encrypted PFX
entries use the sibling `.cer` when available and explicitly label that source;
this is a preview, not verification that the sibling matches the PFX.
Unreadable metadata is marked `EKU: unavailable` with the reason, without
prompting for passphrases or preventing file selection.

The subject prompt starts with an editable `CN=` prefix: type the common name
after it, or edit the input to supply a full distinguished name.
An intermediate's CN must differ from its issuing CA's CN, ignoring case and
surrounding whitespace. Interactive mode prompts again if they match; the CLI rejects it.

Intermediate creation always offers an EKU checkbox list; leaf creation offers
it in advanced extensions. MiniCA then
preselects matching key usages in a second checklist. Use Space to toggle items
and Enter to accept. Signing purposes default to `digitalSignature`; RSA TLS
server and email-protection purposes also get `keyEncipherment`. CA certificates
keep `keyCertSign,crlSign`. TLS client presets use signing-only defaults.

CertToolbox checks the selected roles, algorithms, KUs, and EKUs together before
continuing. Conflicts must be corrected; unusual or custom profiles require
confirmation. Custom EKU OIDs remain available. Clearing all EKU checkboxes
explicitly omits the EKU extension rather than restoring leaf defaults.

Root creation offers a separate EKU/KU opt-in before advanced settings. The
default is a general-purpose root: `keyCertSign,crlSign`, with no EKU restriction.
Opt in to adjust the checklists; root EKUs restrict descendant purposes and
require confirmation. **Continue** accepts the checked usages without going
back. **Back** (or pressing `Esc`) returns to the previous menu.

Intermediate EKUs support multiple selections: TLS server, TLS client, code
signing, email/S/MIME, time stamping, OCSP signing, Any Extended Key Usage, and
custom OIDs. CA key usage stays `keyCertSign,crlSign`.

CertToolbox and the CLI require a currently valid signing CA with a private key.
If its key usage extension is present, it must allow certificate signing. A CA
with a path length of zero can issue leaves but not intermediates.
Both modes reject requested child EKUs outside the selected issuer's
declared EKUs. Under a restricted issuer, both leaves and further intermediates
must carry an explicit permitted subset: omitted EKUs or Any Extended Key Usage
are rejected. An issuer with no EKU extension or with Any Extended Key Usage
adds no such restriction. This is MiniCA's issuance policy, not a cryptographic
restriction on the private key. The check uses the supplied issuer certificate,
not its ancestor chain; applications must still validate the complete chain and
the requested purpose.

Certificate creation defaults to the `Certs` folder, created when needed.
Filenames use the subject CN with whitespace removed, followed by `.root`,
`.intermediate`, or `.leaf`, then the public-key algorithm and size, then the
extension. For example, an ECDSA P-384 root with `CN=My Test CA` produces
`Certs\MyTestCA.root.ecdsa384.pfx` and `Certs\MyTestCA.root.ecdsa384.cer`.
RSA tags include the modulus size in bits (such as `rsa3072`); ECDSA tags use
the curve size in bits (`ecdsa256`, `ecdsa384`, `ecdsa521`). ML-DSA tags use
the parameter set (`mldsa44`, `mldsa65`, `mldsa87`), not a bit size.
Tags describe the subject's public key, not the issuer's signing key.
Any leading `CN-` is removed from the filename only; the certificate CN is unchanged.
Invalid filename characters are replaced with `_`. A nonempty CN is required
unless an explicit output path is supplied.
Explicit output paths must end in `.pfx` or `.p12`; the sibling `.cer` is reserved
for the public certificate. Neither output may overwrite the issuer. The file picker includes certificates
and PEM/PFX files in `Certs` as well as the current directory.

**Build a complete test chain** creates a root, an issuing CA, and a localhost or named TLS leaf
in `Certs` by default, or another existing output directory. It uses one key
algorithm and one passphrase for all three PFX files. When ML-DSA is selected,
the default subject keys are **ML-DSA-87 for roots, ML-DSA-65 for intermediates,
and ML-DSA-44 for leaves**. The same defaults apply to individual certificates
and the CLI. Use `-MLDsaLevel` to override a certificate's level, or select a
single level for all three during chain creation. Each child is signed with its
issuer's key, not its own.

Before review, chain creation asks whether to customize certificate usage.
The default is two unrestricted signing CAs and a TLS server leaf. Choose **Yes**
to select EKUs and KUs for each certificate. A restricted CA only permits a
subset of its EKUs in the next certificate; CertToolbox checks this before writing files.

ML-DSA is selected first in interactive mode when supported on the platform;
RSA, ECDSA, and ML-DSA issuers can sign any supported subject key type.
Otherwise, ECDSA is selected first.
The scripted CLI still defaults to ECC unless `-KeyType` is specified.

The inspector aligns identity, dates, OS trust status (green `✓` if trusted,
red `✗` if not; revocation is not checked), keys, fingerprints, and extensions
in one box. Public-key types include the encoded key value's size in bytes,
excluding the certificate/PFX wrapper. On Windows, `.cer`/`.crt` paths render as
clickable terminal links and CertToolbox offers to open the inspected
certificate in the native Windows Certificate Viewer.
The normal inspector and both detailed and compact relationship trees show each
certificate's full SHA-256 fingerprint.

### Authenticode signing

On Windows, choose **Sign a file with Authenticode** in the toolbox, or use:

```powershell
minica -Sign -In .\script.ps1 -Certificate .\Certs\Publisher.leaf.rsa3072.pfx
# A positional input is also accepted:
minica -Sign .\application.exe -Certificate .\Certs\Publisher.leaf.rsa3072.pfx
# Override timestamp server or disable timestamping:
minica -Sign -In .\script.ps1 -Certificate .\Certs\Publisher.leaf.rsa3072.pfx -Timestamp https://timestamp.sectigo.com
minica -Sign -In .\script.ps1 -Certificate .\Certs\Publisher.leaf.rsa3072.pfx -Timestamp none
```

The interactive signing picker lists supported files in the current folder.
Select a file, browse a **[Folder]** entry, choose **Up one folder**, or use
**Enter a path...** with either a file or a folder path. Empty folders are
identified explicitly; folder browsing does not change the process's working directory.

The PFX passphrase is prompted once and masked; `-Password` is available for
scripted use. The certificate must be a currently valid **RSA or ML-DSA leaf**
with a private key and an explicit **Code Signing** EKU. If key usage is present,
it must allow `digitalSignature`. Create one using the **Code signing** leaf
preset with RSA or ML-DSA, or the CLI:

```powershell
minica -Leaf -Issuer .\Certs\Root.root.rsa3072.pfx -Subject "CN=Publisher" -KeyType RSA -Eku codeSigning -KeyUsage digitalSignature -Out .\Certs\Publisher.leaf.rsa3072.pfx
```

Signing uses SHA-256 for the file digest and replaces existing signatures in the selected file.
By default, MiniCA requests a timestamp from `http://timestamp.digicert.com`.
Use `-Timestamp <url>` to override, or `-Timestamp none` to disable timestamping.
Supported formats depend on registered Windows Authenticode SIP providers;
these normally include PowerShell scripts (`.ps1`, `.psm1`, `.psd1`), PE files
(`.exe`, `.dll`), and Windows Installer packages (`.msi`). Arbitrary file formats
cannot be signed without a suitable provider. ECDSA signing certificates are not
supported by this option.

The file is signed on a temporary copy in the same directory and replaced only
after signing succeeds; signing failures leave the original unchanged. The PFX
chain is available to the signer, and chain certificates other than the root
are embedded when Windows can build the chain. No certificates are installed
in Windows stores, and trust is not changed.
A signature is not proof of trust: verification still requires a trusted,
valid code-signing chain. Without a trusted timestamp, the signature cannot
establish that signing occurred during the certificate's validity period.
Inspect the result without executing a script:

```powershell
Get-AuthenticodeSignature -LiteralPath .\script.ps1 | Format-List
```

### HTTPS test server

Choose **Start an HTTPS test server**, select a leaf `.pfx`/`.p12`, and enter
its passphrase and a port (default **8443**; **0** picks an available port).
The certificate must be currently valid, include its private
key, and explicitly allow **Server Authentication**
(`serverAuth`). If key usage is present, it must allow digital signatures.
Directly below the certificate subject, the running-server box shows OS
root-store chain trust (including failure reasons), Key Usage, and all EKUs.
The box also includes a compact root-to-leaf outline of the OS-resolved chain.
Each certificate shows its CN, public-key type/size, trust status, SHA-256
fingerprint, KU, and EKU. An unresolved issuer is explicitly marked if the
local OS cannot construct the complete chain.
The trust check does not check revocation and does not change any stores;
OpenSSL and other clients may use a different trust store.

On Windows, after choosing a PFX, select either the PFX instance (the default)
or its exact matching certificate from a Windows store. Choose CurrentUser or
LocalMachine, then My (Personal), WebHosting, or a custom store name. Matching
uses the complete certificate, never just the CN, and requires a private-key
association; a failed store selection does not silently fall back to the PFX.
The selected instance is kept alive until the server stops. The running-server
box shows the actual source, SHA-1 thumbprint (for Windows store lookup), and
CNG provider, key name, `IsEphemeral`, and user/machine scope where available.
This enables PFX-versus-store diagnostics without automatically persisting keys
or changing trusted roots; it does not add missing TLS-provider support.

The server uses ASP.NET Core Kestrel, binds only to IPv4 loopback, and serves a
basic HTTPS test page without exposing local files. Open the displayed
`https://127.0.0.1:8443/` or `https://localhost:8443/` URL. Use a certificate
with matching IP/DNS SANs, such as the **Localhost HTTPS** preset. Clients
still need to trust the issuer chain; the server does not install certificates
or bypass validation. **ML-DSA certificates are allowed and require TLS 1.3**,
with an ML-DSA-capable OS/TLS provider and client. `MLDsa.IsSupported` only
checks cryptographic API support, not TLS interoperability. RSA and ECDSA
certificates retain the default TLS protocol settings.
The running-server box includes an `openssl s_client` command using the actual
listening port, for example:

```powershell
openssl s_client -connect 127.0.0.1:8443 -servername localhost -showcerts
```

For ML-DSA it adds `-tls1_3`; use an ML-DSA-capable OpenSSL build (3.5+).
Adjust `-servername` for a different hostname. This is a handshake diagnostic:
`s_client` continues after certificate verification errors, so connecting does
not by itself demonstrate certificate trust.

Connections are logged live as single lines with local timestamps (`HH:mm:ss.fff`),
captured when each event occurs: successful TLS handshakes appear
in green with the client IP/port, TLS version, and cipher suite; Kestrel failures,
including TLS-provider errors, appear in red. Long lines are shortened to fit
the terminal. Accepting a certificate does not guarantee client compatibility.
After a failure on Windows, press **S** to display System log events whose
source is **Schannel**, within two seconds either side of the captured failure
timestamp. The server stays running. Event timestamps, millisecond offsets,
event/record IDs, process IDs, levels, and messages are shown. This is time
correlation, not proof that an event belongs to this connection; exact timestamp
equality would miss independently timestamped events. **S** can retry the same
failure if event-log delivery is delayed. No matches and event-log access errors
are reported explicitly; Schannel logging settings are not changed.
Trusted certificates also show exact matches in accessible CurrentUser and
LocalMachine Windows certificate stores, including whether each stored copy has
a private-key association. These are logical store paths; user stores can inherit
machine entries. A trusted chain does not mean the leaf itself is installed:
file-only certificates are reported as having no matching store entry.
Press **Enter** to stop and return to the menu, or **Esc** to stop and choose
another certificate. The .NET 10 SDK includes the required ASP.NET Core runtime;
framework-dependent deployments also need that runtime installed.

### Certificate cleanup

Choose **Clean up certificates and keys**, then enter a folder. The preview
lists recognized top-level certificate/private-key files, exact matching
CurrentUser/LocalMachine Windows store entries, and their associated named
private-key containers. Subfolders, links, unknown files, and unrelated store
certificates/keys are left alone. Nothing is matched by CN or filename alone.

**Review each certificate/file** lets you independently select its PFX, CER,
other recognized files, store entries, and keys. Shared file/key targets are
offered only once. **Delete all listed matches** selects everything in the
preview without per-certificate prompts. Both modes require a final confirmation
(default No); cancelling makes no changes.

Enter PFX passphrases to identify their certificates and store matches.
Uninspected PFX and standalone PEM private-key files are explicitly marked
file-only targets; deleting them does not imply their store entries were found.
Shared keys remain while any retained certificate references them. Key deletion
requires a complete store inventory. Files changed since preview are not deleted,
and affected files are retained if store/key cleanup fails. Access errors are
reported rather than silently ignored; LocalMachine changes may require elevation.
Cleanup removes named key containers, not just certificate-store entries.

### Certificate relationship tree (`-Tree`)

Point `-Tree` (or `-Graph`, or **Visualize certificate relationships** in
CertToolbox) at a folder to render an issuer-to-subject CUI tree of all
certificates it contains:

```powershell
minica -Tree Certs
minica -Tree Certs -Detailed
minica -Tree -Dir .\archive -Recursive -Detailed -Password "secret"
```

Relationships are resolved using Authority/Subject Key Identifiers (AKI/SKI),
canonical issuer/subject DNs, and cryptographic signature checks, and each
certificate is checked against the OS trust store (marked with a green `✓` if
trusted or red `✗` if not; revocation is not checked). Duplicate
files (such as sibling `.cer` and `.pfx` pairs) are merged per certificate,
certificates whose issuer is not in the folder are grouped under a
**MISSING ISSUER** node while preserving their own subtrees, and anomalies such
as invalid signatures, expired certificates, non-CA issuers, `pathLen=0`
violations, or leaves outliving their issuer are flagged inline. Pass
`-Detailed` (or `-Verbose` / `-v`, or accept the default **Yes** at the
detailed-info prompt in CertToolbox) to expand each certificate onto one
labeled line per field with explanations for key type, validity window, trust
status, signature verification, CA constraints, key usages, EKUs, SANs, and key
identifiers (SKI/AKI). In interactive mode, CertToolbox prompts for a PFX
passphrase only when encrypted `.pfx`/`.p12` files have no sibling public
certificate (leave blank to skip them, or enter additional passphrases if files
use different passphrases).
On Windows, `.cer`/`.crt` filenames in the tree render as clickable terminal
links and CertToolbox offers to open any certificate in the native Windows
Certificate Viewer.

### Optional Windows certificate-store installation

After creation on Windows, CertToolbox offers to install the certificate.
Choose **No** (the default) to keep files only. Interactive CLI creation offers
the same choice; redirected input/output never prompts for installation.
Complete-chain creation offers installation separately for each certificate.

Choose **Current User** (recommended) or **Local Machine** (may require
administrator rights), then a store. Suggested stores are **Trusted Root
Certification Authorities** for roots, **Intermediate Certification Authorities**
for intermediates, and **Personal** for leaves. **Trusted People**,
**Trusted Publishers**, and **Web Hosting** are also available.

Trust stores receive only the public CER certificate. Personal and Web Hosting
let you choose the certificate plus its PFX private key, or the public certificate
alone. Imported private keys persist in the selected user or machine scope.
Installing a root in Trusted Root makes it trusted in that scope. Installation
errors are reported separately and do not remove the saved CER/PFX files.

Press `Esc` (or choose **Back** in a submenu, or type `/back` at a text prompt)
to exit the current menu and return to the previous menu. Pressing `Esc` at the
main menu closes CertToolbox. Ctrl+C exits. Interactive mode requires a terminal
with non-redirected input and output. Existing CLI syntax and no-argument
behavior are unchanged.

## Tests

```powershell
dotnet test .\minica.sln
```

## Example: build a chain

```
# 1. ML-DSA-87 root (the default level for a root)
minica -Root -Subject "CN=PQ Root CA" -KeyType ML-DSA

# 2. ECDSA P-384 issuing CA signed by the root
minica -Subord -Issuer Certs\PQRootCA.root.mldsa87.pfx -Subject "CN=PQ Issuing CA" \
       -KeyType ECC -Curve nistP384 -PathLength 0

# 3. RSA leaf signed by the issuing CA, with SAN + CDP
minica -Leaf -Issuer Certs\PQIssuingCA.intermediate.ecdsa384.pfx -Subject "CN=test.local" \
       -KeyType RSA -KeySize 3072 \
       -Dns test.local,www.test.local \
       -Cdp http://crl.test.local/sub.crl

# 4. inspect
minica -Dump Certs\test.local.leaf.rsa3072.pfx
```

Each create writes both the `.pfx` (private key, AES-256 PKCS#12) and a sibling
`.cer` (public certificate). Install the root's `.cer` in your trust store to
validate the chain.

## Notes

- Key usage and EKU default sensibly per role (CA → `keyCertSign,crlSign`;
  leaf → `digitalSignature` plus `keyEncipherment` for RSA, EKU
  `serverAuth,clientAuth`). Override with `-KeyUsage` / `-Eku`.
- DNS SANs reject IP literals; put those in `-Ip` instead. For a leaf with no
  explicit DNS names, a hostname-looking CN (including `localhost`, but not an
  IP address) is mirrored into the DNS SAN even when IP SANs are provided.
  Modern TLS hostname matching uses SAN, not CN. The Localhost HTTPS preset
  requires `DNS: localhost` and defaults to `IP: 127.0.0.1` and `IP: ::1`.
- The optional CRL distribution point contains one URI. MiniCA does not publish a CRL.
- Validity defaults: root 2 years (730 days), subordinate 1 year (365 days),
  leaf 90 days. Override with
  `-NotBefore` / `-NotAfter` / `-Days`.
- PKCS#12 export uses PBES2 (AES-256-CBC, PBKDF2-SHA256, 600k iterations).
