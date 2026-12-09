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

| Flag       | Creates                                   | Needs `-Issuer` |
|------------|-------------------------------------------|-----------------|
| `-Root`    | self-signed Root CA                       | no              |
| `-Subord`  | Subordinate (issuing) CA                  | yes             |
| `-Leaf`    | end-entity certificate                    | yes             |
| `-Dump`    | print a `.cer` / `.pfx`                    | no              |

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
  Exit
```

The creation wizard has localhost HTTPS, TLS server, TLS client, and custom leaf
presets. It guides you through subjects, keys, validity, and SANs, with optional
advanced key usage, EKU, path length, and CRL distribution settings. Review the
certificate and a password-free PowerShell command before creating it. Existing
output files require a separate replacement confirmation. Passphrases are masked
and confirmed.

File pickers show each file's creation timestamp in UTC, including encrypted
signing PFX files. This is the filesystem creation date, not the certificate's
`NotBefore` validity date.

The subject prompt starts with an editable `CN=` prefix: type the common name
after it, or edit the input to supply a full distinguished name.
An intermediate's CN must differ from its issuing CA's CN, ignoring case and
surrounding whitespace. The wizard prompts again if they match; the CLI rejects it.

Intermediate creation always offers an EKU checkbox list; leaf creation offers
it in advanced extensions. MiniCA then
preselects matching key usages in a second checklist. Use Space to toggle items
and Enter to accept. Signing purposes default to `digitalSignature`; RSA TLS
server and email-protection purposes also get `keyEncipherment`. CA certificates
keep `keyCertSign,crlSign`. TLS client presets use signing-only defaults.

The wizard checks the selected roles, algorithms, KUs, and EKUs together before
continuing. Conflicts must be corrected; unusual or custom profiles require
confirmation. Custom EKU OIDs remain available. Clearing all EKU checkboxes
explicitly omits the EKU extension rather than restoring leaf defaults.

Root creation offers a separate EKU/KU opt-in before advanced settings. The
default is a general-purpose root: `keyCertSign,crlSign`, with no EKU restriction.
Opt in to adjust the checklists; root EKUs restrict descendant purposes and
require confirmation. **Continue** accepts the checked usages without cancelling
creation. **Cancel wizard** remains a separate action.

Intermediate EKUs support multiple selections: TLS server, TLS client, code
signing, email/S/MIME, time stamping, OCSP signing, Any Extended Key Usage, and
custom OIDs. CA key usage stays `keyCertSign,crlSign`.

The wizard and CLI require a currently valid signing CA with a private key.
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
`.intermediate`, or `.leaf`, then the extension. For example, `CN=My Test CA`
produces `Certs\MyTestCA.root.pfx` and `Certs\MyTestCA.root.cer` for a root CA.
Any leading `CN-` is removed from the filename only; the certificate CN is unchanged.
Invalid filename characters are replaced with `_`. A nonempty CN is required
unless an explicit output path is supplied.
Explicit output paths must end in `.pfx` or `.p12`; the sibling `.cer` is reserved
for the public certificate. Neither output may overwrite the issuer. The file picker includes certificates
and PEM/PFX files in `Certs` as well as the current directory.

The chain wizard creates a root, an issuing CA, and a localhost or named TLS leaf
in `Certs` by default, or another existing output directory. It uses one algorithm profile and one passphrase
for all three PFX files, and shows the resulting hierarchy. ML-DSA is the
recommended, first-selected algorithm when supported; an individual ML-DSA
subject also requires an ML-DSA issuer. Otherwise, ECDSA is selected first.
Scripted CLI key defaults are unchanged.

The inspector aligns identity, dates, keys, fingerprints, and extensions in one
box. Public-key types include the encoded key value's size in bytes, excluding
the certificate/PFX wrapper. Its validity indicator checks dates only, not
certificate trust or revocation.

### Optional Windows certificate-store installation

After creation on Windows, CertToolbox offers to install the certificate.
Choose **No** (the default) to keep files only. Interactive CLI creation offers
the same choice; redirected input/output never prompts for installation.
The complete-chain wizard offers installation separately for each certificate.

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

Replace the input with `/back` at any text prompt, or choose **Cancel wizard** from a submenu,
to cancel the current wizard. Ctrl+C exits. Interactive mode requires a terminal
with non-redirected input and output. Existing CLI syntax and no-argument
behavior are unchanged.

## Tests

```powershell
dotnet test .\minica.sln
```

## Example: build a chain

```
# 1. ML-DSA-65 root
minica -Root -Subject "CN=PQ Root CA" -KeyType ML-DSA -MLDsaLevel 65

# 2. ECDSA P-384 issuing CA signed by the root
minica -Subord -Issuer Certs\PQRootCA.root.pfx -Subject "CN=PQ Issuing CA" \
       -KeyType ECC -Curve nistP384 -PathLength 0

# 3. RSA leaf signed by the issuing CA, with SAN + CDP
minica -Leaf -Issuer Certs\PQIssuingCA.intermediate.pfx -Subject "CN=test.local" \
       -KeyType RSA -KeySize 3072 \
       -Dns test.local,www.test.local \
       -Cdp http://crl.test.local/sub.crl

# 4. inspect
minica -Dump Certs\test.local.leaf.pfx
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
