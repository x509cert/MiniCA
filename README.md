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

## Build

```
dotnet build -c Release
# or run directly:
dotnet run -- -Root -Subject "CN=Test Root CA" -Out root.pfx
```

## Modes

| Flag       | Creates                                   | Needs `-Issuer` |
|------------|-------------------------------------------|-----------------|
| `-Root`    | self-signed Root CA                       | no              |
| `-Subord`  | Subordinate (issuing) CA                  | yes             |
| `-Leaf`    | end-entity certificate                    | yes             |
| `-Dump`    | print a `.cer` / `.pfx`                    | no              |

Run `minica -Help` for the full option list.

## Interactive certificate workshop

Start the Spectre.Console text interface in a terminal:

```powershell
dotnet run -- -Interactive
# or, after building:
.\bin\Release\net10.0\minica.exe -Interactive
```

Use the arrow keys and Enter to choose an action:

```text
MiniCA - Certificate Workshop

> Create a root CA
  Create an issuing CA
  Issue a leaf certificate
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

In advanced extensions, choose EKUs from a checkbox list first. MiniCA then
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

The chain wizard creates a root, an issuing CA, and a localhost or named TLS leaf
in an existing output directory. It uses one algorithm profile and one passphrase
for all three PFX files, and shows the resulting hierarchy. ML-DSA is the
recommended, first-selected algorithm when supported; an individual ML-DSA
subject also requires an ML-DSA issuer. Otherwise, ECDSA is selected first.
Scripted CLI key defaults are unchanged.

The inspector groups identity, dates, keys, fingerprints, and extensions into
readable tables. Its validity indicator checks dates only, not certificate trust
or revocation. The workshop does not install certificates or change trust stores.

Type `/back` at any text prompt, or choose **Cancel wizard** from a submenu,
to cancel the current wizard. Ctrl+C exits. Interactive mode requires a terminal
with non-redirected input and output. Existing CLI commands and no-argument
behavior are unchanged.

## Tests

```powershell
dotnet test .\minica.sln
```

## Example: build a chain

```
# 1. ML-DSA-65 root
minica -Root -Subject "CN=PQ Root CA" -KeyType ML-DSA -MLDsaLevel 65 -Out root.pfx

# 2. ECDSA P-384 issuing CA signed by the root
minica -Subord -Issuer root.pfx -Subject "CN=PQ Issuing CA" \
       -KeyType ECC -Curve nistP384 -PathLength 0 -Out sub.pfx

# 3. RSA leaf signed by the issuing CA, with SAN + CDP
minica -Leaf -Issuer sub.pfx -Subject "CN=test.local" \
       -KeyType RSA -KeySize 3072 \
       -Dns test.local,www.test.local \
       -Cdp http://crl.test.local/sub.crl \
       -Out leaf.pfx

# 4. inspect
minica -Dump leaf.pfx
```

Each create writes both the `.pfx` (private key, AES-256 PKCS#12) and a sibling
`.cer` (public certificate). Install the root's `.cer` in your trust store to
validate the chain.

## Notes

- Key usage and EKU default sensibly per role (CA → `keyCertSign,crlSign`;
  leaf → `digitalSignature` plus `keyEncipherment` for RSA, EKU
  `serverAuth,clientAuth`). Override with `-KeyUsage` / `-Eku`.
- For a leaf with no explicit `-Dns`/`-Ip`, a hostname-looking CN is mirrored
  into the SAN, since modern TLS ignores CN.
- The CDP is a single `fullName` URI, DER-encoded directly; as you noted it
  typically won't be exercised in a test setup (no CRL is published).
- Validity defaults: root ~10y, subordinate ~5y, leaf 397 days. Override with
  `-NotBefore` / `-NotAfter` / `-Days`.
- PKCS#12 export uses PBES2 (AES-256-CBC, PBKDF2-SHA256, 600k iterations).
