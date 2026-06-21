# minica

A small X.509 certificate authority for testing: issue Root / Subordinate / Leaf
certificates with RSA, ECDSA, or ML-DSA keys, and dump certificate contents.
Private keys are written to passphrase-protected PKCS#12 (`.pfx`) files.

## Requirements

- **.NET 10 SDK** (`net10.0`).
- **ML-DSA** (FIPS 204) additionally needs a platform provider that implements it:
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
