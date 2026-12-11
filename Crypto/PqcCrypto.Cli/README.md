# pqc: post-quantum certificate authority tool

`pqc` creates keys, certificate signing requests (CSRs) and X.509 certificates that use post-quantum algorithms only.
It can run a complete small PKI from the command line: a root CA, issuing CAs, and TLS server, client and encryption
certificates. It also checks every certificate against RFC 5280 before signing it.

| Family | Use | Names |
|---|---|---|
| SQIsign (isogenies) | signatures: CAs, CSRs, TLS | `SQIsign-I`, `SQIsign-III`, `SQIsign-V` |
| QR-UOV (multivariate) | signatures: CAs, CSRs, TLS | `QR-UOV-I`, `QR-UOV-III`, `QR-UOV-V` |
| ML-KEM (FIPS 203) | key encapsulation (encryption certificates) | `ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024` |

A chain can mix the families. For example, a QR-UOV root can sign a SQIsign issuing CA, which in turn issues QR-UOV
server certificates and ML-KEM encryption certificates.

> [!IMPORTANT]
> The SQIsign and QR-UOV object identifiers are on a private arc (`1.3.6.1.4.1.66221.11–13` and `.21–23`). OpenSSL,
> browsers and operating-system trust stores cannot verify these certificates. Use them with this repository's
> libraries: `PqcCrypto`, the PqcTls/PqcHttp stack and `pqsqi-curl`.

---

## Contents

- [Building](#building)
- [Quick start: a three-tier PKI](#quick-start-a-three-tier-pki)
- [Concepts](#concepts)
  - [Algorithms and sizes](#algorithms-and-sizes)
  - [Passwords and secrets](#passwords-and-secrets)
  - [Profiles and templates](#profiles-and-templates)
  - [How a certificate is assembled](#how-a-certificate-is-assembled)
  - [Output files](#output-files)
  - [Exit codes and output streams](#exit-codes-and-output-streams)
- [Command reference](#command-reference)
  - [`wizard`](#wizard)
  - [`keygen`](#keygen)
  - [`root`](#root)
  - [`csr`](#csr)
  - [`issue`](#issue)
  - [`show`](#show)
  - [`verify`](#verify)
  - [`profile list | new | check`](#profile-list--new--check)
  - [Options shared by `root`, `csr` and `issue`](#options-shared-by-root-csr-and-issue)
- [Profile file reference](#profile-file-reference)
- [Recipes](#recipes)
- [Troubleshooting](#troubleshooting)

---

## Building

Requirements:

- the .NET SDK that matches the repository's `global.json` (`net11.0`)
- CMake and a C compiler

The build compiles the native SQIsign and QR-UOV libraries and copies them next to the `pqc` executable.

```bash
# Build and run from the repository root
dotnet run --project Crypto/PqcCrypto.Cli -- --help

# Or publish a Release build (much faster native code than Debug) and put it on PATH
dotnet publish Crypto/PqcCrypto.Cli -c Release -o ~/.local/share/pqc
ln -s ~/.local/share/pqc/pqc ~/.local/bin/pqc
```

The published folder must keep `pqc` together with its `libpqcsqisign_*.so` and `libpqcqruov_*.so` files.

Every command has its own help:

```bash
pqc --help
pqc issue --help
pqc profile check --help
```

## Quick start: a three-tier PKI

This example builds a QR-UOV root, a SQIsign issuing CA, a QR-UOV TLS server certificate and an ML-KEM encryption
certificate, then verifies the chains. The passwords come from environment variables, so they never appear on the
command line.

```mermaid
flowchart LR
  R["Root CA<br/>QR-UOV-V<br/>root.pfx"] -->|issue --ca| S["Issuing CA<br/>SQIsign-III<br/>sub.pfx"]
  S -->|issue --csr| W["www.example.com<br/>QR-UOV-I"]
  S -->|issue --public-key| K["Alice (encryption)<br/>ML-KEM-768"]
```

```bash
export ROOT_PASSWORD='…' SUB_PASSWORD='…'

# 1. Root CA: a new key, self-signed, written as PKCS#12 plus a PEM copy of the certificate to distribute
pqc root -a QR-UOV-V -s "CN=Example Root CA, O=Example, C=US" \
    --pfx root.pfx --password env:ROOT_PASSWORD --cert root.pem

# 2. Issuing CA: its own key and CSR ...
pqc csr -a SQIsign-III -t intermediate-ca -s "CN=Example Issuing CA 1, O=Example, C=US" \
    -o sub.csr --key-out sub.key --key-password env:SUB_PASSWORD

#    ... signed by the root as a CA that can issue only end-entity certificates (path length 0)
pqc issue --ca-pfx root.pfx --ca-password env:ROOT_PASSWORD --csr sub.csr --ca --path-length 0 \
    --cert sub.pem --key sub.key --key-password env:SUB_PASSWORD --pfx sub.pfx --password env:SUB_PASSWORD

# 3. TLS server: the key and CSR are made where the server runs ...
pqc csr -a QR-UOV-I -s "CN=www.example.com" --dns www.example.com --server-auth \
    -o www.csr --key-out www.key

#    ... and the issuing CA signs it. fullchain = server certificate + issuing CA (what a TLS server sends)
pqc issue --ca-pfx sub.pfx --ca-password env:SUB_PASSWORD --csr www.csr -t tls-server \
    --cert www.pem --fullchain www-fullchain.pem

# 4. Encryption certificate: ML-KEM keys cannot sign a CSR, so the CA certifies the bare public key
pqc keygen -a ML-KEM-768 -o kem.key --public-out kem.pub
pqc issue --ca-pfx sub.pfx --ca-password env:SUB_PASSWORD --public-key kem.pub \
    -s "CN=Alice Example (encryption)" --cert kem.pem

# 5. Check the results
pqc verify --cert www-fullchain.pem --trust root.pem
pqc verify --cert kem.pem --trust root.pem --chain sub.pem
pqc show www.pem
```

The output of `verify`:

```text
╭───┬──────────────────────────────────────────┬─────────────┬────────╮
│ # │ Subject                                  │ Key         │ Status │
├───┼──────────────────────────────────────────┼─────────────┼────────┤
│ 0 │ CN=www.example.com                       │ QR-UOV-I    │ OK     │
│ 1 │ CN=Example Issuing CA 1, O=Example, C=US │ SQIsign-III │ OK     │
│ 2 │ CN=Example Root CA, O=Example, C=US      │ QR-UOV-V    │ OK     │
╰───┴──────────────────────────────────────────┴─────────────┴────────╯
Chain is valid.
```

If you would rather be prompted for each choice, run `pqc wizard`.

---

## Concepts

### Algorithms and sizes

| Algorithm | NIST level | Public key | Signature | Notes |
|---|---|---|---|---|
| `SQIsign-I` | 1 | 83 B | 200 B | smallest certificates |
| `SQIsign-III` | 3 | 129 B | 306 B | |
| `SQIsign-V` | 5 | 169 B | 406 B | the default for `root`, `csr` and every template |
| `QR-UOV-I` | 1 | 11,041 B | ≈ 541 B | much faster signing and verification than SQIsign |
| `QR-UOV-III` | 3 | 35,454 B | ≈ 821 B | |
| `QR-UOV-V` | 5 | ≈ 63,541 B | ≈ 1,039 B | a root certificate is about 88 KB as PEM |
| `ML-KEM-512` | 1 | 800 B | — | key encapsulation only; certify with `issue --public-key` |
| `ML-KEM-768` | 3 | 1,184 B | — | |
| `ML-KEM-1024` | 5 | 1,568 B | — | |

Choosing:

- **SQIsign** gives tiny keys and signatures, so certificates and TLS handshakes stay small. Signing is slower.
- **QR-UOV** signs and verifies quickly, but its public keys are large. It suits a leaf certificate that is
  presented often, or a root that is installed once.

Algorithm names are not case-sensitive. Dashes and underscores are optional, and `1`, `3` and `5` can replace
`I`, `III` and `V`. So `qruov3`, `QR_UOV_3`, `QRUOV-III` and `QR-UOV-III` are the same algorithm, and so are
`sqisign5` and `SQIsign-V`. There are also these shorthands:

| Input | Means |
|---|---|
| `1`, `3`, `5` (also `I`, `III`, `V`, `L1`, …) | SQIsign at that level |
| `SQIsign` | `SQIsign-V` |
| `QR-UOV`, `QRUOV` | `QR-UOV-V` |
| `512`, `768`, `1024` | ML-KEM at that size |
| `ML-KEM` | `ML-KEM-1024` |

`--level 1|3|5` on `root` and `csr` is the same as `--algorithm SQIsign-<level>`. For QR-UOV, use `--algorithm`.

### Passwords and secrets

Every option that takes `<SECRET>` accepts four forms:

| Form | Example | Notes |
|---|---|---|
| `env:NAME` | `--password env:ROOT_PASSWORD` | reads an environment variable; an error if it is not set |
| `file:PATH` | `--password file:/run/secrets/root` | reads the file; a trailing newline is removed |
| `pass:TEXT` | `--password pass:hunter2` | the literal text; `pass:` alone is an empty password |
| `TEXT` | `--password hunter2` | the same as `pass:TEXT` |

> [!WARNING]
> Other local users can see literal passwords in the process list. Prefer `env:` or `file:`.

Encrypted private keys are PKCS#8 `ENCRYPTED PRIVATE KEY` PEM files. PKCS#12 (`.pfx`) files hold a certificate, its
key and its chain under one password.

### Profiles and templates

A **profile** is a JSON file that describes a certificate: subject, key algorithm, validity and extensions. Comments
(`//` and `/* */`) and trailing commas are allowed. `root`, `csr` and `issue` each start from a profile:

1. `--profile file.json` loads your own file.
2. Otherwise `--template NAME` uses a built-in one.
3. Otherwise each command uses its default template:

   | Command | Default template |
   |---|---|
   | `root` | `root-ca` |
   | `csr` | `tls` |
   | `issue` | `tls` |
   | `issue --ca` | `intermediate-ca` |
   | `issue --public-key` | `kem` |

Command-line options are then applied on top, and they win. For example, `-s`, `--days` and `--dns` override or
extend the profile.

| Template | Purpose |
|---|---|
| `root-ca` | Self-signed root CA: SQIsign-V, 20 years, `keyCertSign` and `cRLSign`, unlimited path length |
| `intermediate-ca` | Issuing CA: 10 years, path length 0. Policy, name-constraint and revocation examples are commented out |
| `tls-server` | TLS server: 397 days, `serverAuth`. Copies the SANs from the CSR |
| `tls-client` | TLS client: 365 days, `clientAuth`. Copies email and UPN names from the CSR |
| `tls` | TLS server and client: both EKUs. Copies the SAN and EKU from the CSR |
| `ocsp-responder` | Delegated OCSP responder: 30 days, `OCSPSigning`, `ocspNoCheck` |
| `kem` | ML-KEM encryption certificate: `keyEncipherment` only |
| `everything` | A reference with every field and extension filled in with sample values. Copy from it; do not issue it |

```bash
pqc profile list                              # the table above
pqc profile new intermediate-ca -o sub.json   # write a template to edit
pqc profile check sub.json                    # what it produces, plus RFC 5280 findings
```

See the [profile file reference](#profile-file-reference) for every field.

### How a certificate is assembled

When `issue` signs a CSR:

- **Subject.** The subject comes from the CSR. `--subject` overrides it. A `"subject"` in the profile is used only
  with `--public-key`, where there is no CSR.
- **Extensions.** The profile decides the extensions. The CSR can add only what the profile's CSR policy allows
  (`csr.copyExtensions` in the profile, or `--copy-extensions`), and only extensions the profile does not set itself:

  | Policy | Taken from the CSR |
  |---|---|
  | `none` | nothing |
  | `san` | subjectAltName (the default for CA certificates) |
  | `san-eku` | subjectAltName and extendedKeyUsage (the default otherwise) |
  | `all` | every requested extension |

  A requested extension that is not granted is reported as a warning.
- **Validity.** `notBefore` is set five minutes in the past to allow for clock skew. `notAfter` is capped at the
  issuing CA's own `notAfter`, with a warning if that shortens it.
- **Serial number.** A random 128-bit value, unless the profile sets `serialNumber`.
- **Key identifiers.** The subject key identifier is a truncated SHA-384 of the public key (RFC 7093). The
  authority key identifier is copied from the issuer's.
- **Path length.** The issuer's `pathLenConstraint` is enforced. A CA with path length 0 cannot issue CA
  certificates.

**Conformance checking.** Before anything is signed, the planned certificate is linted against RFC 5280. Some
examples of what it catches:

- `keyCertSign` without `ca: true`
- an empty subject without a critical subjectAltName
- an ML-KEM certificate with any key usage other than `keyEncipherment`
- a `pathLength` on a non-CA certificate
- malformed name constraints

Errors stop the command. `--lenient` turns them into warnings and signs anyway. Warnings never stop the command.

**Self-check.** After signing, `root` and `issue` validate the new certificate the way a relying party would, using
the CA's own chain: signatures, validity, path length, name constraints and policies. If the check fails, nothing is
written and the command exits with code 1. For example, a CA restricted to `DNS:example.com` cannot produce a
certificate for `evil.test`:

```text
error: The issued certificate does not validate:
[0] CN=evil.test: The dNSName "evil.test" is not within the permitted subtrees (dNSName "example.com").
```

### Output files

- No command overwrites an existing file unless you pass `--force`.
- On Unix, private keys and PKCS#12 files are created with mode `0600`.
- A private key written without a password produces a warning. Give `--key-password` to encrypt it.
- `root` requires at least one output. Use `--pfx` with `--password`, or `--cert` with `--key-out`, or both. `--cert`
  on its own is refused because the new key would be lost.
- `issue` needs at least one of `--cert`, `--chain`, `--fullchain` or `--pfx`. `--pfx` also needs the subject's
  `--key`, which is checked against the certified public key.

| `issue` output | Contents |
|---|---|
| `--cert` | the issued certificate |
| `--chain` | the issuer's certificates, from the issuing CA up to the root |
| `--fullchain` | the issued certificate followed by its issuers: the file to give a TLS server |
| `--pfx` | the certificate, key and chain in one PKCS#12 file. It can be the next `--ca-pfx` |

### Exit codes and output streams

| Code | Meaning |
|---|---|
| `0` | success |
| `1` | a cryptographic, I/O or permission error, such as a wrong password, an unreadable file, a bad signature, or a new certificate that fails its self-check |
| `2` | `verify`: the chain is not valid. `profile check`: the profile has RFC 5280 errors |
| `64` | usage error: a bad or missing option, an unknown algorithm, a file that exists without `--force`, or an RFC 5280 error without `--lenient` |

Results go to **stdout**: the certificate or CSR summary, `show` output and `verify` tables. Progress, timings,
warnings and errors go to **stderr**. So `pqc show x.pem > x.txt` captures only the description.

---

## Command reference

`pqc <command> --help` shows the same information with examples.

### `wizard`

```text
pqc wizard [--profile <FILE>]
```

This command asks what you want to do, then walks through:

- the template
- the subject, key algorithm and validity
- every supported extension

It shows a summary with RFC 5280 findings, and you can keep editing until you are satisfied. Then it saves the
profile and, if you choose, runs `root`, `csr` or `issue` with it. It prompts for the CA and the output files too.

| Option | Description |
|---|---|
| `-p, --profile <FILE>` | Start from an existing profile instead of a template |

The wizard needs an interactive terminal. In scripts, use `profile new` with `root`, `csr` and `issue`.

### `keygen`

```text
pqc keygen -a <ALG> -o <FILE> [--public-out <FILE>] [--key-password <SECRET>] [--force]
```

This command generates a key pair and writes the private key as PKCS#8 PEM. Use it for ML-KEM keys, which are
certified with `issue --public-key`. Also use it for signature keys that you want to create before writing a CSR
(`csr --key`).

| Option | Description |
|---|---|
| `-a, --algorithm <ALG>` | **Required.** Any of the nine algorithms (see [names](#algorithms-and-sizes)) |
| `-o, --out <FILE>` | **Required.** Private key output (PKCS#8 PEM) |
| `--public-out <FILE>` | Also write the public key (SubjectPublicKeyInfo PEM), e.g. for `issue --public-key` |
| `--key-password <SECRET>` | Encrypt the private key |
| `--force` | Overwrite existing files |

```bash
pqc keygen -a ML-KEM-1024 -o kem.key --key-password env:KEM_PASSWORD --public-out kem.pub
pqc keygen -a qruov3 -o server.key
```

### `root`

```text
pqc root [profile options] [-a <ALG> | --level <1|3|5>]
         [--pfx <FILE> --password <SECRET>] [--cert <FILE> --key-out <FILE> [--key-password <SECRET>]]
```

This command generates a signature key and a self-signed root CA certificate. It starts from the `root-ca` template
by default.

| Option | Description |
|---|---|
| `-a, --algorithm <ALG>` | `SQIsign-I/III/V` or `QR-UOV-I/III/V`. Default: the profile's, otherwise `SQIsign-V` |
| `--level <1\|3\|5>` | Shorthand for `--algorithm SQIsign-<level>` |
| `--pfx <FILE>` | Write the certificate and key as PKCS#12. Needs `--password` |
| `--password <SECRET>` | Password for `--pfx` |
| `--cert <FILE>` | Write the certificate (PEM): the file to distribute as a trust anchor |
| `--key-out <FILE>` | Write the private key (PKCS#8 PEM) |
| `--key-password <SECRET>` | Encrypt `--key-out` |

It also takes the [profile options](#options-shared-by-root-csr-and-issue). A subject is required, from `-s` or the
profile.

```bash
pqc root -s "CN=Example Root CA, O=Example" --pfx root.pfx --password env:ROOT_PASSWORD --cert root.pem
pqc root -a QR-UOV-V -s "CN=Example Root CA" --days 3650 --cert root.pem --key-out root.key --key-password file:root.pass
pqc root --profile root.json --pfx root.pfx --password env:ROOT_PASSWORD
```

### `csr`

```text
pqc csr -o <FILE> [profile options] [-a <ALG> | --level <1|3|5>]
        (--key-out <FILE> [--key-password <SECRET>] | --key <FILE> [--key-in-password <SECRET>])
```

This command creates a PKCS#10 certificate signing request. The request is signed with a new key, or with an existing
key given by `--key`. The profile's extensions are included as *requested* extensions. The CA decides which it grants
(see [CSR policy](#how-a-certificate-is-assembled)). It starts from the `tls` template by default. Use
`-t intermediate-ca` for a CA's CSR.

| Option | Description |
|---|---|
| `-o, --out <FILE>` | **Required.** The CSR (PEM) |
| `-a, --algorithm <ALG>` | Key to generate: `SQIsign-I/III/V` or `QR-UOV-I/III/V` |
| `--level <1\|3\|5>` | Shorthand for `--algorithm SQIsign-<level>` |
| `--key-out <FILE>` | Write the new private key (required unless `--key` is given) |
| `--key-password <SECRET>` | Encrypt the new private key |
| `--key <FILE>` | Sign with this existing private key instead, e.g. to renew |
| `--key-in-password <SECRET>` | Password of the `--key` file |

It also takes the [profile options](#options-shared-by-root-csr-and-issue). A subject is required. Serial numbers and
unique identifiers in the profile are ignored, because the CA chooses them. ML-KEM keys cannot sign a CSR. For those,
use `keygen` followed by `issue --public-key`.

```bash
pqc csr -s CN=www.example.com --dns www.example.com --dns example.com --server-auth -o www.csr --key-out www.key
pqc csr -a QR-UOV-I -t tls-client -s "CN=Alice" --email alice@example.com -o alice.csr --key-out alice.key
pqc csr --key www.key -s CN=www.example.com --dns www.example.com -o renew.csr       # renew with the same key
```

### `issue`

```text
pqc issue (--ca-pfx <FILE> --ca-password <SECRET> | --ca-cert <FILE> --ca-key <FILE> [--ca-key-password <SECRET>] [--ca-chain <FILE>]...)
          (--csr <FILE> | --public-key <FILE> -s <DN>)
          [profile options] [--ca] [--copy-extensions <POLICY>]
          [--cert <FILE>] [--chain <FILE>] [--fullchain <FILE>] [--pfx <FILE> --password <SECRET> --key <FILE> [--key-password <SECRET>]]
```

This command signs a CSR with a CA, or certifies a bare public key. Before signing it checks that the CA certificate
is a CA (`basicConstraints ca: true`), holds a signature key, and allows another CA level below it when you pass
`--ca`.

**The issuing CA**

| Option | Description |
|---|---|
| `--ca-pfx <FILE>` | The CA as PKCS#12: certificate, key and chain. This is what `root --pfx` and `issue --pfx` write |
| `--ca-password <SECRET>` | Password of `--ca-pfx` |
| `--ca-cert <FILE>` | Alternatively, the CA certificate (PEM) ... |
| `--ca-key <FILE>` | ... and its private key (PKCS#8 PEM) |
| `--ca-key-password <SECRET>` | Password of an encrypted `--ca-key` |
| `--ca-chain <FILE>` | More CA certificates up to the root, used for `--chain`, `--fullchain` and `--pfx`. Repeatable |

**The subject**

| Option | Description |
|---|---|
| `--csr <FILE>` | The CSR to sign. Its signature is verified, and its subject is used unless `-s` is given |
| `--public-key <FILE>` | Certify a bare public key (SubjectPublicKeyInfo PEM) instead. Needs a subject. Meant for ML-KEM keys, which cannot sign a CSR. Possession of the private key must be established out of band |
| `--ca` | Issue a CA certificate: the default template becomes `intermediate-ca`, and `ca: true` and `keyCertSign` are forced |
| `--copy-extensions <POLICY>` | `none`, `san`, `san-eku` or `all`. Overrides the profile's `csr.copyExtensions` |

**Outputs**

| Option | Description |
|---|---|
| `--cert <FILE>` | The issued certificate (PEM) |
| `--chain <FILE>` | The issuer certificates (PEM) |
| `--fullchain <FILE>` | The certificate followed by its issuers (PEM) |
| `--pfx <FILE>` | Certificate, key and chain as PKCS#12. Needs `--password` and `--key` |
| `--password <SECRET>` | Password for `--pfx` |
| `--key <FILE>` | The subject's private key, for `--pfx`. It must match the certified public key |
| `--key-password <SECRET>` | Password of an encrypted `--key` |

It also takes the [profile options](#options-shared-by-root-csr-and-issue).

```bash
# A TLS server certificate, plus the full chain for the server
pqc issue --ca-pfx sub.pfx --ca-password env:SUB_PASSWORD --csr www.csr -t tls-server --fullchain www.pem

# A subordinate CA that may issue only end-entity certificates
pqc issue --ca-pfx root.pfx --ca-password env:ROOT_PASSWORD --csr sub.csr --ca --path-length 0 --cert sub.pem

# An ML-KEM encryption certificate, with the CA given as PEM files
pqc issue --ca-cert sub.pem --ca-key sub.key --ca-chain root.pem --public-key kem.pub \
    -s "CN=Alice (encryption)" --cert kem.pem

# Bundle the result with its key as PKCS#12, e.g. for a server that loads .pfx files
pqc issue --ca-pfx sub.pfx --ca-password env:SUB_PASSWORD --csr www.csr --key www.key \
    --pfx www.pfx --password env:WWW_PASSWORD
```

### `show`

```text
pqc show <FILE> [--password <SECRET>]
```

This command prints any file the tool reads or writes: a certificate, CSR, public key, private key (plain or
encrypted) or PKCS#12. It accepts PEM, including files with several blocks such as a full chain, and DER. For a CSR it
also checks the signature.

| Option | Description |
|---|---|
| `<FILE>` | The file to print |
| `--password <SECRET>` | Password for an encrypted key or PKCS#12 file. Without it, encrypted keys are listed as encrypted |

```bash
pqc show www-fullchain.pem
pqc show root.pfx --password env:ROOT_PASSWORD
```

### `verify`

```text
pqc verify --cert <FILE> --trust <FILE>... [--chain <FILE>]... [--at <TIME>]
           [--policy <OID>]... [--require-explicit-policy] [--inhibit-policy-mapping] [--inhibit-any-policy]
```

This command builds and validates a certification path as RFC 5280 §6 describes. It checks:

- signatures and validity periods
- basic constraints and path length
- key usage
- name constraints
- the certificate-policy processing

It prints one row per certificate and exits with code `2` if the chain is not valid.

| Option | Description |
|---|---|
| `--cert <FILE>` | **Required.** The certificate to verify (PEM, DER or PKCS#12). Further certificates in the same file are used as intermediates, so a full-chain PEM works on its own |
| `--password <SECRET>` | Password when `--cert` is PKCS#12 |
| `--trust <FILE>` | **Required.** Trusted root certificates (PEM). Repeatable |
| `--chain <FILE>` | Intermediate certificates (PEM). Repeatable |
| `--at <TIME>` | Validate at this time (ISO 8601, e.g. `2030-01-01T00:00:00Z`) instead of now |
| `--policy <OID>` | An acceptable policy (the user-initial-policy-set). Repeatable. Default: anyPolicy |
| `--require-explicit-policy` | The path must be valid for at least one acceptable policy |
| `--inhibit-policy-mapping` | Do not allow policyMappings in CA certificates |
| `--inhibit-any-policy` | Do not treat anyPolicy in a certificate as matching every policy |

```bash
pqc verify --cert www-fullchain.pem --trust root.pem
pqc verify --cert kem.pem --trust root.pem --chain sub.pem --at 2027-06-01T00:00:00Z
pqc verify --cert www.pem --trust root.pem --chain sub.pem --policy 1.3.6.1.4.1.99999.1.1 --require-explicit-policy
```

### `profile list | new | check`

```text
pqc profile list
pqc profile new <TEMPLATE> [-o <FILE>] [--force]
pqc profile check <FILE> [--template] [--self-signed] [-s <DN>]
```

| Command | Description |
|---|---|
| `profile list` | List the built-in templates |
| `profile new <TEMPLATE>` | Print a commented template, or write it with `-o <FILE>`. `--force` overwrites |
| `profile check <FILE>` | Show the certificate the profile produces as a tree, then its RFC 5280 findings. Exit code `2` if there are errors |

`profile check` options:

| Option | Description |
|---|---|
| `--template` | Treat `<FILE>` as a built-in template name |
| `--self-signed` | Check it as a self-signed (root) certificate |
| `-s, --subject <DN>` | Subject to assume when the profile has none |

```bash
pqc profile new intermediate-ca -o sub.json
pqc profile check sub.json -s "CN=Issuing CA 1"
pqc profile check --template root-ca --self-signed -s "CN=Test Root"
```

### Options shared by `root`, `csr` and `issue`

| Option | Description |
|---|---|
| `-p, --profile <FILE>` | Profile JSON to start from |
| `-t, --template <NAME>` | Built-in template to start from (not with `--profile`) |
| `-s, --subject <DN>` | Subject distinguished name, e.g. `"CN=Example, O=Org, C=US"`. Quote it in the shell |
| `--days <N>` | Validity in days |
| `--not-before <TIME>` / `--not-after <TIME>` | Explicit validity bounds (ISO 8601) |
| `--san <NAME>` | Add a subjectAltName. Repeatable. Forms: `DNS:`, `IP:`, `email:`, `URI:`, `dirName:`, `RID:`, `UPN:`, `otherName:<oid>;UTF8:<text>`, `otherName:<oid>;DER:<hex>` |
| `--dns`, `--ip`, `--email`, `--uri <VALUE>` | Shorthands for `--san DNS:…` and so on. Repeatable |
| `--key-usage <USAGES>` | Replace keyUsage, comma-separated: `digitalSignature`, `nonRepudiation`, `keyEncipherment`, `dataEncipherment`, `keyAgreement`, `keyCertSign`, `cRLSign`, `encipherOnly`, `decipherOnly` |
| `--eku <USAGES>` | Replace extendedKeyUsage with names or OIDs: `serverAuth`, `clientAuth`, `codeSigning`, `emailProtection`, `timeStamping`, `OCSPSigning`, `ipsecIKE`, `msSmartcardLogin`, `anyExtendedKeyUsage`, `1.2.3…` |
| `--server-auth`, `--client-auth` | Set extendedKeyUsage to `serverAuth` and/or `clientAuth`, replacing the profile's |
| `--path-length <N>` | basicConstraints `pathLenConstraint` (CA certificates only) |
| `--lenient` | Sign even if the result breaks RFC 5280 rules |
| `--force` | Overwrite existing output files |

---

## Profile file reference

Every field is optional unless noted. Each extension takes an optional `"critical": true|false`. If you leave it out,
the RFC 5280 default applies: basicConstraints and keyUsage are critical, and so is subjectAltName when the subject
is empty. `pqc profile new everything` prints a complete example.

```jsonc
{
  "description": "Shown by profile check and the wizard",
  "subject": "CN=Example Issuing CA 1, O=Example, C=US",
  "algorithm": "SQIsign-V",             // the key to generate (root, csr); ignored when a key is given
  "validity": { "days": 3650 },         // or "notBefore" / "notAfter" (ISO 8601)
  "serialNumber": "0123456789ABCDEF",   // hex; random 128-bit when absent (issue, root)
  "subjectUniqueId": "A1B2C3",          // hex; RFC 5280 says CAs must not generate these
  "issuerUniqueId": "issuer",           // hex, or "issuer" to copy the issuer's subjectUniqueID

  "extensions": {
    "basicConstraints": { "ca": true, "pathLength": 0 },
    "keyUsage": { "value": [ "keyCertSign", "cRLSign" ] },
    "extendedKeyUsage": { "value": [ "serverAuth", "1.3.6.1.4.1.99999.3.1" ] },
    "subjectAltName": { "value": [ "DNS:www.example.com", "IP:192.0.2.10", "email:a@example.com", "URI:https://example.com",
                                   "dirName:CN=Alt, O=Example", "RID:1.2.3.4", "UPN:alice@corp.example.com",
                                   "otherName:1.3.6.1.4.1.99999.9;UTF8:text" ] },
    "issuerAltName": { "value": [ "URI:https://pki.example.com/root" ] },
    "subjectKeyIdentifier": { "method": "sha384" },   // sha384 | sha256 | sha512 | sha1 | sha1-short | none, or "value": "hex"
    "authorityKeyIdentifier": { "keyIdentifier": true, "issuerAndSerial": false },
    "authorityInfoAccess": { "ocsp": [ "http://ocsp.example.com" ], "caIssuers": [ "http://pki.example.com/root.cer" ] },
    "crlDistributionPoints": { "value": [
      { "names": [ "URI:http://pki.example.com/root.crl" ] },
      { "names": [ "URI:http://pki.example.com/kc.crl" ], "reasons": [ "keyCompromise", "cACompromise" ] },
      { "names": [ "URI:http://crl.partner.example/x.crl" ], "crlIssuer": [ "dirName:CN=Partner CRL Issuer" ] }
    ] },
    "certificatePolicies": { "value": [
      { "oid": "1.3.6.1.4.1.99999.1.1", "cps": [ "https://pki.example.com/cps" ],
        "userNotice": [ { "text": "Reliance limited.", "organization": "Example", "numbers": [ 1 ] } ] }
    ] },
    "policyMappings": { "value": [ { "issuerDomainPolicy": "1.3.6.1.4.1.99999.1.1", "subjectDomainPolicy": "1.3.6.1.4.1.88888.7" } ] },
    "policyConstraints": { "requireExplicitPolicy": 0, "inhibitPolicyMapping": 1 },
    "inhibitAnyPolicy": { "skipCerts": 0 },
    "nameConstraints": { "permitted": [ "DNS:example.com", "email:example.com", "IP:10.0.0.0/8", "dirName:O=Example, C=US" ],
                         "excluded":  [ "DNS:legacy.example.com" ] },
    "ocspNoCheck": {},                                    // OCSP responder certificates only
    "privateKeyUsagePeriod": { "days": 365 },             // or notBefore / notAfter
    "subjectDirectoryAttributes": { "dateOfBirth": "1970-01-01", "placeOfBirth": "Springfield", "gender": "F",
                                    "countryOfCitizenship": [ "US" ], "countryOfResidence": [ "US" ],
                                    "other": [ { "oid": "2.5.4.12", "utf8": "Title" } ] },   // or "der": "hex"
    "custom": [ { "oid": "1.3.6.1.4.1.99999.2.1", "critical": false, "der": "0C0B6578616D706C652D657874" } ]
  },

  "csr": { "copyExtensions": "san" }    // issue: none | san | san-eku | all
}
```

Notes:

- `subject` is a distinguished name written as `CN=…, O=…, C=…`, with the usual attribute names (`CN`, `O`, `OU`, `L`, `ST`, `C`, …).
- In `nameConstraints`, a `DNS:` entry matches the domain and its subdomains, `DNS:.example.net` matches only
  subdomains, and `IP:` entries take a CIDR prefix.
- CRL reasons: `keyCompromise`, `cACompromise`, `affiliationChanged`, `superseded`, `cessationOfOperation`,
  `certificateHold`, `privilegeWithdrawn`, `aACompromise`.

## Recipes

**Keep the root offline.** Create it once, copy `root.pem` to where it is trusted, and store `root.pfx` offline. Day to
day, sign with an issuing CA's `sub.pfx`, and bring the root out only to issue or renew issuing CAs.

**Issuing CA restricted to one domain:**

```bash
pqc profile new intermediate-ca -o sub.json
# edit sub.json: uncomment "nameConstraints" and set "permitted": [ "DNS:example.com" ]
pqc profile check sub.json -s "CN=Example Web CA"
pqc csr -p sub.json -s "CN=Example Web CA" -o web-ca.csr --key-out web-ca.key --key-password env:WEBCA_PASSWORD
pqc issue --ca-pfx root.pfx --ca-password env:ROOT_PASSWORD --csr web-ca.csr -p sub.json \
    --key web-ca.key --key-password env:WEBCA_PASSWORD --pfx web-ca.pfx --password env:WEBCA_PASSWORD
```

**A mutual-TLS client certificate:**

```bash
pqc csr -a SQIsign-I -t tls-client -s "CN=build-agent-7, O=Example" -o agent.csr --key-out agent.key
pqc issue --ca-pfx sub.pfx --ca-password env:SUB_PASSWORD --csr agent.csr -t tls-client --fullchain agent.pem
```

**Renew a server certificate with the same key:**

```bash
pqc csr --key www.key -t tls-server -s CN=www.example.com --dns www.example.com -o www-renew.csr
pqc issue --ca-pfx sub.pfx --ca-password env:SUB_PASSWORD --csr www-renew.csr -t tls-server --fullchain www.pem --force
```

**Check how a chain will validate on a future date:**

```bash
pqc verify --cert www.pem --trust root.pem --chain sub.pem --at 2027-12-31T00:00:00Z
```

## Troubleshooting

| Message | Cause and fix |
|---|---|
| `… already exists (use --force to overwrite)` | Outputs are never overwritten silently. Pass `--force`, or choose another path |
| `the certificate would not conform (see above)` | The RFC 5280 lint found an error. Run `pqc profile check` on the profile, fix it, or pass `--lenient` if you mean it |
| `… keys cannot sign …` | ML-KEM keys can be certified but cannot sign anything: not a CSR, not a certificate as a CA. Use `keygen` and `issue --public-key` |
| `--cert without --pfx needs --key-out` | `root` would generate a key and then lose it. Add `--key-out` or `--pfx` |
| `the CSR requests … ; not granted` (warning) | The profile's CSR policy dropped a requested extension. Set it in the profile, or pass `--copy-extensions` |
| `the requested validity exceeds the CA's; capping notAfter` (warning) | A certificate cannot outlive its issuer. Renew the CA first if you need a longer validity |
| `has pathLenConstraint 0 and cannot issue CA certificates` | Issue the subordinate CA from a CA higher up the chain, or reissue this CA with a larger `--path-length` |
| `--ca-pfx requires --ca-password` | PKCS#12 files are always password-protected. Use `pass:` for an empty password |
| `The wizard needs an interactive terminal` | Running under a pipe, CI or redirection. Use `profile new` and the other commands |
| Slow key generation or signing | A Debug build compiles the native code without optimization. Use `dotnet publish -c Release` |
| `DllNotFoundException` for `libpqcsqisign_*` or `libpqcqruov_*` | The native libraries must sit next to `pqc`. Rebuild or republish rather than copying the executable alone |
