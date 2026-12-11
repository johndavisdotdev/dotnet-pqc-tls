namespace PqcCrypto.Cli.Profiles;

/// <summary>Built-in, commented starting points for profiles (<c>pqc profile new &lt;template&gt;</c>).</summary>
internal static class ProfileTemplates
{
    public sealed record Template(string Name, string Summary, string Json)
    {
        public CertificateProfile Parse() => ProfileFile.Parse(Json);
    }

    public static IReadOnlyList<Template> All { get; } =
    [
        new("root-ca", "Self-signed root CA (SQIsign-V, 20 years)", """
            {
              // Self-signed root certification authority.
              "description": "Root CA",
              // "subject": "CN=Example PQC Root CA, O=Example, C=US",   // or pass --subject
              "algorithm": "SQIsign-V",          // roots sign: SQIsign-* or QR-UOV-* (ML-KEM keys cannot)
              "validity": { "days": 7300 },
              "extensions": {
                "basicConstraints": { "ca": true, "critical": true },   // no pathLength: unlimited depth below
                "keyUsage": { "value": [ "keyCertSign", "cRLSign" ], "critical": true },
                "subjectKeyIdentifier": { "method": "sha384" }          // RFC 7093, from SHA-384
              }
            }
            """),

        new("intermediate-ca", "Subordinate (issuing) CA; policy, constraint and revocation examples commented out", """
            {
              "description": "Issuing CA",
              // "subject": "CN=Example PQC Issuing CA 1, O=Example, C=US",   // or pass --subject
              "algorithm": "SQIsign-V",
              "validity": { "days": 3650 },
              "extensions": {
                "basicConstraints": { "ca": true, "pathLength": 0 },   // may issue end-entity certificates only
                "keyUsage": { "value": [ "keyCertSign", "cRLSign", "digitalSignature" ] },
                "authorityKeyIdentifier": { "keyIdentifier": true }
                // Uncomment and edit what applies (mind the commas):
                // , "authorityInfoAccess": { "caIssuers": [ "http://pki.example.com/root.cer" ], "ocsp": [ "http://ocsp.example.com" ] }
                // , "crlDistributionPoints": { "value": [ { "names": [ "URI:http://pki.example.com/root.crl" ] } ] }
                // , "certificatePolicies": { "value": [ { "oid": "1.3.6.1.4.1.99999.1.1", "cps": [ "https://pki.example.com/cps" ] } ] }
                // , "nameConstraints": { "permitted": [ "DNS:example.com", "email:example.com", "IP:10.0.0.0/8", "dirName:O=Example, C=US" ], "excluded": [ "DNS:secret.example.com" ] }
                // , "policyConstraints": { "requireExplicitPolicy": 0 }   // then every certificate below must carry an accepted policy
                // , "inhibitAnyPolicy": { "skipCerts": 0 }
              }
            }
            """),

        new("tls-server", "TLS server (serverAuth, DNS/IP names)", """
            {
              "description": "TLS server",
              // "subject": "CN=www.example.com, O=Example, C=US",   // csr: pass --subject; issue: the CSR's subject is used
              "algorithm": "SQIsign-V",
              "validity": { "days": 397 },
              "extensions": {
                "basicConstraints": { "ca": false },
                "keyUsage": { "value": [ "digitalSignature" ] },
                "extendedKeyUsage": { "value": [ "serverAuth" ] },
                "subjectAltName": { "value": [ /* "DNS:www.example.com", "IP:192.0.2.10" -- or pass --san */ ] }
                // , "authorityInfoAccess": { "caIssuers": [ "http://pki.example.com/issuing-ca-1.cer" ] }
                // , "crlDistributionPoints": { "value": [ { "names": [ "URI:http://pki.example.com/issuing-ca-1.crl" ] } ] }
              },
              "csr": { "copyExtensions": "san" }   // also take the names the CSR asks for
            }
            """),

        new("tls-client", "TLS client authentication (clientAuth, email/UPN names)", """
            {
              "description": "TLS client",
              // "subject": "CN=Alice Example, O=Example, C=US",
              "algorithm": "SQIsign-V",
              "validity": { "days": 365 },
              "extensions": {
                "basicConstraints": { "ca": false },
                "keyUsage": { "value": [ "digitalSignature" ] },
                "extendedKeyUsage": { "value": [ "clientAuth" ] },
                "subjectAltName": { "value": [ /* "email:alice@example.com", "UPN:alice@corp.example.com" */ ] }
              },
              "csr": { "copyExtensions": "san" }
            }
            """),

        new("tls", "TLS server and client (what earlier versions of this tool issued)", """
            {
              "description": "TLS server and client",
              "algorithm": "SQIsign-V",
              "validity": { "days": 365 },
              "extensions": {
                "basicConstraints": { "ca": false },
                "keyUsage": { "value": [ "digitalSignature" ] },
                "extendedKeyUsage": { "value": [ "serverAuth", "clientAuth" ] }
              },
              "csr": { "copyExtensions": "san-eku" }
            }
            """),

        new("ocsp-responder", "Delegated OCSP responder (OCSPSigning, ocspNoCheck)", """
            {
              "description": "OCSP responder",
              // "subject": "CN=Example OCSP Responder, O=Example, C=US",
              "algorithm": "SQIsign-V",
              "validity": { "days": 30 },          // short-lived: ocspNoCheck means it is never itself revocation-checked
              "extensions": {
                "basicConstraints": { "ca": false },
                "keyUsage": { "value": [ "digitalSignature" ] },
                "extendedKeyUsage": { "value": [ "OCSPSigning" ] },
                "ocspNoCheck": {}
              }
            }
            """),

        new("kem", "ML-KEM key-encapsulation certificate (keyEncipherment only)", """
            {
              // An ML-KEM key cannot sign, so there is no CSR: generate the key with 'pqc keygen', then have the CA
              // certify its public key with 'pqc issue --public-key'. Establish proof of possession out of band.
              "description": "ML-KEM encryption certificate",
              // "subject": "CN=Alice Example (encryption), O=Example, C=US",   // or pass --subject
              "algorithm": "ML-KEM-1024",
              "validity": { "days": 365 },
              "extensions": {
                "basicConstraints": { "ca": false },
                "keyUsage": { "value": [ "keyEncipherment" ] },     // the only usage an ML-KEM certificate may have
                "subjectAltName": { "value": [ /* "email:alice@example.com" */ ] }
              }
            }
            """),

        new("everything", "Reference: every field and extension with sample values (edit before use)", """
            {
              "description": "REFERENCE ONLY: sample values for every option; copy what you need.",
              "subject": "CN=Example Policy CA, OU=PKI, O=Example, L=Springfield, ST=Illinois, C=US",
              "algorithm": "SQIsign-V",            // SQIsign-I | -III | -V | QR-UOV-I | -III | -V | ML-KEM-512 | -768 | -1024
              "validity": { "days": 1825 },        // or "notBefore"/"notAfter" as ISO 8601
              // "serialNumber": "0123456789ABCDEF",            // hex; random 128-bit when absent
              // "subjectUniqueId": "A1B2C3",                    // RFC 5280 says CAs MUST NOT generate these
              // "issuerUniqueId": "issuer",                     // hex, or "issuer" = copy the issuer's subjectUniqueID
              "extensions": {
                // Every extension takes an optional "critical"; the defaults follow RFC 5280.
                "basicConstraints": { "ca": true, "pathLength": 1 },
                "keyUsage": {
                  // digitalSignature nonRepudiation keyEncipherment dataEncipherment keyAgreement keyCertSign cRLSign encipherOnly decipherOnly
                  "value": [ "keyCertSign", "cRLSign", "digitalSignature" ]
                },
                "extendedKeyUsage": {
                  // serverAuth clientAuth codeSigning emailProtection timeStamping OCSPSigning ipsecIKE msSmartcardLogin anyExtendedKeyUsage, or OIDs
                  "value": [ "serverAuth", "clientAuth", "1.3.6.1.4.1.99999.3.1" ]
                },
                "subjectAltName": {
                  // DNS: IP: email: URI: dirName: RID: UPN: otherName:<oid>;UTF8:<text> | otherName:<oid>;DER:<hex>
                  "value": [ "DNS:policy-ca.example.com", "URI:https://pki.example.com", "email:pki@example.com" ]
                },
                "issuerAltName": { "value": [ "URI:https://pki.example.com/root", "email:root-ca@example.com" ] },
                "subjectKeyIdentifier": { "method": "sha384" },              // sha384 sha256 sha512 sha1 sha1-short none, or "value": "hex"
                "authorityKeyIdentifier": { "keyIdentifier": true, "issuerAndSerial": true },
                "authorityInfoAccess": {
                  "ocsp": [ "http://ocsp.example.com" ],
                  "caIssuers": [ "http://pki.example.com/root.cer" ]
                },
                "crlDistributionPoints": {
                  "value": [
                    { "names": [ "URI:http://pki.example.com/root.crl", "URI:ldap://ldap.example.com/cn=Root,o=Example?certificateRevocationList" ] },
                    { "names": [ "URI:http://pki.example.com/root-keycompromise.crl" ], "reasons": [ "keyCompromise", "cACompromise" ] },
                    { "names": [ "URI:http://crl.partner.example/indirect.crl" ], "crlIssuer": [ "dirName:CN=Partner CRL Issuer, O=Partner" ] }
                  ]
                },
                "certificatePolicies": {
                  "value": [
                    {
                      "oid": "1.3.6.1.4.1.99999.1.1",
                      "cps": [ "https://pki.example.com/cps" ],
                      "userNotice": [ { "text": "Reliance limited; see the CPS.", "organization": "Example", "numbers": [ 1, 2 ] } ]
                    },
                    { "oid": "1.3.6.1.4.1.99999.1.2" }
                  ]
                },
                "policyMappings": {
                  // issuer's domain policy -> the equivalent policy in the subject CA's domain (never anyPolicy)
                  "value": [ { "issuerDomainPolicy": "1.3.6.1.4.1.99999.1.1", "subjectDomainPolicy": "1.3.6.1.4.1.88888.7" } ]
                },
                "policyConstraints": { "requireExplicitPolicy": 0, "inhibitPolicyMapping": 1 },
                "inhibitAnyPolicy": { "skipCerts": 0 },
                "nameConstraints": {
                  "permitted": [ "DNS:example.com", "DNS:.example.net", "email:example.com", "URI:.example.com", "IP:10.0.0.0/8", "IP:2001:db8::/32", "dirName:O=Example, C=US" ],
                  "excluded": [ "DNS:legacy.example.com", "IP:10.66.0.0/16" ]
                },
                // "ocspNoCheck": {},                                         // OCSP responder certificates only
                "privateKeyUsagePeriod": { "days": 365 },                    // or notBefore / notAfter; X.509 only, not RFC 5280
                "subjectDirectoryAttributes": {
                  "dateOfBirth": "1970-01-01",
                  "placeOfBirth": "Springfield",
                  "gender": "F",
                  "countryOfCitizenship": [ "US" ],
                  "countryOfResidence": [ "US", "CA" ],
                  "other": [ { "oid": "2.5.4.12", "utf8": "Certification Authority" } ]   // X.520 title
                },
                "custom": [ { "oid": "1.3.6.1.4.1.99999.2.1", "critical": false, "der": "0C0B6578616D706C652D657874" } ]
              },
              "csr": { "copyExtensions": "san" }   // issue: none | san | san-eku | all (default: san for CAs, san-eku otherwise)
            }
            """),
    ];

    public static Template Get(string name) =>
        All.FirstOrDefault(t => t.Name.Equals(name, StringComparison.OrdinalIgnoreCase))
        ?? throw new UsageException($"Unknown template '{name}'; use one of {string.Join(", ", All.Select(t => t.Name))}.");
}
