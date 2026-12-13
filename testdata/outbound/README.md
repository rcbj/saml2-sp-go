`xmlenc/` holds saml:EncryptedAssertion test vectors made by iya-sts's own
encryption code as interop data (the `outbound/xmlenc` set of
`sig-interop-vectors`): ML-KEM-512/768/1024, RSA (rsa-oaep, rsa-oaep-mgf1p)
and EC P-256 (ECDH-ES), each with its throwaway TEST recipient key and the
plaintext. Data only, no iya-sts code. `outbound_test.go` reads them.
