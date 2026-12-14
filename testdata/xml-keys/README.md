Throwaway TEST keys and certificates made with OpenSSL 3.5.9 for the XML
signing and decryption tests (`outbound_test.go`). Never use them for anything
else. Signing keys are self-signed (`openssl genpkey` then `openssl req -x509`);
the ML-KEM certificates are issued by `rsa-3072` with `-force_pubkey` and
keyUsage keyEncipherment, the command the README gives.
