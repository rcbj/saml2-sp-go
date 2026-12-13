// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package saml

import (
	"errors"

	"github.com/beevik/etree"
)

// errDecryptMessage is the one message for every cryptographic decryption
// failure (wrong key, OAEP, key unwrap, KEM, tag, padding), so no failure
// tells one cause from another.
const errDecryptMessage = "the encrypted element cannot be decrypted with this service provider's keys"

// decryptElement decrypts an EncryptedAssertion, EncryptedID or
// EncryptedAttribute (xmlenc.go).
func decryptElement(encrypted *etree.Element, opts xmlDecryptOptions) (string, error) {
	if len(opts.keys) == 0 {
		return "", errCode("decryption", "<"+encrypted.Tag+"> is encrypted, and this service provider has no decryption key")
	}
	plain, err := xmlDecrypt(encrypted, opts)
	if err != nil {
		var refused *xmlDecryptRefusal
		if errors.As(err, &refused) {
			return "", errCode("decryption", refused.message)
		}
		return "", errCode("decryption", errDecryptMessage)
	}
	return string(plain), nil
}
