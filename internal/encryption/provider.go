// Copyright 2022 Clastix Labs
// SPDX-License-Identifier: Apache-2.0

package encryption

import (
	"encoding/base64"
	"fmt"

	apiserverv1 "k8s.io/apiserver/pkg/apis/apiserver/v1"

	kamajiv1alpha1 "github.com/clastix/kamaji/api/v1alpha1"
)

// Provider renders consecutive readers of its type as one upstream provider.
// A local provider renders the keys Kamaji manages, an external one such as KMS v2 holds its keys elsewhere.
type Provider interface {
	Configuration(readers []kamajiv1alpha1.EncryptionReader, material KeyMaterial) (apiserverv1.ProviderConfiguration, error)
}

// ProviderFor returns the implementation of a provider type.
func ProviderFor(providerType kamajiv1alpha1.EncryptionProviderType) (Provider, error) {
	switch providerType {
	case kamajiv1alpha1.EncryptionProviderIdentity:
		return Identity{}, nil
	case kamajiv1alpha1.EncryptionProviderSecretbox:
		return Secretbox{}, nil
	default:
		return nil, fmt.Errorf("unsupported encryption provider %q", providerType)
	}
}

// Identity stores data in plaintext.
type Identity struct{}

func (Identity) Configuration([]kamajiv1alpha1.EncryptionReader, KeyMaterial) (apiserverv1.ProviderConfiguration, error) {
	return apiserverv1.ProviderConfiguration{Identity: &apiserverv1.IdentityConfiguration{}}, nil
}

// Secretbox encrypts with XSalsa20 and Poly1305, using the 32 bytes keys generated and rotated by Kamaji.
type Secretbox struct{}

// Configuration renders the keys in the readers order, the first one encrypts.
func (Secretbox) Configuration(readers []kamajiv1alpha1.EncryptionReader, material KeyMaterial) (apiserverv1.ProviderConfiguration, error) {
	keys := make([]apiserverv1.Key, 0, len(readers))

	for _, reader := range readers {
		secret, ok := material[reader.Key]
		if !ok {
			return apiserverv1.ProviderConfiguration{}, fmt.Errorf("missing material for the encryption key %s", reader.Key)
		}

		keys = append(keys, apiserverv1.Key{Name: reader.Key, Secret: base64.StdEncoding.EncodeToString(secret)})
	}

	return secretbox(keys), nil
}

func secretbox(keys []apiserverv1.Key) apiserverv1.ProviderConfiguration {
	return apiserverv1.ProviderConfiguration{Secretbox: &apiserverv1.SecretboxConfiguration{Keys: keys}}
}
