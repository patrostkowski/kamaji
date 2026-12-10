// Copyright 2022 Clastix Labs
// SPDX-License-Identifier: Apache-2.0

package encryption

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"

	kamajiv1alpha1 "github.com/clastix/kamaji/api/v1alpha1"
)

// KeyMaterial maps a key name to its secret bytes.
type KeyMaterial map[string][]byte

// Metadata makes the keys Secret self describing, e.g. for restores without the Tenant Control Plane status.
type Metadata struct {
	Resources []string                             `json:"resources,omitempty"`
	Readers   []kamajiv1alpha1.EncryptionReader    `json:"readers,omitempty"`
	Keys      []kamajiv1alpha1.EncryptionKeyStatus `json:"keys,omitempty"`
}

// GenerateKey returns a random secretbox key.
func GenerateKey() ([]byte, error) {
	key := make([]byte, keySize)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("cannot generate an encryption key: %w", err)
	}

	return key, nil
}

// NewKeyName returns a key name derived from the given time, never colliding with a taken one.
func NewKeyName(now time.Time, taken func(name string) bool) string {
	base := keyNamePrefix + strings.ToLower(now.UTC().Format(keyNameLayout)) + keyNameSuffix

	name := base
	for i := 1; taken(name); i++ {
		name = base + "-" + strconv.Itoa(i)
	}

	return name
}

// ReadKeysSecret extracts the key material and the metadata from the keys Secret.
func ReadKeysSecret(secret *corev1.Secret) (KeyMaterial, Metadata, error) {
	material := KeyMaterial{}

	var metadata Metadata

	for name, value := range secret.Data {
		if name == MetadataSecretKey {
			if err := json.Unmarshal(value, &metadata); err != nil {
				return nil, Metadata{}, fmt.Errorf("cannot decode the encryption keys metadata: %w", err)
			}

			continue
		}

		material[name] = value
	}

	return material, metadata, nil
}

// WriteKeysSecretParams describes the content of the keys Secret.
type WriteKeysSecretParams struct {
	Material KeyMaterial
	Metadata Metadata
	Purged   []string
}

// WriteKeysSecret stores the key material and the metadata, unknown entries are kept since they may still protect data.
func WriteKeysSecret(secret *corev1.Secret, params WriteKeysSecretParams) error {
	metadata, err := json.Marshal(params.Metadata)
	if err != nil {
		return fmt.Errorf("cannot encode the encryption keys metadata: %w", err)
	}

	if secret.Data == nil {
		secret.Data = map[string][]byte{}
	}

	for name, value := range params.Material {
		secret.Data[name] = value
	}

	for _, name := range params.Purged {
		delete(secret.Data, name)
	}

	secret.Data[MetadataSecretKey] = metadata

	return nil
}
