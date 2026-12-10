// Copyright 2022 Clastix Labs
// SPDX-License-Identifier: Apache-2.0

package encryption

import (
	"time"
)

const (
	keysSecretSuffix   = "-encryption-keys"
	orphanSuffix       = "-orphan-"
	orphanUIDLength    = 8
	configSecretSuffix = "-encryption-config"

	// ConfigSecretKey is the Secret key holding the rendered EncryptionConfiguration.
	ConfigSecretKey = "encryption-config.yaml"
	// MetadataSecretKey is the keys Secret entry describing the keys and the encrypted resources.
	MetadataSecretKey = "metadata.json"

	configChecksumLength = 12

	keyNamePrefix = "key-"
	keyNameLayout = "20060102t150405"
	keyNameSuffix = "z"
	keySize       = 32

	// DefaultRetiredKeyRetention applies when neither the spec nor the status carry a retention.
	DefaultRetiredKeyRetention = 720 * time.Hour

	// DefaultResource is encrypted when no resources are known.
	DefaultResource = "secrets"
)

// Event reasons emitted by the encryption controller.
const (
	EventKeyGenerated     = "EncryptionKeyGenerated"
	EventKeyPromoted      = "EncryptionKeyPromoted"
	EventKeyRetired       = "EncryptionKeyRetired"
	EventKeyPurged        = "EncryptionKeyPurged"
	EventRewriteStarted   = "EncryptionRewriteStarted"
	EventRewriteCompleted = "EncryptionRewriteCompleted"
	EventRewriteBlocked   = "EncryptionRewriteBlocked"
	EventDisabled         = "EncryptionDisabled"
	EventRenderInvalid    = "EncryptionRenderInvalid"
	EventKeysConflict     = "EncryptionKeysSecretConflict"
	EventKeysArchived     = "EncryptionKeysArchived"
)

// KeysSecretName returns the name of the Secret holding the key material of a Tenant Control Plane.
func KeysSecretName(tcpName string) string {
	return tcpName + keysSecretSuffix
}

// OrphanKeysSecretName returns the name the keys of a deleted Tenant Control Plane are archived under,
// freeing the name of the keys Secret for a new Tenant Control Plane with the same name.
func OrphanKeysSecretName(tcpName, uid string) string {
	return KeysSecretName(tcpName) + orphanSuffix + uid[:min(len(uid), orphanUIDLength)]
}

// ConfigSecretName returns the name of the immutable Secret holding one rendered configuration:
// a new pod always mounts the content its checksum annotation claims, whatever the kubelet cache holds.
func ConfigSecretName(tcpName, checksum string) string {
	return tcpName + configSecretSuffix + "-" + checksum[:min(len(checksum), configChecksumLength)]
}
