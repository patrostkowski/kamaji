// Copyright 2022 Clastix Labs
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// EncryptionSpec configures encryption at rest managed by Kamaji.
type EncryptionSpec struct {
	// Provider selects how new data is encrypted.
	//+kubebuilder:default={type: "secretbox"}
	Provider EncryptionProvider `json:"provider,omitempty"`
	// Resources lists the resources to encrypt as resource.group, wildcards allowed, immutable while set.
	// The list is fully validated against the upstream EncryptionConfiguration rules upon admission.
	//+kubebuilder:default={"secrets"}
	//+kubebuilder:validation:MinItems=1
	//+kubebuilder:validation:MaxItems=64
	//+kubebuilder:validation:items:MaxLength=253
	//+kubebuilder:validation:XValidation:rule="self.all(r, r != '*' && r.matches('^([*]|[a-z0-9]([-a-z0-9]*[a-z0-9])?)([.]([*]|[a-z0-9]([-a-z0-9.]*[a-z0-9])?)?)?$'))",message="resources must be lowercase resource or resource.group entries, wildcards allowed"
	//+kubebuilder:validation:XValidation:rule="self == oldSelf",message="resources cannot be changed while encryption is set, remove encryption and add it again"
	//+listType=set
	Resources []string `json:"resources,omitempty"`
	// Rotation configures the retention of retired keys.
	//+kubebuilder:default={}
	Rotation EncryptionRotation `json:"rotation,omitempty"`
}

// EncryptionRotation configures key rotation and retention.
type EncryptionRotation struct {
	// RetiredKeyRetention keeps retired keys to decrypt datastore backups taken before the rotation.
	//+kubebuilder:default="720h"
	//+kubebuilder:validation:XValidation:rule="duration(self) >= duration('0s')",message="retiredKeyRetention must not be negative"
	RetiredKeyRetention *metav1.Duration `json:"retiredKeyRetention,omitempty"`
}

// EncryptionProviderType is an upstream EncryptionConfiguration provider.
type EncryptionProviderType string

const (
	// EncryptionProviderIdentity stores data in plaintext, used by Kamaji during the enable and disable flows only.
	EncryptionProviderIdentity EncryptionProviderType = "identity"
	// EncryptionProviderSecretbox encrypts with XSalsa20 and Poly1305, using keys generated and rotated by Kamaji.
	EncryptionProviderSecretbox EncryptionProviderType = "secretbox"
)

// EncryptionProvider selects the provider encrypting new data.
type EncryptionProvider struct {
	// Type of the provider, secretbox is the only one supported so far.
	//+kubebuilder:validation:Enum=secretbox
	//+kubebuilder:default=secretbox
	Type EncryptionProviderType `json:"type,omitempty"`
}
