// Copyright 2022 Clastix Labs
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// EncryptionStatus is the state of encryption at rest, owned by the encryption controller.
type EncryptionStatus struct {
	// ObservedGeneration is the TCP generation the last transition was computed from.
	//+optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// Phase is the current step of the running flow, or Ready and Disabled.
	Phase EncryptionPhase `json:"phase"`
	// Flow is the running flow, empty in Ready and Disabled.
	//+optional
	Flow EncryptionFlow `json:"flow,omitempty"`
	// FlowID increases by one at the start of every flow.
	FlowID int64 `json:"flowID"`
	// FlowStartTime is when the running flow started.
	//+optional
	FlowStartTime *metav1.Time `json:"flowStartTime,omitempty"`
	// Resources is the set of resources currently encrypted, used by the disable flow once the spec is gone.
	//+optional
	//+listType=set
	Resources []string `json:"resources,omitempty"`
	// Readers are the providers the control plane runs, in order: the first one encrypts, all of them decrypt.
	//+optional
	//+listType=atomic
	Readers []EncryptionReader `json:"readers,omitempty"`
	// Target is the provider the running flow moves the data to.
	//+optional
	Target *EncryptionReader `json:"target,omitempty"`
	// PrimaryKey is the name of the key new data is written with, derived from the first reader.
	//+optional
	PrimaryKey string `json:"primaryKey,omitempty"`
	// Keys lists every key held in the keys Secret, retired ones included.
	//+optional
	//+listType=map
	//+listMapKey=name
	Keys []EncryptionKeyStatus `json:"keys,omitempty"`
	// Rewrite is the progress of the current data rewrite.
	//+optional
	Rewrite *EncryptionRewriteStatus `json:"rewrite,omitempty"`
	// ConfigChecksum is the checksum of the rendered configuration the control plane must run, empty means none.
	//+optional
	ConfigChecksum string `json:"configChecksum,omitempty"`
	// Pending lists the requests received during a flow, started in order once Ready.
	//+optional
	Pending []EncryptionRequest `json:"pending,omitempty"`
	// RetiredKeyRetention is the last retention read from the spec, still applied once the spec is gone.
	//+optional
	RetiredKeyRetention *metav1.Duration `json:"retiredKeyRetention,omitempty"`
	// LastRotationTime is when the last rotation completed.
	//+optional
	LastRotationTime *metav1.Time `json:"lastRotationTime,omitempty"`
}

// EncryptionReader is a provider of the rendered configuration.
type EncryptionReader struct {
	// Type of the provider.
	//+kubebuilder:validation:Enum=identity;secretbox
	Type EncryptionProviderType `json:"type"`
	// Key is the name of the secretbox key.
	//+optional
	Key string `json:"key,omitempty"`
}

// EncryptionPhase is a step of an encryption flow. Every flow moves the data from the current providers to a target:
// the target is added as a reader, promoted to encrypt, the data is rewritten, then the other providers are retired.
// +kubebuilder:validation:Enum=Disabled;AddingProvider;PromotingProvider;RewritingData;RetiringProvider;Ready
type EncryptionPhase string

const (
	EncryptionPhaseDisabled          EncryptionPhase = "Disabled"
	EncryptionPhaseAddingProvider    EncryptionPhase = "AddingProvider"
	EncryptionPhasePromotingProvider EncryptionPhase = "PromotingProvider"
	EncryptionPhaseRewritingData     EncryptionPhase = "RewritingData"
	EncryptionPhaseRetiringProvider  EncryptionPhase = "RetiringProvider"
	EncryptionPhaseReady             EncryptionPhase = "Ready"
)

// EncryptionFlow is the kind of change being applied.
// +kubebuilder:validation:Enum=Enable;Rotate;Disable
type EncryptionFlow string

const (
	EncryptionFlowEnable  EncryptionFlow = "Enable"
	EncryptionFlowRotate  EncryptionFlow = "Rotate"
	EncryptionFlowDisable EncryptionFlow = "Disable"
)

// EncryptionRequest is a request queued while a flow runs.
// +kubebuilder:validation:Enum=Rotate
type EncryptionRequest string

const (
	EncryptionRequestRotate EncryptionRequest = "Rotate"
)

// EncryptionKeyState is the lifecycle state of a key, its role is given by the readers.
// +kubebuilder:validation:Enum=Active;Retired
type EncryptionKeyState string

const (
	// EncryptionKeyActive is rendered as a reader.
	EncryptionKeyActive EncryptionKeyState = "Active"
	// EncryptionKeyRetired left the configuration, kept to decrypt backups until purged.
	EncryptionKeyRetired EncryptionKeyState = "Retired"
)

// EncryptionKeyStatus describes a key without its material, also stored as metadata in the keys Secret.
type EncryptionKeyStatus struct {
	// Name is the key name embedded in the ciphertext, never reused.
	Name string `json:"name"`
	// State is the lifecycle state of the key.
	State EncryptionKeyState `json:"state"`
	// CreatedAt is when the key was generated.
	CreatedAt metav1.Time `json:"createdAt"`
	// RetiredAt is when the key left the configuration.
	//+optional
	RetiredAt *metav1.Time `json:"retiredAt,omitempty"`
	// PurgeAt is when the key is deleted from the keys Secret, retiredAt plus retiredKeyRetention.
	//+optional
	PurgeAt *metav1.Time `json:"purgeAt,omitempty"`
}

// EncryptionRewriteStatus is the progress of a rewrite pass.
type EncryptionRewriteStatus struct {
	// Pass increases on every full pass, a pass with no failures completes the rewrite.
	Pass int32 `json:"pass"`
	// Completed are the resolved GroupVersionResources already done in this pass.
	//+optional
	//+listType=set
	Completed []string `json:"completed,omitempty"`
	// Current is the GroupVersionResource being rewritten.
	//+optional
	Current string `json:"current,omitempty"`
	// Continue is the list continue token of Current.
	//+optional
	Continue string `json:"continue,omitempty"`
	// Processed counts the objects rewritten in this pass.
	Processed int64 `json:"processed"`
	// Failed counts the objects that could not be rewritten in this pass.
	Failed int64 `json:"failed"`
	// FailedRefs lists the first failing objects as group/resource/namespace/name.
	//+optional
	//+kubebuilder:validation:MaxItems=10
	FailedRefs []string `json:"failedRefs,omitempty"`
}
