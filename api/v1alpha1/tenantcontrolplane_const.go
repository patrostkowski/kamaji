// Copyright 2022 Clastix Labs
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

const (
	// PausedReconciliationAnnotation is an annotation that can be applied to
	// Tenant Control Plane objects to prevent the controller from processing such a resource.
	PausedReconciliationAnnotation = "kamaji.clastix.io/paused"

	// DefaultKubernetesVersion is the default Kubernetes version used in e2e tests.
	DefaultKubernetesVersion = "v1.37.0"

	// TenantControlPlaneConditionReadyType is the standard Ready condition type: it is intentionally
	// not prefixed, since generic tooling (kubectl wait, kstatus) looks for a condition named Ready.
	TenantControlPlaneConditionReadyType = "Ready"
)

const (
	// TenantControlPlaneConditionEncryptionReadyType reports encryption at rest progress and health.
	TenantControlPlaneConditionEncryptionReadyType = "EncryptionReady"

	// EncryptionRotateAnnotation on the keys Secret requests a rotation when empty, Kamaji replaces it with the acceptance time.
	EncryptionRotateAnnotation = "encryption.kamaji.clastix.io/rotate"
	// EncryptionConfigChecksumAnnotation on the pod template rolls the pods on configuration changes.
	EncryptionConfigChecksumAnnotation = "encryption.kamaji.clastix.io/config"
	// EncryptionOwnerUIDAnnotation binds a keys Secret to the Tenant Control Plane that generated its keys:
	// a Tenant Control Plane reusing the name of a deleted one never uses its keys.
	EncryptionOwnerUIDAnnotation = "encryption.kamaji.clastix.io/owner-uid"
	// EncryptionOrphanedAtAnnotation marks a keys Secret left behind by a deleted Tenant Control Plane.
	EncryptionOrphanedAtAnnotation = "kamaji.clastix.io/orphaned-at"
	// EncryptionKeysLabel marks the keys Secrets for backup tools.
	EncryptionKeysLabel = "kamaji.clastix.io/encryption-keys"
	// EncryptionFinalizer keeps the keys Secret until every key passed its purge time.
	EncryptionFinalizer = "encryption.kamaji.clastix.io/finalizer"
)

const (
	EncryptionReasonConfigured             = "EncryptionConfigured"
	EncryptionReasonEnabling               = "Enabling"
	EncryptionReasonRotating               = "Rotating"
	EncryptionReasonDisabling              = "Disabling"
	EncryptionReasonDisabled               = "EncryptionDisabled"
	EncryptionReasonWaitingForRollout      = "WaitingForRollout"
	EncryptionReasonWaitingForControlPlane = "WaitingForControlPlane"
	EncryptionReasonRewriteBlocked         = "RewriteBlocked"
	EncryptionReasonRenderInvalid          = "RenderInvalid"
	EncryptionReasonKeysSecretConflict     = "KeysSecretConflict"
)
