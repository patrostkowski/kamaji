// Copyright 2022 Clastix Labs
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

// EncryptionSpec returns the encryption at rest settings, nil when encryption is not requested.
func (in *TenantControlPlane) EncryptionSpec() *EncryptionSpec {
	return in.Spec.Security.Encryption
}

// EncryptionEnabled reports whether encryption at rest is requested.
func (in *TenantControlPlane) EncryptionEnabled() bool {
	return in.Spec.Security.Encryption != nil
}

// EncryptionStatus returns the encryption at rest state, nil when it was never enabled.
func (in *TenantControlPlane) EncryptionStatus() *EncryptionStatus {
	return in.Status.Security.Encryption
}

// EffectiveEncryptionPhase returns the encryption phase, Disabled when it was never enabled.
func (in *TenantControlPlane) EffectiveEncryptionPhase() EncryptionPhase {
	if in.Status.Security.Encryption == nil {
		return EncryptionPhaseDisabled
	}

	return in.Status.Security.Encryption.Phase
}

// EncryptionActive reports whether the control plane must run an encryption configuration.
func (in *TenantControlPlane) EncryptionActive() bool {
	return in.Status.Security.Encryption != nil && in.Status.Security.Encryption.ConfigChecksum != ""
}

// EncryptionFlowRunning reports whether an encryption flow is in progress.
func (in *TenantControlPlane) EncryptionFlowRunning() bool {
	phase := in.EffectiveEncryptionPhase()

	return phase != EncryptionPhaseReady && phase != EncryptionPhaseDisabled
}
