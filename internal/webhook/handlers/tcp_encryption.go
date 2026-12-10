// Copyright 2022 Clastix Labs
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"context"
	"fmt"
	"strings"

	"gomodules.xyz/jsonpatch/v2"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	kamajiv1alpha1 "github.com/clastix/kamaji/api/v1alpha1"
	"github.com/clastix/kamaji/internal/builders/controlplane"
	"github.com/clastix/kamaji/internal/encryption"
	"github.com/clastix/kamaji/internal/webhook/utils"
)

// TenantControlPlaneEncryption guards encryption at rest: it rejects hand wired settings conflicting with
// the managed ones, and changes that must not happen while a flow rewrites the data.
// Without encryption, and once a disable flow completed, it allows everything as before.
type TenantControlPlaneEncryption struct{}

func (t TenantControlPlaneEncryption) OnCreate(object runtime.Object) AdmissionResponse {
	return func(context.Context, admission.Request) ([]jsonpatch.JsonPatchOperation, error) {
		tcp := object.(*kamajiv1alpha1.TenantControlPlane) //nolint:forcetypeassert

		return nil, validateEncryption(tcp)
	}
}

func (t TenantControlPlaneEncryption) OnDelete(runtime.Object) AdmissionResponse {
	return utils.NilOp()
}

func (t TenantControlPlaneEncryption) OnUpdate(newObject, oldObject runtime.Object) AdmissionResponse {
	return func(context.Context, admission.Request) ([]jsonpatch.JsonPatchOperation, error) {
		tcp, previousTCP := newObject.(*kamajiv1alpha1.TenantControlPlane), oldObject.(*kamajiv1alpha1.TenantControlPlane) //nolint:forcetypeassert

		if err := validateEncryption(tcp); err != nil {
			return nil, err
		}

		return nil, validateEncryptionFlowChanges(tcp, previousTCP)
	}
}

// encryptionGuarded reports whether encryption is requested, or a flow still runs after its removal.
func encryptionGuarded(tcp *kamajiv1alpha1.TenantControlPlane) bool {
	return tcp.EncryptionEnabled() || tcp.EffectiveEncryptionPhase() != kamajiv1alpha1.EncryptionPhaseDisabled
}

func validateEncryption(tcp *kamajiv1alpha1.TenantControlPlane) error {
	if !encryptionGuarded(tcp) {
		return nil
	}

	if err := validateEncryptionExtraArgs(tcp); err != nil {
		return err
	}

	for _, volume := range tcp.Spec.ControlPlane.Deployment.AdditionalVolumes {
		if volume.Name == controlplane.EncryptionConfigVolume {
			return fmt.Errorf("the additional volume name %s is reserved to the encryption at rest managed by Kamaji", volume.Name)
		}
	}

	if spec := tcp.EncryptionSpec(); spec != nil {
		if err := encryption.ValidateResources(spec.Resources); err != nil {
			return fmt.Errorf("invalid spec.security.encryption.resources: %w", err)
		}
	}

	return nil
}

func validateEncryptionExtraArgs(tcp *kamajiv1alpha1.TenantControlPlane) error {
	extraArgs := tcp.Spec.ControlPlane.Deployment.ExtraArgs
	if extraArgs == nil {
		return nil
	}

	for _, arg := range extraArgs.APIServer {
		flag, _, _ := strings.Cut(arg, "=")
		if flag != controlplane.EncryptionConfigFlag && flag != controlplane.EncryptionConfigReloadFlag {
			continue
		}

		return fmt.Errorf("the kube-apiserver flag %s is managed by Kamaji with spec.security.encryption: remove the hand wired encryption setup first", flag)
	}

	return nil
}

// validateEncryptionFlowChanges rejects datastore migrations and version upgrades while a flow rewrites the data.
func validateEncryptionFlowChanges(tcp, previousTCP *kamajiv1alpha1.TenantControlPlane) error {
	if !tcp.EncryptionFlowRunning() {
		return nil
	}

	phase := tcp.EffectiveEncryptionPhase()

	if tcp.Spec.DataStore != previousTCP.Spec.DataStore {
		return fmt.Errorf("the DataStore cannot be changed while the encryption at rest is in phase %s, retry once Ready", phase)
	}

	if tcp.Spec.Kubernetes.Version != previousTCP.Spec.Kubernetes.Version {
		return fmt.Errorf("the Kubernetes version cannot be changed while the encryption at rest is in phase %s, retry once Ready", phase)
	}

	return nil
}
