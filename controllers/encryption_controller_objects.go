// Copyright 2022 Clastix Labs
// SPDX-License-Identifier: Apache-2.0

package controllers

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	kamajiv1alpha1 "github.com/clastix/kamaji/api/v1alpha1"
	"github.com/clastix/kamaji/internal/encryption"
	"github.com/clastix/kamaji/internal/utilities"
)

const (
	encryptionKeysLabelValue = "true"

	encryptionActionGenerate = "GenerateKey"
	encryptionActionPromote  = "PromoteKey"
	encryptionActionRetire   = "RetireKey"
	encryptionActionPurge    = "PurgeKey"
	encryptionActionRewrite  = "Rewrite"
	encryptionActionDisable  = "Disable"
	encryptionActionRender   = "Render"
	encryptionActionArchive  = "ArchiveKeys"
	encryptionActionConflict = "CheckKeys"
)

// readKeys loads the key material and the metadata, an absent keys Secret means no key exists yet.
func (r *Encryption) readKeys(ctx context.Context, tcp *kamajiv1alpha1.TenantControlPlane) (encryptionObservation, error) {
	observation := encryptionObservation{material: encryption.KeyMaterial{}}

	var secret corev1.Secret
	if err := r.Client.Get(ctx, client.ObjectKey{Namespace: tcp.GetNamespace(), Name: encryption.KeysSecretName(tcp.GetName())}, &secret); err != nil {
		if apierrors.IsNotFound(err) {
			return observation, nil
		}

		return observation, fmt.Errorf("cannot get the encryption keys Secret: %w", err)
	}

	material, metadata, err := encryption.ReadKeysSecret(&secret)
	if err != nil {
		return observation, err
	}

	observation.material, observation.metadata, observation.keysSecret = material, metadata, &secret

	return observation, nil
}

// apply persists a transition computed from the Tenant Control Plane as read at the start of the reconciliation.
// The key material and the immutable configuration go first, they are harmless while unreferenced, then the status,
// which is written only if the Tenant Control Plane did not change meanwhile: a transition computed from a stale
// read is dropped and computed again. Only then the side effects derived from the transition are applied.
func (r *Encryption) apply(ctx context.Context, tcp *kamajiv1alpha1.TenantControlPlane, previous *kamajiv1alpha1.EncryptionStatus, out encryption.Output, observation *encryptionObservation) error {
	if out.AddedKey != "" {
		key, err := encryption.GenerateKey()
		if err != nil {
			return err
		}

		observation.material[out.AddedKey] = key

		if err = r.storeKeyMaterial(ctx, tcp, out.AddedKey, key); err != nil {
			return err
		}
	}

	rendered, err := encryption.Render(out.Status, observation.material)
	if err != nil {
		r.event(tcp, corev1.EventTypeWarning, encryption.EventRenderInvalid, encryptionActionRender, err.Error())

		if conditionErr := r.writeStatus(ctx, tcp, tcp.EncryptionStatus(), encryption.ConditionInput{Status: tcp.EncryptionStatus(), RenderErr: err}); conditionErr != nil {
			return conditionErr
		}

		return fmt.Errorf("refusing to store an invalid encryption configuration: %w", err)
	}

	if out.Status != nil {
		out.Status.ConfigChecksum = ""
		if rendered != nil {
			out.Status.ConfigChecksum = rendered.Checksum
		}
	}

	if err = r.writeConfigSecret(ctx, tcp, rendered); err != nil {
		return err
	}

	if err = r.writeStatus(ctx, tcp, out.Status, encryption.ConditionInput{Status: out.Status, Barrier: observation.barrier}); err != nil {
		return err
	}

	if err = r.syncKeysSecret(ctx, tcp, out); err != nil {
		return err
	}

	if err = r.pruneStaleConfigs(ctx, tcp, previous, out.Status, observation); err != nil {
		return err
	}

	if out.Status != nil {
		return nil
	}

	return r.removeFinalizer(ctx, tcp)
}

func (r *Encryption) keysSecret(tcp *kamajiv1alpha1.TenantControlPlane) *corev1.Secret {
	return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: tcp.GetNamespace(), Name: encryption.KeysSecretName(tcp.GetName())}}
}

// mutateKeysSecret applies the labels of the keys Secret, which has no owner reference:
// deleting the Tenant Control Plane must not make its datastore backups unreadable.
func (r *Encryption) mutateKeysSecret(ctx context.Context, tcp *kamajiv1alpha1.TenantControlPlane, mutate func(secret *corev1.Secret) error) error {
	secret := r.keysSecret(tcp)

	_, err := controllerutil.CreateOrUpdate(ctx, r.Client, secret, func() error {
		secret.SetLabels(utilities.MergeMaps(secret.GetLabels(), utilities.KamajiLabels(tcp.GetName(), encryptionKeysComponent), map[string]string{
			kamajiv1alpha1.EncryptionKeysLabel: encryptionKeysLabelValue,
		}))
		// Only owned keys are written, stamping the owner also covers Secrets written before the annotation existed.
		secret.SetAnnotations(utilities.MergeMaps(secret.GetAnnotations(), map[string]string{
			kamajiv1alpha1.EncryptionOwnerUIDAnnotation: string(tcp.GetUID()),
		}))

		return mutate(secret)
	})
	if err != nil {
		return fmt.Errorf("cannot store the encryption keys: %w", err)
	}

	return nil
}

// storeKeyMaterial adds a generated key before any status references it, nothing else changes.
func (r *Encryption) storeKeyMaterial(ctx context.Context, tcp *kamajiv1alpha1.TenantControlPlane, name string, key []byte) error {
	return r.mutateKeysSecret(ctx, tcp, func(secret *corev1.Secret) error {
		if secret.Data == nil {
			secret.Data = map[string][]byte{}
		}

		secret.Data[name] = key

		return nil
	})
}

// syncKeysSecret mirrors the persisted status: metadata, purged keys and the accepted rotate request.
func (r *Encryption) syncKeysSecret(ctx context.Context, tcp *kamajiv1alpha1.TenantControlPlane, out encryption.Output) error {
	if out.Status == nil {
		// Every key was purged: nothing can still be protected by them.
		return client.IgnoreNotFound(r.Client.Delete(ctx, r.keysSecret(tcp)))
	}

	return r.mutateKeysSecret(ctx, tcp, func(secret *corev1.Secret) error {
		if out.RotateConsumed {
			secret.SetAnnotations(utilities.MergeMaps(secret.GetAnnotations(), map[string]string{
				kamajiv1alpha1.EncryptionRotateAnnotation: time.Now().UTC().Format(time.RFC3339),
			}))
		}

		return encryption.WriteKeysSecret(secret, encryption.WriteKeysSecretParams{
			Metadata: encryption.Metadata{Resources: out.Status.Resources, Readers: out.Status.Readers, Keys: out.Status.Keys},
			Purged:   out.PurgedKeys,
		})
	})
}

// writeConfigSecret stores the rendered configuration in an immutable Secret named after its checksum.
func (r *Encryption) writeConfigSecret(ctx context.Context, tcp *kamajiv1alpha1.TenantControlPlane, rendered *encryption.Rendered) error {
	if rendered == nil {
		return nil
	}

	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: tcp.GetNamespace(), Name: encryption.ConfigSecretName(tcp.GetName(), rendered.Checksum)}}

	_, err := controllerutil.CreateOrUpdate(ctx, r.Client, secret, func() error {
		if !secret.CreationTimestamp.IsZero() {
			return nil
		}

		secret.SetLabels(utilities.KamajiLabels(tcp.GetName(), encryptionConfigComponent))
		secret.Data = map[string][]byte{encryption.ConfigSecretKey: rendered.Data}
		secret.Immutable = ptr.To(true)

		return controllerutil.SetOwnerReference(tcp, secret, r.Client.Scheme())
	})
	if err != nil {
		return fmt.Errorf("cannot store the encryption configuration: %w", err)
	}

	return nil
}

// pruneConfigSecrets deletes the configurations no replica can run anymore, keeping the given checksums.
func (r *Encryption) pruneConfigSecrets(ctx context.Context, tcp *kamajiv1alpha1.TenantControlPlane, keep ...string) error {
	var secrets corev1.SecretList
	if err := r.Client.List(ctx, &secrets, client.InNamespace(tcp.GetNamespace()), client.MatchingLabels(utilities.KamajiLabels(tcp.GetName(), encryptionConfigComponent))); err != nil {
		return fmt.Errorf("cannot list the encryption configurations: %w", err)
	}

	kept := make(map[string]bool, len(keep))
	for _, checksum := range keep {
		if checksum != "" {
			kept[encryption.ConfigSecretName(tcp.GetName(), checksum)] = true
		}
	}

	for i := range secrets.Items {
		if kept[secrets.Items[i].Name] {
			continue
		}

		if err := r.Client.Delete(ctx, &secrets.Items[i]); client.IgnoreNotFound(err) != nil {
			return fmt.Errorf("cannot delete the encryption configuration %s: %w", secrets.Items[i].Name, err)
		}
	}

	return nil
}

// writeStatus owns status.security.encryption and the EncryptionReady condition, nothing else.
// It never retries on conflict: the status was computed from the given read, a newer Tenant Control Plane
// means a new transition. The update runs even without changes, as a check the read is still current.
func (r *Encryption) writeStatus(ctx context.Context, tcp *kamajiv1alpha1.TenantControlPlane, status *kamajiv1alpha1.EncryptionStatus, conditionInput encryption.ConditionInput) error {
	updated := tcp.DeepCopy()
	updated.Status.Security.Encryption = status.DeepCopy()

	if condition := encryption.Condition(conditionInput); condition == nil {
		meta.RemoveStatusCondition(&updated.Status.Conditions, kamajiv1alpha1.TenantControlPlaneConditionEncryptionReadyType)
	} else {
		condition.ObservedGeneration = updated.Generation
		meta.SetStatusCondition(&updated.Status.Conditions, *condition)
	}

	if err := r.Client.Status().Update(ctx, updated); err != nil {
		return err
	}

	tcp.Status, tcp.ResourceVersion = updated.Status, updated.ResourceVersion

	return nil
}

// finalizersPatch locks to the read resourceVersion, a merge patch replaces the whole finalizers list.
func finalizersPatch(tcp *kamajiv1alpha1.TenantControlPlane) client.Patch {
	return client.MergeFromWithOptions(tcp.DeepCopy(), client.MergeFromWithOptimisticLock{})
}

func (r *Encryption) ensureFinalizer(ctx context.Context, tcp *kamajiv1alpha1.TenantControlPlane) error {
	if controllerutil.ContainsFinalizer(tcp, kamajiv1alpha1.EncryptionFinalizer) {
		return nil
	}

	patch := finalizersPatch(tcp)
	controllerutil.AddFinalizer(tcp, kamajiv1alpha1.EncryptionFinalizer)

	return r.Client.Patch(ctx, tcp, patch)
}

func (r *Encryption) removeFinalizer(ctx context.Context, tcp *kamajiv1alpha1.TenantControlPlane) error {
	if !controllerutil.ContainsFinalizer(tcp, kamajiv1alpha1.EncryptionFinalizer) {
		return nil
	}

	patch := finalizersPatch(tcp)
	controllerutil.RemoveFinalizer(tcp, kamajiv1alpha1.EncryptionFinalizer)

	return client.IgnoreNotFound(r.Client.Patch(ctx, tcp, patch))
}

// forget cleans up a Tenant Control Plane that never had, or no longer has, anything to track.
func (r *Encryption) forget(ctx context.Context, tcp *kamajiv1alpha1.TenantControlPlane) error {
	encryption.ForgetStatus(tcp.GetNamespace(), tcp.GetName())

	if err := r.pruneConfigSecrets(ctx, tcp); err != nil {
		return err
	}

	if meta.FindStatusCondition(tcp.Status.Conditions, kamajiv1alpha1.TenantControlPlaneConditionEncryptionReadyType) != nil {
		if err := r.writeStatus(ctx, tcp, nil, encryption.ConditionInput{}); err != nil {
			return err
		}
	}

	return r.removeFinalizer(ctx, tcp)
}

// recordTransition emits the events and the metrics of a transition.
func (r *Encryption) recordTransition(tcp *kamajiv1alpha1.TenantControlPlane, previous *kamajiv1alpha1.EncryptionStatus, out encryption.Output, observation encryptionObservation, now time.Time) {
	encryption.RecordStatus(tcp.GetNamespace(), tcp.GetName(), out.Status, now)

	if out.AddedKey != "" {
		r.event(tcp, corev1.EventTypeNormal, encryption.EventKeyGenerated, encryptionActionGenerate, "generated the encryption key "+out.AddedKey)
	}

	if out.PromotedKey != "" {
		r.event(tcp, corev1.EventTypeNormal, encryption.EventKeyPromoted, encryptionActionPromote, "new data is encrypted with the key "+out.PromotedKey)
	}

	if len(out.RetiredKeys) > 0 {
		r.event(tcp, corev1.EventTypeNormal, encryption.EventKeyRetired, encryptionActionRetire, "retired the encryption keys "+strings.Join(out.RetiredKeys, ", "))
	}

	if len(out.PurgedKeys) > 0 {
		r.event(tcp, corev1.EventTypeNormal, encryption.EventKeyPurged, encryptionActionPurge, "purged the encryption keys "+strings.Join(out.PurgedKeys, ", "))
	}

	if observation.rewriteDone && out.Status != nil && out.Status.Rewrite != nil {
		r.event(tcp, corev1.EventTypeWarning, encryption.EventRewriteBlocked, encryptionActionRewrite,
			fmt.Sprintf("objects could not be rewritten, retrying: %v", out.Status.Rewrite.FailedRefs))
	}

	if !out.PhaseChanged || previous == nil {
		return
	}

	r.recordPhaseChange(tcp, previous, out.Status, now)
}

func (r *Encryption) recordPhaseChange(tcp *kamajiv1alpha1.TenantControlPlane, previous, next *kamajiv1alpha1.EncryptionStatus, now time.Time) {
	nextPhase := kamajiv1alpha1.EncryptionPhaseDisabled
	if next != nil {
		nextPhase = next.Phase
	}

	switch {
	case encryption.IsRewriting(nextPhase):
		r.event(tcp, corev1.EventTypeNormal, encryption.EventRewriteStarted, encryptionActionRewrite, fmt.Sprintf("rewriting %v", next.Resources))
	case encryption.IsRewriting(previous.Phase):
		r.event(tcp, corev1.EventTypeNormal, encryption.EventRewriteCompleted, encryptionActionRewrite, fmt.Sprintf("rewrote %v", previous.Resources))
	case nextPhase == kamajiv1alpha1.EncryptionPhaseDisabled:
		r.event(tcp, corev1.EventTypeNormal, encryption.EventDisabled, encryptionActionDisable, "data at rest is stored in plaintext")
	}

	if previous.Flow != "" && previous.FlowStartTime != nil && (next == nil || next.Flow == "") {
		encryption.RecordFlowCompleted(previous.Flow, previous.FlowStartTime.Time, now)
	}
}

func (r *Encryption) event(tcp *kamajiv1alpha1.TenantControlPlane, eventType, reason, action, note string) {
	if r.Recorder == nil {
		return
	}

	r.Recorder.Eventf(tcp, nil, eventType, reason, action, note)
}

// pruneStaleConfigs runs once every replica runs the current configuration, keeping it and the next one:
// during a rollout, the old replicas may still need theirs to restart.
func (r *Encryption) pruneStaleConfigs(ctx context.Context, tcp *kamajiv1alpha1.TenantControlPlane, previous, next *kamajiv1alpha1.EncryptionStatus, observation *encryptionObservation) error {
	var current, desired string

	if previous != nil {
		current = previous.ConfigChecksum
		if slices.Contains(encryptionBarrierPhases, previous.Phase) && !observation.barrier.Met {
			return nil
		}
	}

	if next != nil {
		desired = next.ConfigChecksum
	}

	return r.pruneConfigSecrets(ctx, tcp, current, desired)
}
