// Copyright 2022 Clastix Labs
// SPDX-License-Identifier: Apache-2.0

package encryption

import (
	"slices"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	kamajiv1alpha1 "github.com/clastix/kamaji/api/v1alpha1"
)

// Input is everything a transition depends on, gathered by the controller.
type Input struct {
	// Spec is nil when encryption is not requested.
	Spec *kamajiv1alpha1.EncryptionSpec
	// Status is nil when encryption was never enabled.
	Status     *kamajiv1alpha1.EncryptionStatus
	Generation int64
	Now        time.Time
	// NewKeyName is used when the transition generates a key.
	NewKeyName string
	// RotateRequested reports a pending rotate annotation on the keys Secret.
	RotateRequested bool
	// BarrierMet reports every replica runs the configuration of the current phase.
	BarrierMet bool
	// RewriteDone reports the current rewrite pass reached its end.
	RewriteDone bool
}

// Output is the next status and the side effects the controller must apply.
type Output struct {
	// Status is nil when nothing is left to track.
	Status *kamajiv1alpha1.EncryptionStatus
	// AddedKey must be generated and stored before the status is written.
	AddedKey string
	// PromotedKey became the primary key.
	PromotedKey string
	// RetiredKeys left the configuration.
	RetiredKeys []string
	// PurgedKeys must be deleted from the keys Secret.
	PurgedKeys []string
	// RotateConsumed means the rotate annotation must be marked as accepted.
	RotateConsumed bool
	// PhaseChanged reports a transition.
	PhaseChanged bool
}

var identityReader = kamajiv1alpha1.EncryptionReader{Type: kamajiv1alpha1.EncryptionProviderIdentity}

// Next computes one transition of the encryption state machine.
//
// Every flow migrates the data from the current readers to a target reader, in four steps each waiting for
// every replica: the target is added as a reader, then promoted to encrypt, the data is rewritten, then the
// other readers are retired. Enable targets a new key, a rotation another key, a disable identity.
func Next(in Input) Output {
	status := in.Status.DeepCopy()
	if status == nil {
		status = &kamajiv1alpha1.EncryptionStatus{Phase: kamajiv1alpha1.EncryptionPhaseDisabled}
	}

	out := Output{}
	previous := status.Phase

	if in.Spec != nil && in.Spec.Rotation.RetiredKeyRetention != nil {
		status.RetiredKeyRetention = in.Spec.Rotation.RetiredKeyRetention.DeepCopy()
	}

	queueRotation(status, in, &out)
	advance(status, in, &out)
	refreshPurgeTimes(status)
	purge(status, in.Now, &out)

	status.PrimaryKey = primaryKey(status)
	status.ObservedGeneration = in.Generation
	out.PhaseChanged = previous != status.Phase

	if status.Phase == kamajiv1alpha1.EncryptionPhaseDisabled && in.Spec == nil && len(status.Keys) == 0 {
		return out
	}

	out.Status = status

	return out
}

// queueRotation records a rotate request, dropped while disabled or disabling since enabling generates a fresh key.
func queueRotation(status *kamajiv1alpha1.EncryptionStatus, in Input, out *Output) {
	if !in.RotateRequested {
		return
	}

	out.RotateConsumed = true

	if in.Spec == nil || status.Phase == kamajiv1alpha1.EncryptionPhaseDisabled || status.Flow == kamajiv1alpha1.EncryptionFlowDisable {
		return
	}

	if !slices.Contains(status.Pending, kamajiv1alpha1.EncryptionRequestRotate) {
		status.Pending = append(status.Pending, kamajiv1alpha1.EncryptionRequestRotate)
	}
}

func advance(status *kamajiv1alpha1.EncryptionStatus, in Input, out *Output) {
	switch status.Phase {
	case kamajiv1alpha1.EncryptionPhaseDisabled:
		if in.Spec != nil {
			startFlow(status, in, out, kamajiv1alpha1.EncryptionFlowEnable)
		}
	case kamajiv1alpha1.EncryptionPhaseReady:
		advanceReady(status, in, out)
	case kamajiv1alpha1.EncryptionPhaseAddingProvider:
		if in.BarrierMet {
			promote(status, out)
		}
	case kamajiv1alpha1.EncryptionPhasePromotingProvider:
		if in.BarrierMet {
			status.Phase, status.Rewrite = kamajiv1alpha1.EncryptionPhaseRewritingData, &kamajiv1alpha1.EncryptionRewriteStatus{Pass: 1}
		}
	case kamajiv1alpha1.EncryptionPhaseRewritingData:
		if rewriteSucceeded(status, in) {
			retire(status, in.Now, out)
		}
	case kamajiv1alpha1.EncryptionPhaseRetiringProvider:
		if in.BarrierMet {
			finish(status, in.Now)
		}
	}
}

// advanceReady starts a disable when the spec is gone, or a queued rotation.
func advanceReady(status *kamajiv1alpha1.EncryptionStatus, in Input, out *Output) {
	if in.Spec == nil {
		status.Pending = nil
		startFlow(status, in, out, kamajiv1alpha1.EncryptionFlowDisable)

		return
	}

	if len(status.Pending) == 0 {
		return
	}

	status.Pending = status.Pending[1:]
	startFlow(status, in, out, kamajiv1alpha1.EncryptionFlowRotate)
}

// startFlow adds the target of the flow as the last reader, so it decrypts everywhere before encrypting anywhere.
func startFlow(status *kamajiv1alpha1.EncryptionStatus, in Input, out *Output, flow kamajiv1alpha1.EncryptionFlow) {
	now := metav1.NewTime(in.Now)

	status.FlowID++
	status.Flow = flow
	status.FlowStartTime = &now
	status.Rewrite = nil

	if len(status.Readers) == 0 {
		status.Readers = []kamajiv1alpha1.EncryptionReader{identityReader}
	}

	if flow == kamajiv1alpha1.EncryptionFlowEnable {
		status.Resources = slices.Clone(in.Spec.Resources)
	}

	target := identityReader
	if flow != kamajiv1alpha1.EncryptionFlowDisable {
		target = kamajiv1alpha1.EncryptionReader{Type: kamajiv1alpha1.EncryptionProviderSecretbox, Key: in.NewKeyName}
		status.Keys = append(status.Keys, kamajiv1alpha1.EncryptionKeyStatus{Name: in.NewKeyName, State: kamajiv1alpha1.EncryptionKeyActive, CreatedAt: now})
		out.AddedKey = in.NewKeyName
	}

	status.Target = &target
	status.Readers = append(status.Readers, target)
	status.Phase = kamajiv1alpha1.EncryptionPhaseAddingProvider
}

// promote moves the target first, so it encrypts while the previous readers still decrypt.
func promote(status *kamajiv1alpha1.EncryptionStatus, out *Output) {
	if status.Target == nil {
		return
	}

	target := *status.Target
	readers := []kamajiv1alpha1.EncryptionReader{target}

	for _, reader := range status.Readers {
		if reader != target {
			readers = append(readers, reader)
		}
	}

	status.Readers = readers
	status.Phase = kamajiv1alpha1.EncryptionPhasePromotingProvider
	out.PromotedKey = target.Key
}

// rewriteSucceeded closes a finished pass: a pass with failures starts over, keeping the readers it needs.
func rewriteSucceeded(status *kamajiv1alpha1.EncryptionStatus, in Input) bool {
	if !in.RewriteDone || status.Rewrite == nil {
		return false
	}

	if status.Rewrite.Failed > 0 {
		// The failing objects stay listed, so a blocked rewrite remains visible during the retry.
		status.Rewrite = &kamajiv1alpha1.EncryptionRewriteStatus{Pass: status.Rewrite.Pass + 1, FailedRefs: status.Rewrite.FailedRefs}

		return false
	}

	status.Rewrite = nil

	return true
}

// retire keeps the target as the only reader, every object being stored with it: the dropped keys are retired.
func retire(status *kamajiv1alpha1.EncryptionStatus, now time.Time, out *Output) {
	if status.Target == nil {
		return
	}

	status.Readers = []kamajiv1alpha1.EncryptionReader{*status.Target}
	status.Phase = kamajiv1alpha1.EncryptionPhaseRetiringProvider

	retiredAt := metav1.NewTime(now)

	for i := range status.Keys {
		if status.Keys[i].State != kamajiv1alpha1.EncryptionKeyActive || status.Keys[i].Name == status.Target.Key {
			continue
		}

		status.Keys[i].State = kamajiv1alpha1.EncryptionKeyRetired
		status.Keys[i].RetiredAt = &retiredAt
		out.RetiredKeys = append(out.RetiredKeys, status.Keys[i].Name)
	}
}

func finish(status *kamajiv1alpha1.EncryptionStatus, now time.Time) {
	switch {
	case status.Target != nil && status.Target.Type == kamajiv1alpha1.EncryptionProviderIdentity:
		status.Phase = kamajiv1alpha1.EncryptionPhaseDisabled
		status.Resources = nil
	case status.Flow == kamajiv1alpha1.EncryptionFlowRotate:
		completed := metav1.NewTime(now)
		status.LastRotationTime = &completed
		status.Phase = kamajiv1alpha1.EncryptionPhaseReady
	default:
		status.Phase = kamajiv1alpha1.EncryptionPhaseReady
	}

	status.Flow = ""
	status.FlowStartTime = nil
	status.Target = nil
}

// primaryKey is the key of the first reader, the one encrypting.
func primaryKey(status *kamajiv1alpha1.EncryptionStatus) string {
	if len(status.Readers) == 0 {
		return ""
	}

	return status.Readers[0].Key
}
