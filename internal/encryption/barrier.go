// Copyright 2022 Clastix Labs
// SPDX-License-Identifier: Apache-2.0

package encryption

import (
	"context"
	"fmt"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	kamajiv1alpha1 "github.com/clastix/kamaji/api/v1alpha1"
	"github.com/clastix/kamaji/internal/constants"
)

const deploymentComponent = "deployment"

// BarrierResult reports whether every replica runs the target configuration.
type BarrierResult struct {
	Met bool
	// ControlPlaneDown means there are no replicas to wait for, e.g. a sleeping control plane.
	ControlPlaneDown bool
	Message          string
}

// BarrierParams describes the rollout to check.
type BarrierParams struct {
	Deployment *appsv1.Deployment
	// Reader lists the control plane Pods, which are not cached.
	Reader         client.Reader
	TenantName     string
	TargetChecksum string
}

// CheckBarrier verifies that every replica runs the target configuration, old replicas included.
func CheckBarrier(ctx context.Context, params BarrierParams) (BarrierResult, error) {
	deployment := params.Deployment
	if deployment == nil {
		return BarrierResult{ControlPlaneDown: true, Message: "the control plane Deployment does not exist yet"}, nil
	}

	replicas := int32(1)
	if deployment.Spec.Replicas != nil {
		replicas = *deployment.Spec.Replicas
	}

	if replicas == 0 {
		return BarrierResult{ControlPlaneDown: true, Message: "the control plane is scaled to zero"}, nil
	}

	if deployment.Status.ObservedGeneration < deployment.Generation {
		return BarrierResult{Message: "the control plane Deployment is not observed yet"}, nil
	}

	var pods corev1.PodList
	// Pods are not cached by the manager: listing the ones of a single Tenant Control Plane.
	if err := params.Reader.List(ctx, &pods, client.InNamespace(deployment.Namespace), client.MatchingLabels{
		constants.ControlPlaneLabelKey:      params.TenantName,
		constants.ControlPlaneLabelResource: deploymentComponent,
	}); err != nil {
		return BarrierResult{}, fmt.Errorf("cannot list the control plane pods: %w", err)
	}

	return evaluatePods(pods.Items, replicas, params.TargetChecksum), nil
}

func evaluatePods(pods []corev1.Pod, replicas int32, target string) BarrierResult {
	var serving int32

	for _, pod := range pods {
		if pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed {
			continue
		}

		if pod.DeletionTimestamp != nil {
			return BarrierResult{Message: fmt.Sprintf("pod %s is terminating", pod.Name)}
		}

		if pod.Annotations[kamajiv1alpha1.EncryptionConfigChecksumAnnotation] != target {
			return BarrierResult{Message: fmt.Sprintf("pod %s runs a previous encryption configuration", pod.Name)}
		}

		if !isPodReady(pod) {
			return BarrierResult{Message: fmt.Sprintf("pod %s is not ready", pod.Name)}
		}

		serving++
	}

	if serving != replicas {
		return BarrierResult{Message: fmt.Sprintf("%d of %d replicas run the encryption configuration", serving, replicas)}
	}

	return BarrierResult{Met: true}
}

func isPodReady(pod corev1.Pod) bool {
	for _, condition := range pod.Status.Conditions {
		if condition.Type == corev1.PodReady {
			return condition.Status == corev1.ConditionTrue
		}
	}

	return false
}
