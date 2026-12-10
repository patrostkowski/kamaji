// Copyright 2022 Clastix Labs
// SPDX-License-Identifier: Apache-2.0

package encryption

import (
	"context"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	kamajiv1alpha1 "github.com/clastix/kamaji/api/v1alpha1"
	"github.com/clastix/kamaji/internal/constants"
)

const (
	barrierTenant   = "tenant-00"
	barrierChecksum = "abc"
)

func barrierPod(name, checksum string, ready bool) *corev1.Pod {
	status := corev1.ConditionFalse
	if ready {
		status = corev1.ConditionTrue
	}

	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:        name,
			Namespace:   "default",
			Labels:      map[string]string{constants.ControlPlaneLabelKey: barrierTenant, constants.ControlPlaneLabelResource: deploymentComponent},
			Annotations: map[string]string{kamajiv1alpha1.EncryptionConfigChecksumAnnotation: checksum},
		},
		Status: corev1.PodStatus{
			Phase:      corev1.PodRunning,
			Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: status}},
		},
	}
}

func barrierDeployment(replicas int32) *appsv1.Deployment {
	return &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: barrierTenant, Namespace: "default", Generation: 2},
		Spec:       appsv1.DeploymentSpec{Replicas: ptr.To(replicas)},
		Status:     appsv1.DeploymentStatus{ObservedGeneration: 2},
	}
}

func checkBarrier(deployment *appsv1.Deployment, pods ...*corev1.Pod) BarrierResult {
	builder := fake.NewClientBuilder()
	for _, pod := range pods {
		builder = builder.WithObjects(pod)
	}

	result, err := CheckBarrier(context.Background(), BarrierParams{
		Deployment:     deployment,
		Reader:         builder.Build(),
		TenantName:     barrierTenant,
		TargetChecksum: barrierChecksum,
	})
	Expect(err).NotTo(HaveOccurred())

	return result
}

var _ = Describe("Encryption rollout barrier", func() {
	It("is met when every replica runs the target configuration", func() {
		result := checkBarrier(barrierDeployment(2), barrierPod("a", barrierChecksum, true), barrierPod("b", barrierChecksum, true))
		Expect(result.Met).To(BeTrue())
	})

	It("waits for a missing Deployment or a scaled down control plane", func() {
		Expect(checkBarrier(nil).ControlPlaneDown).To(BeTrue())
		Expect(checkBarrier(barrierDeployment(0)).ControlPlaneDown).To(BeTrue())
	})

	It("waits for the Deployment to be observed", func() {
		deployment := barrierDeployment(1)
		deployment.Status.ObservedGeneration = 1
		Expect(checkBarrier(deployment, barrierPod("a", barrierChecksum, true)).Met).To(BeFalse())
	})

	It("waits for replicas running a previous configuration", func() {
		Expect(checkBarrier(barrierDeployment(2), barrierPod("a", barrierChecksum, true), barrierPod("b", "old", true)).Met).To(BeFalse())
	})

	It("waits for replicas not ready yet", func() {
		Expect(checkBarrier(barrierDeployment(1), barrierPod("a", barrierChecksum, false)).Met).To(BeFalse())
	})

	It("waits for missing replicas", func() {
		Expect(checkBarrier(barrierDeployment(2), barrierPod("a", barrierChecksum, true)).Met).To(BeFalse())
	})

	It("waits for terminating replicas, they may still serve requests", func() {
		pods := []corev1.Pod{*barrierPod("a", barrierChecksum, true), *barrierPod("b", barrierChecksum, true)}
		pods[1].DeletionTimestamp = ptr.To(metav1.NewTime(time.Now()))
		Expect(evaluatePods(pods, 1, barrierChecksum).Met).To(BeFalse())
	})

	It("ignores completed pods", func() {
		evicted := barrierPod("evicted", "old", false)
		evicted.Status.Phase = corev1.PodFailed
		Expect(checkBarrier(barrierDeployment(1), barrierPod("a", barrierChecksum, true), evicted).Met).To(BeTrue())
	})

	It("matches pods without the annotation once the configuration is removed", func() {
		pod := barrierPod("a", "", true)
		delete(pod.Annotations, kamajiv1alpha1.EncryptionConfigChecksumAnnotation)
		Expect(evaluatePods([]corev1.Pod{*pod}, 1, "").Met).To(BeTrue())
	})
})
