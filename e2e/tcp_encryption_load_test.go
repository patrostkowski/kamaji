// Copyright 2022 Clastix Labs
// SPDX-License-Identifier: Apache-2.0

package e2e

import (
	"context"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"sigs.k8s.io/controller-runtime/pkg/client"

	kamajiv1alpha1 "github.com/clastix/kamaji/api/v1alpha1"
	"github.com/clastix/kamaji/internal/encryption"
)

const (
	encryptionLoadName    = "tcp-encryption-load"
	encryptionLoadPort    = 31454
	encryptionLoadSecrets = 300

	encryptionLoadRetention = 2 * time.Minute

	kamajiControllerSelector = "app.kubernetes.io/component=controller-manager"
)

// restartKamaji deletes the Kamaji controller Pods, the Deployment starts new ones.
func restartKamaji() {
	clientset, err := kubernetes.NewForConfig(cfg)
	Expect(err).NotTo(HaveOccurred())

	Expect(clientset.CoreV1().Pods(kamajiNamespace).DeleteCollection(context.Background(), metav1.DeleteOptions{}, metav1.ListOptions{
		LabelSelector: kamajiControllerSelector,
	})).To(Succeed())
}

var _ = Describe("Encryption at rest of a TenantControlPlane under load", Ordered, Label(encryptionLabel, encryptionSlowLabel), func() {
	ctx := context.Background()

	var (
		tcp        *kamajiv1alpha1.TenantControlPlane
		traffic    *TenantTraffic
		primaryKey string
	)

	BeforeAll(func() {
		tcp = newEncryptionTCP(encryptionLoadName, encryptionLoadPort, 3)
		Expect(k8sClient.Create(ctx, tcp)).To(Succeed())
		StatusMustEqualTo(tcp, kamajiv1alpha1.VersionReady)

		tenant := TenantClientset(tcp)
		By("creating Secrets spanning several rewrite pages")
		createTenantSecrets(tenant, "e2e-load", encryptionLoadSecrets)

		By("reading and writing Secrets continuously through every replica")
		traffic = StartTenantTraffic(tenant)
	})

	AfterAll(func() {
		if traffic != nil {
			traffic.Stop()
		}

		Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, tcp))).To(Succeed())
		Eventually(func() bool {
			return apierrors.IsNotFound(k8sClient.Get(ctx, types.NamespacedName{Name: tcp.GetName(), Namespace: tcp.GetNamespace()}, &kamajiv1alpha1.TenantControlPlane{}))
		}).WithTimeout(5 * time.Minute).WithPolling(5 * time.Second).Should(BeTrue())
		deleteEncryptionKeys(tcp.GetName())
	})

	It("encrypts every object, every replica reading every value meanwhile", func() {
		setEncryption(tcp, &kamajiv1alpha1.EncryptionSpec{
			Rotation: kamajiv1alpha1.EncryptionRotation{RetiredKeyRetention: &metav1.Duration{Duration: encryptionLoadRetention}},
		})

		status := EncryptionStatusMustReach(tcp, func(status *kamajiv1alpha1.EncryptionStatus) bool {
			return status.Phase == kamajiv1alpha1.EncryptionPhaseReady
		})
		primaryKey = status.PrimaryKey

		scan := RawDatastoreScan(tcp, "secrets")
		Expect(scan.Plaintext).To(BeZero(), "no Secret may be left in plaintext")
		Expect(scan.Other).To(BeZero())
		Expect(scan.ByKey).To(HaveLen(1))
		Expect(scan.ByKey[primaryKey]).To(BeNumerically(">=", encryptionLoadSecrets))

		Expect(traffic.Operations()).To(BeNumerically(">", 0))
		Expect(traffic.TransformErrors()).To(BeEmpty())
	})

	It("rotates every object, surviving a restart of Kamaji during the rewrite", func() {
		previousKey := primaryKey
		requestRotation(tcp)

		status := EncryptionStatusMustReach(tcp, func(status *kamajiv1alpha1.EncryptionStatus) bool {
			return status.Phase == kamajiv1alpha1.EncryptionPhaseRewritingData || (status.Phase == kamajiv1alpha1.EncryptionPhaseReady && status.PrimaryKey != previousKey)
		})
		if status.Phase == kamajiv1alpha1.EncryptionPhaseRewritingData {
			By("restarting Kamaji in the middle of the rewrite")
			restartKamaji()
		}

		status = EncryptionStatusMustReach(tcp, func(status *kamajiv1alpha1.EncryptionStatus) bool {
			return status.Phase == kamajiv1alpha1.EncryptionPhaseReady && status.PrimaryKey != previousKey
		})
		primaryKey = status.PrimaryKey
		Expect(keyState(status, previousKey)).To(Equal(kamajiv1alpha1.EncryptionKeyRetired))

		scan := RawDatastoreScan(tcp, "secrets")
		Expect(scan.Plaintext).To(BeZero())
		Expect(scan.ByKey).To(HaveLen(1), "no value may be left under the retired key")
		Expect(scan.ByKey[primaryKey]).To(BeNumerically(">=", encryptionLoadSecrets))

		Expect(traffic.TransformErrors()).To(BeEmpty())
	})

	It("purges the retired key without rolling the control plane out", func() {
		status := EncryptionStatusMustReach(tcp, func(*kamajiv1alpha1.EncryptionStatus) bool { return true })

		var retired string
		for _, key := range status.Keys {
			if key.State == kamajiv1alpha1.EncryptionKeyRetired {
				retired = key.Name
			}
		}
		Expect(retired).NotTo(BeEmpty())

		rollouts := deploymentReplicaSets(tcp)

		EncryptionStatusMustReach(tcp, func(status *kamajiv1alpha1.EncryptionStatus) bool {
			return keyState(status, retired) == ""
		})

		var keys corev1.Secret
		Expect(k8sClient.Get(ctx, types.NamespacedName{Namespace: tcp.GetNamespace(), Name: encryption.KeysSecretName(tcp.GetName())}, &keys)).To(Succeed())
		Expect(keys.Data).NotTo(HaveKey(retired))
		Expect(deploymentReplicaSets(tcp)).To(ConsistOf(rollouts), "purging a retired key must not roll the control plane out")
	})

	It("decrypts every object, every replica reading every value meanwhile", func() {
		setEncryption(tcp, nil)

		EncryptionStatusMustReach(tcp, func(status *kamajiv1alpha1.EncryptionStatus) bool {
			return status.Phase == kamajiv1alpha1.EncryptionPhaseDisabled
		})

		scan := RawDatastoreScan(tcp, "secrets")
		Expect(scan.ByKey).To(BeEmpty(), "no Secret may be left encrypted")
		Expect(scan.Plaintext).To(BeNumerically(">=", encryptionLoadSecrets))

		Expect(traffic.TransformErrors()).To(BeEmpty())
	})
})
