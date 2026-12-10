// Copyright 2022 Clastix Labs
// SPDX-License-Identifier: Apache-2.0

package e2e

import (
	"context"
	"maps"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	kamajiv1alpha1 "github.com/clastix/kamaji/api/v1alpha1"
	"github.com/clastix/kamaji/internal/constants"
	"github.com/clastix/kamaji/internal/encryption"
)

const (
	encryptionOwnerName    = "tcp-encryption-owner"
	encryptionOwnerPort    = 31455
	encryptionOwnerSecrets = 5
	encryptionOwnerProbe   = "e2e-owner-0"
)

var _ = Describe("Encryption at rest keys ownership", Ordered, Label(encryptionLabel), func() {
	ctx := context.Background()

	var (
		tcp       *kamajiv1alpha1.TenantControlPlane
		firstKey  string
		secondKey string
	)

	keysSecretKey := types.NamespacedName{Namespace: "default", Name: encryption.KeysSecretName(encryptionOwnerName)}

	createEncrypted := func() {
		tcp = newEncryptionTCP(encryptionOwnerName, encryptionOwnerPort, 1)
		tcp.Spec.Security.Encryption = &kamajiv1alpha1.EncryptionSpec{}
		Expect(k8sClient.Create(ctx, tcp)).To(Succeed())
	}

	deleteTCP := func() types.UID {
		Expect(k8sClient.Get(ctx, types.NamespacedName{Name: tcp.GetName(), Namespace: tcp.GetNamespace()}, tcp)).To(Succeed())
		uid := tcp.GetUID()

		Expect(k8sClient.Delete(ctx, tcp)).To(Succeed())
		Eventually(func() bool {
			return apierrors.IsNotFound(k8sClient.Get(ctx, types.NamespacedName{Name: tcp.GetName(), Namespace: tcp.GetNamespace()}, &kamajiv1alpha1.TenantControlPlane{}))
		}).WithTimeout(5 * time.Minute).WithPolling(5 * time.Second).Should(BeTrue())

		return uid
	}

	readyWithNewKey := func(previous ...string) string {
		status := EncryptionStatusMustReach(tcp, func(status *kamajiv1alpha1.EncryptionStatus) bool {
			return status.Phase == kamajiv1alpha1.EncryptionPhaseReady
		})
		Expect(previous).NotTo(ContainElement(status.PrimaryKey), "a TenantControlPlane must never use keys generated for another one")

		return status.PrimaryKey
	}

	AfterAll(func() {
		if tcp != nil {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, tcp))).To(Succeed())
			Eventually(func() bool {
				return apierrors.IsNotFound(k8sClient.Get(ctx, types.NamespacedName{Name: tcp.GetName(), Namespace: tcp.GetNamespace()}, &kamajiv1alpha1.TenantControlPlane{}))
			}).WithTimeout(5 * time.Minute).WithPolling(5 * time.Second).Should(BeTrue())
		}

		deleteEncryptionKeys(encryptionOwnerName)
	})

	It("enables encryption on a TenantControlPlane created with it", func() {
		createEncrypted()
		firstKey = readyWithNewKey()

		createTenantSecrets(TenantClientset(tcp), "e2e-owner", encryptionOwnerSecrets)

		scan := RawDatastoreScan(tcp, "secrets")
		Expect(scan.Plaintext).To(BeZero())
		Expect(scan.ByKey).To(HaveKey(firstKey))
		Expect(scan.ByKey).To(HaveLen(1))
	})

	It("recovers a lost status from its own keys", func() {
		Expect(k8sClient.Get(ctx, types.NamespacedName{Name: tcp.GetName(), Namespace: tcp.GetNamespace()}, tcp)).To(Succeed())
		patch := client.MergeFrom(tcp.DeepCopy())
		tcp.Status.Security.Encryption = nil
		Expect(k8sClient.Status().Patch(ctx, tcp, patch)).To(Succeed())

		status := EncryptionStatusMustReach(tcp, func(status *kamajiv1alpha1.EncryptionStatus) bool {
			return status.Phase == kamajiv1alpha1.EncryptionPhaseReady
		})
		Expect(status.PrimaryKey).To(Equal(firstKey), "recovery keeps the keys of the TenantControlPlane")
		Expect(status.Keys).To(HaveLen(1), "recovery generates no key")

		secret, err := TenantClientset(tcp).CoreV1().Secrets(encryptionTenantNamespace).Get(ctx, encryptionOwnerProbe, metav1.GetOptions{})
		Expect(err).NotTo(HaveOccurred())
		Expect(string(secret.Data["password"])).To(Equal("s3cr3t"))
	})

	It("archives the keys on deletion, a recreated TenantControlPlane gets fresh ones", func() {
		uid := deleteTCP()

		Expect(apierrors.IsNotFound(k8sClient.Get(ctx, keysSecretKey, &corev1.Secret{}))).To(BeTrue(), "the keys Secret name must be freed")

		var archived corev1.Secret
		Expect(k8sClient.Get(ctx, types.NamespacedName{Namespace: "default", Name: encryption.OrphanKeysSecretName(encryptionOwnerName, string(uid))}, &archived)).To(Succeed())
		Expect(archived.Annotations).To(HaveKey(kamajiv1alpha1.EncryptionOrphanedAtAnnotation))
		Expect(archived.Labels).To(HaveKeyWithValue(kamajiv1alpha1.EncryptionKeysLabel, "true"))
		Expect(archived.Data).To(HaveKey(firstKey))

		createEncrypted()
		secondKey = readyWithNewKey(firstKey)

		Expect(RawDatastoreScan(tcp, "secrets").ByKey).NotTo(HaveKey(firstKey))
	})

	It("never uses the keys Secret of another TenantControlPlane", func() {
		uid := deleteTCP()

		By("planting the archived keys under the name the next TenantControlPlane uses")
		var archived corev1.Secret
		Expect(k8sClient.Get(ctx, types.NamespacedName{Namespace: "default", Name: encryption.OrphanKeysSecretName(encryptionOwnerName, string(uid))}, &archived)).To(Succeed())

		foreign := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Name:        keysSecretKey.Name,
				Namespace:   keysSecretKey.Namespace,
				Labels:      map[string]string{constants.ControlPlaneLabelKey: encryptionOwnerName, kamajiv1alpha1.EncryptionKeysLabel: "true", constants.ControlPlaneLabelResource: "encryption-keys"},
				Annotations: map[string]string{kamajiv1alpha1.EncryptionOwnerUIDAnnotation: string(uid)},
			},
			Data: maps.Clone(archived.Data),
		}
		Expect(k8sClient.Create(ctx, foreign)).To(Succeed())

		createEncrypted()

		Eventually(func() string {
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: tcp.GetName(), Namespace: tcp.GetNamespace()}, tcp)).To(Succeed())
			if condition := meta.FindStatusCondition(tcp.Status.Conditions, kamajiv1alpha1.TenantControlPlaneConditionEncryptionReadyType); condition != nil {
				return condition.Reason
			}

			return ""
		}).WithTimeout(5 * time.Minute).WithPolling(5 * time.Second).Should(Equal(kamajiv1alpha1.EncryptionReasonKeysSecretConflict))
		Expect(tcp.EncryptionStatus()).To(BeNil(), "no flow may start with foreign keys")

		var untouched corev1.Secret
		Expect(k8sClient.Get(ctx, keysSecretKey, &untouched)).To(Succeed())
		Expect(untouched.Annotations).To(HaveKeyWithValue(kamajiv1alpha1.EncryptionOwnerUIDAnnotation, string(uid)))
		Expect(untouched.Data).To(Equal(foreign.Data))

		By("removing the foreign keys Secret, the TenantControlPlane gets fresh keys")
		Expect(k8sClient.Delete(ctx, foreign)).To(Succeed())
		readyWithNewKey(firstKey, secondKey)
	})
})
