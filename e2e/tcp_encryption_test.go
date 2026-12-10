// Copyright 2022 Clastix Labs
// SPDX-License-Identifier: Apache-2.0

package e2e

import (
	"context"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	pointer "k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	kamajiv1alpha1 "github.com/clastix/kamaji/api/v1alpha1"
	"github.com/clastix/kamaji/internal/constants"
	"github.com/clastix/kamaji/internal/encryption"
)

const (
	encryptionTenantNamespace = "default"
	encryptionBefore          = "e2e-before-encryption"
	encryptionBlocked         = "e2e-blocked"
	encryptionPolicy          = "e2e-block-secret-updates"
)

func encryptionTenantSecret(name string) *corev1.Secret {
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: encryptionTenantNamespace},
		StringData: map[string]string{"password": "s3cr3t"},
	}
}

func primaryKeyIs(name string) func(*kamajiv1alpha1.EncryptionStatus) bool {
	return func(status *kamajiv1alpha1.EncryptionStatus) bool {
		return status.Phase == kamajiv1alpha1.EncryptionPhaseReady && status.PrimaryKey == name
	}
}

func keyState(status *kamajiv1alpha1.EncryptionStatus, name string) kamajiv1alpha1.EncryptionKeyState {
	for _, key := range status.Keys {
		if key.Name == name {
			return key.State
		}
	}

	return ""
}

func requestRotation(tcp *kamajiv1alpha1.TenantControlPlane) {
	var keys corev1.Secret
	Expect(k8sClient.Get(context.Background(), types.NamespacedName{Namespace: tcp.GetNamespace(), Name: encryption.KeysSecretName(tcp.GetName())}, &keys)).To(Succeed())

	patch := client.MergeFrom(keys.DeepCopy())
	if keys.Annotations == nil {
		keys.Annotations = map[string]string{}
	}
	keys.Annotations[kamajiv1alpha1.EncryptionRotateAnnotation] = ""
	Expect(k8sClient.Patch(context.Background(), &keys, patch)).To(Succeed())
}

// blockSecretUpdates rejects any update of the blocked Secret, as a tenant policy engine would.
func blockSecretUpdates(ctx context.Context, tenant kubernetes.Interface) {
	policy := &admissionregistrationv1.ValidatingAdmissionPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: encryptionPolicy},
		Spec: admissionregistrationv1.ValidatingAdmissionPolicySpec{
			FailurePolicy: pointer.To(admissionregistrationv1.Fail),
			MatchConstraints: &admissionregistrationv1.MatchResources{
				ResourceRules: []admissionregistrationv1.NamedRuleWithOperations{{
					RuleWithOperations: admissionregistrationv1.RuleWithOperations{
						Operations: []admissionregistrationv1.OperationType{admissionregistrationv1.Update},
						Rule:       admissionregistrationv1.Rule{APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"secrets"}},
					},
				}},
			},
			Validations: []admissionregistrationv1.Validation{{Expression: "object.metadata.name != '" + encryptionBlocked + "'"}},
		},
	}
	binding := &admissionregistrationv1.ValidatingAdmissionPolicyBinding{
		ObjectMeta: metav1.ObjectMeta{Name: encryptionPolicy},
		Spec: admissionregistrationv1.ValidatingAdmissionPolicyBindingSpec{
			PolicyName:        encryptionPolicy,
			ValidationActions: []admissionregistrationv1.ValidationAction{admissionregistrationv1.Deny},
		},
	}

	_, err := tenant.AdmissionregistrationV1().ValidatingAdmissionPolicies().Create(ctx, policy, metav1.CreateOptions{})
	Expect(err).NotTo(HaveOccurred())
	_, err = tenant.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Create(ctx, binding, metav1.CreateOptions{})
	Expect(err).NotTo(HaveOccurred())
}

var _ = Describe("Encryption at rest of a TenantControlPlane", Ordered, Label(encryptionLabel), func() {
	ctx := context.Background()

	var tcp *kamajiv1alpha1.TenantControlPlane

	var (
		tenant     kubernetes.Interface
		primaryKey string
	)

	BeforeAll(func() {
		tcp = newEncryptionTCP("tcp-encryption", 31453, 1)
		Expect(k8sClient.Create(ctx, tcp)).To(Succeed())
		StatusMustEqualTo(tcp, kamajiv1alpha1.VersionReady)

		tenant = TenantClientset(tcp)
		// The admin RBAC binding is created by the kubeadm phases, after the TenantControlPlane reports Ready.
		for _, name := range []string{encryptionBefore, encryptionBlocked} {
			Eventually(func() error {
				_, err := tenant.CoreV1().Secrets(encryptionTenantNamespace).Create(ctx, encryptionTenantSecret(name), metav1.CreateOptions{})

				return client.IgnoreAlreadyExists(err)
			}).WithTimeout(5 * time.Minute).WithPolling(5 * time.Second).Should(Succeed())
		}
	})

	AfterAll(func() {
		Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, tcp))).To(Succeed())
		// The keys outlive the TenantControlPlane on purpose, archived for backups: removing them once the test is over.
		Eventually(func() error {
			return k8sClient.DeleteAllOf(ctx, &corev1.Secret{}, client.InNamespace(tcp.GetNamespace()), client.MatchingLabels{
				constants.ControlPlaneLabelKey:     tcp.GetName(),
				kamajiv1alpha1.EncryptionKeysLabel: "true",
			})
		}).WithTimeout(time.Minute).Should(Succeed())
	})

	It("encrypts the existing data once enabled", func() {
		Expect(strings.HasPrefix(RawDatastoreSecret(tcp, encryptionTenantNamespace, encryptionBefore), PlaintextPrefix)).To(BeTrue())

		Expect(k8sClient.Get(ctx, types.NamespacedName{Name: tcp.GetName(), Namespace: tcp.GetNamespace()}, tcp)).To(Succeed())
		patch := client.MergeFrom(tcp.DeepCopy())
		tcp.Spec.Security.Encryption = &kamajiv1alpha1.EncryptionSpec{}
		Expect(k8sClient.Patch(ctx, tcp, patch)).To(Succeed())

		status := EncryptionStatusMustReach(tcp, func(status *kamajiv1alpha1.EncryptionStatus) bool {
			return status.Phase == kamajiv1alpha1.EncryptionPhaseReady
		})
		primaryKey = status.PrimaryKey
		Expect(status.Resources).To(Equal([]string{"secrets"}))

		raw := RawDatastoreSecret(tcp, encryptionTenantNamespace, encryptionBefore)
		Expect(raw).To(HavePrefix(SecretboxPrefix + primaryKey + ":"))

		secret, err := tenant.CoreV1().Secrets(encryptionTenantNamespace).Get(ctx, encryptionBefore, metav1.GetOptions{})
		Expect(err).NotTo(HaveOccurred())
		Expect(string(secret.Data["password"])).To(Equal("s3cr3t"))
	})

	It("rotates the key on request and retires the old one", func() {
		requestRotation(tcp)

		status := EncryptionStatusMustReach(tcp, func(status *kamajiv1alpha1.EncryptionStatus) bool {
			return status.Phase == kamajiv1alpha1.EncryptionPhaseReady && status.PrimaryKey != primaryKey
		})
		Expect(keyState(status, primaryKey)).To(Equal(kamajiv1alpha1.EncryptionKeyRetired))
		Expect(status.LastRotationTime).NotTo(BeNil())

		Expect(RawDatastoreSecret(tcp, encryptionTenantNamespace, encryptionBefore)).To(HavePrefix(SecretboxPrefix + status.PrimaryKey + ":"))
		primaryKey = status.PrimaryKey
	})

	It("keeps the old key while a tenant policy blocks the rewrite", func() {
		blockSecretUpdates(ctx, tenant)
		requestRotation(tcp)

		Eventually(func() string {
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: tcp.GetName(), Namespace: tcp.GetNamespace()}, tcp)).To(Succeed())

			for _, condition := range tcp.Status.Conditions {
				if condition.Type == kamajiv1alpha1.TenantControlPlaneConditionEncryptionReadyType {
					return condition.Reason
				}
			}

			return ""
		}).WithTimeout(10 * time.Minute).WithPolling(5 * time.Second).Should(Equal(kamajiv1alpha1.EncryptionReasonRewriteBlocked))
		Expect(keyState(tcp.EncryptionStatus(), primaryKey)).To(Equal(kamajiv1alpha1.EncryptionKeyActive))

		By("removing the blocking policy")
		Expect(tenant.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Delete(ctx, encryptionPolicy, metav1.DeleteOptions{})).To(Succeed())
		Expect(tenant.AdmissionregistrationV1().ValidatingAdmissionPolicies().Delete(ctx, encryptionPolicy, metav1.DeleteOptions{})).To(Succeed())

		status := EncryptionStatusMustReach(tcp, func(status *kamajiv1alpha1.EncryptionStatus) bool {
			return status.Phase == kamajiv1alpha1.EncryptionPhaseReady && status.PrimaryKey != primaryKey
		})
		Expect(keyState(status, primaryKey)).To(Equal(kamajiv1alpha1.EncryptionKeyRetired))
		Expect(RawDatastoreSecret(tcp, encryptionTenantNamespace, encryptionBlocked)).To(HavePrefix(SecretboxPrefix + status.PrimaryKey + ":"))
	})

	It("decrypts the data before removing the configuration", func() {
		Expect(k8sClient.Get(ctx, types.NamespacedName{Name: tcp.GetName(), Namespace: tcp.GetNamespace()}, tcp)).To(Succeed())
		patch := client.MergeFrom(tcp.DeepCopy())
		tcp.Spec.Security.Encryption = nil
		Expect(k8sClient.Patch(ctx, tcp, patch)).To(Succeed())

		status := EncryptionStatusMustReach(tcp, func(status *kamajiv1alpha1.EncryptionStatus) bool {
			return status.Phase == kamajiv1alpha1.EncryptionPhaseDisabled
		})
		for _, key := range status.Keys {
			Expect(key.State).To(Equal(kamajiv1alpha1.EncryptionKeyRetired))
		}

		Expect(strings.HasPrefix(RawDatastoreSecret(tcp, encryptionTenantNamespace, encryptionBefore), PlaintextPrefix)).To(BeTrue())

		var deployment appsv1.Deployment
		Expect(k8sClient.Get(ctx, types.NamespacedName{Name: tcp.GetName(), Namespace: tcp.GetNamespace()}, &deployment)).To(Succeed())
		for _, container := range deployment.Spec.Template.Spec.Containers {
			for _, arg := range container.Args {
				Expect(arg).NotTo(HavePrefix("--encryption-provider-config"))
			}
		}
	})
})
