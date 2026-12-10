// Copyright 2022 Clastix Labs
// SPDX-License-Identifier: Apache-2.0

package e2e

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"slices"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	apiserverv1 "k8s.io/apiserver/pkg/apis/apiserver/v1"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/yaml"

	kamajiv1alpha1 "github.com/clastix/kamaji/api/v1alpha1"
	"github.com/clastix/kamaji/controllers/finalizers"
	"github.com/clastix/kamaji/internal/encryption"
)

const (
	encryptionRestoreName    = "tcp-encryption-restore"
	encryptionRestorePort    = 31456
	encryptionRestoreSecrets = 5
	encryptionRestoreProbe   = "e2e-restore-0"

	// The names used by the manual restore procedure of the encryption at rest guide.
	encryptionRestoreSecret    = encryptionRestoreName + "-restore-encryption"
	encryptionRestoreVolume    = "restore-encryption"
	encryptionRestoreMountPath = "/etc/kubernetes/restore-encryption"
	encryptionRestoreFile      = "encryption-config.yaml"
)

// restoreEncryptionConfiguration follows the guide: every archived key, names and values unchanged, identity first.
func restoreEncryptionConfiguration(archived *corev1.Secret) []byte {
	var metadata encryption.Metadata
	Expect(json.Unmarshal(archived.Data[encryption.MetadataSecretKey], &metadata)).To(Succeed())
	Expect(metadata.Resources).NotTo(BeEmpty())

	keys := make([]apiserverv1.Key, 0, len(archived.Data))
	for name, value := range archived.Data {
		if name == encryption.MetadataSecretKey {
			continue
		}

		keys = append(keys, apiserverv1.Key{Name: name, Secret: base64.StdEncoding.EncodeToString(value)})
	}

	config := apiserverv1.EncryptionConfiguration{
		TypeMeta: metav1.TypeMeta{APIVersion: apiserverv1.SchemeGroupVersion.String(), Kind: "EncryptionConfiguration"},
		Resources: []apiserverv1.ResourceConfiguration{{
			Resources: metadata.Resources,
			Providers: []apiserverv1.ProviderConfiguration{
				{Identity: &apiserverv1.IdentityConfiguration{}},
				{Secretbox: &apiserverv1.SecretboxConfiguration{Keys: keys}},
			},
		}},
	}

	data, err := yaml.Marshal(config)
	Expect(err).NotTo(HaveOccurred())

	return data
}

var _ = Describe("Encryption at rest manual restore", Ordered, Label(encryptionLabel), func() {
	ctx := context.Background()

	var (
		tcp         *kamajiv1alpha1.TenantControlPlane
		originalKey string
	)

	tcpKey := types.NamespacedName{Namespace: "default", Name: encryptionRestoreName}

	waitDeleted := func() {
		Eventually(func() bool {
			return apierrors.IsNotFound(k8sClient.Get(ctx, tcpKey, &kamajiv1alpha1.TenantControlPlane{}))
		}).WithTimeout(5 * time.Minute).WithPolling(5 * time.Second).Should(BeTrue())
	}

	readProbe := func() {
		tenant := TenantClientset(tcp)

		Eventually(func() (string, error) {
			secret, err := tenant.CoreV1().Secrets(encryptionTenantNamespace).Get(ctx, encryptionRestoreProbe, metav1.GetOptions{})
			if err != nil {
				return "", err
			}

			return string(secret.Data["password"]), nil
		}).WithTimeout(5 * time.Minute).WithPolling(5 * time.Second).Should(Equal("s3cr3t"))
	}

	BeforeAll(func() {
		tcp = newEncryptionTCP(encryptionRestoreName, encryptionRestorePort, 1)
		tcp.Spec.Security.Encryption = &kamajiv1alpha1.EncryptionSpec{}
		Expect(k8sClient.Create(ctx, tcp)).To(Succeed())

		status := EncryptionStatusMustReach(tcp, func(status *kamajiv1alpha1.EncryptionStatus) bool {
			return status.Phase == kamajiv1alpha1.EncryptionPhaseReady
		})
		originalKey = status.PrimaryKey

		createTenantSecrets(TenantClientset(tcp), "e2e-restore", encryptionRestoreSecrets)
		Expect(RawDatastoreScan(tcp, "secrets").ByKey).To(HaveKey(originalKey))
	})

	AfterAll(func() {
		Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, tcp))).To(Succeed())
		waitDeleted()
		deleteEncryptionKeys(encryptionRestoreName)
		Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: encryptionRestoreSecret}}))).To(Succeed())
	})

	It("restores the encrypted data into a new TenantControlPlane with the archived keys", func() {
		By("deleting the TenantControlPlane, keeping its data in the DataStore as a restored DataStore would")
		Expect(k8sClient.Get(ctx, tcpKey, tcp)).To(Succeed())
		// The spec fields stay empty unless set, the effective values live in the status.
		setup := tcp.Status.Storage.Setup
		uid, schema, username := tcp.GetUID(), setup.Schema, setup.User
		Expect(schema).NotTo(BeEmpty())
		Expect(username).NotTo(BeEmpty())

		patch := client.MergeFrom(tcp.DeepCopy())
		controllerutil.RemoveFinalizer(tcp, finalizers.DatastoreFinalizer)
		Expect(k8sClient.Patch(ctx, tcp, patch)).To(Succeed())
		Expect(k8sClient.Delete(ctx, tcp)).To(Succeed())
		waitDeleted()

		By("building the restore configuration from the archived keys")
		var archived corev1.Secret
		Expect(k8sClient.Get(ctx, types.NamespacedName{Namespace: "default", Name: encryption.OrphanKeysSecretName(encryptionRestoreName, string(uid))}, &archived)).To(Succeed())
		Expect(archived.Data).To(HaveKey(originalKey))

		Expect(k8sClient.Create(ctx, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: encryptionRestoreSecret},
			Data:       map[string][]byte{encryptionRestoreFile: restoreEncryptionConfiguration(&archived)},
		})).To(Succeed())

		By("creating the TenantControlPlane on the restored data, with the restore configuration mounted")
		tcp = newEncryptionTCP(encryptionRestoreName, encryptionRestorePort, 1)
		tcp.Spec.DataStoreSchema, tcp.Spec.DataStoreUsername = schema, username
		deployment := &tcp.Spec.ControlPlane.Deployment
		deployment.ExtraArgs = &kamajiv1alpha1.ControlPlaneExtraArgs{APIServer: []string{
			"--encryption-provider-config=" + encryptionRestoreMountPath + "/" + encryptionRestoreFile,
		}}
		deployment.AdditionalVolumes = []corev1.Volume{{
			Name:         encryptionRestoreVolume,
			VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: encryptionRestoreSecret}},
		}}
		deployment.AdditionalVolumeMounts = &kamajiv1alpha1.AdditionalVolumeMounts{APIServer: []corev1.VolumeMount{{
			Name: encryptionRestoreVolume, MountPath: encryptionRestoreMountPath, ReadOnly: true,
		}}}
		Expect(k8sClient.Create(ctx, tcp)).To(Succeed())
		StatusMustEqualTo(tcp, kamajiv1alpha1.VersionReady)

		readProbe()

		By("saving every object again in plaintext")
		tenant := TenantClientset(tcp)
		secrets, err := tenant.CoreV1().Secrets(metav1.NamespaceAll).List(ctx, metav1.ListOptions{})
		Expect(err).NotTo(HaveOccurred())

		for _, item := range secrets.Items {
			secretsClient := tenant.CoreV1().Secrets(item.Namespace)
			Expect(retry.RetryOnConflict(retry.DefaultRetry, func() error {
				current, getErr := secretsClient.Get(ctx, item.Name, metav1.GetOptions{})
				if apierrors.IsNotFound(getErr) {
					return nil
				}

				if getErr != nil {
					return getErr
				}

				_, updateErr := secretsClient.Update(ctx, current, metav1.UpdateOptions{})

				return updateErr
			})).To(Succeed())
		}

		scan := RawDatastoreScan(tcp, "secrets")
		Expect(scan.ByKey).To(BeEmpty(), "every Secret must be saved again in plaintext")
		Expect(scan.Plaintext).To(BeNumerically(">=", encryptionRestoreSecrets))

		By("switching to the encryption managed by Kamaji in a single edit")
		Expect(k8sClient.Get(ctx, tcpKey, tcp)).To(Succeed())
		deployment = &tcp.Spec.ControlPlane.Deployment
		deployment.ExtraArgs, deployment.AdditionalVolumeMounts = nil, nil
		deployment.AdditionalVolumes = slices.DeleteFunc(deployment.AdditionalVolumes, func(volume corev1.Volume) bool {
			return volume.Name == encryptionRestoreVolume
		})
		tcp.Spec.Security.Encryption = &kamajiv1alpha1.EncryptionSpec{}
		Expect(k8sClient.Update(ctx, tcp)).To(Succeed())

		status := EncryptionStatusMustReach(tcp, func(status *kamajiv1alpha1.EncryptionStatus) bool {
			return status.Phase == kamajiv1alpha1.EncryptionPhaseReady
		})
		Expect(status.PrimaryKey).NotTo(Equal(originalKey), "the restored tenant gets a new key")

		scan = RawDatastoreScan(tcp, "secrets")
		Expect(scan.Plaintext).To(BeZero())
		Expect(scan.ByKey).To(HaveLen(1))
		Expect(scan.ByKey).To(HaveKey(status.PrimaryKey))

		readProbe()
	})
})
