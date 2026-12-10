// Copyright 2022 Clastix Labs
// SPDX-License-Identifier: Apache-2.0

package controlplane

import (
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	kamajiv1alpha1 "github.com/clastix/kamaji/api/v1alpha1"
	"github.com/clastix/kamaji/internal/utilities"
)

const encryptionTestChecksum = "0123abcd"

func encryptionDeployment() *appsv1.Deployment {
	return &appsv1.Deployment{
		Spec: appsv1.DeploymentSpec{
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Annotations: map[string]string{"user": "annotation"}},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{Name: apiServerContainerName}, {Name: "kube-scheduler"}},
				},
			},
		},
	}
}

func encryptionTCP(checksum string) kamajiv1alpha1.TenantControlPlane {
	tcp := kamajiv1alpha1.TenantControlPlane{ObjectMeta: metav1.ObjectMeta{Name: "tenant-00"}}
	tcp.Status.Security.Encryption = &kamajiv1alpha1.EncryptionStatus{ConfigChecksum: checksum}

	return tcp
}

var _ = Describe("Encryption at rest builder", func() {
	It("mounts the configuration on the kube-apiserver only", func() {
		deployment := encryptionDeployment()
		Encryption{}.Build(deployment, encryptionTCP(encryptionTestChecksum))

		podSpec := deployment.Spec.Template.Spec
		found, index := utilities.HasNamedVolume(podSpec.Volumes, EncryptionConfigVolume)
		Expect(found).To(BeTrue())
		Expect(podSpec.Volumes[index].Secret.SecretName).To(Equal("tenant-00-encryption-config-" + encryptionTestChecksum))

		found, index = utilities.HasNamedVolumeMount(podSpec.Containers[0].VolumeMounts, EncryptionConfigVolume)
		Expect(found).To(BeTrue())
		Expect(podSpec.Containers[0].VolumeMounts[index].ReadOnly).To(BeTrue())
		Expect(podSpec.Containers[0].VolumeMounts[index].MountPath).To(Equal(encryptionConfigMountPath))
		Expect(podSpec.Containers[1].VolumeMounts).To(BeEmpty())

		Expect(deployment.Spec.Template.Annotations).To(HaveKeyWithValue(kamajiv1alpha1.EncryptionConfigChecksumAnnotation, encryptionTestChecksum))
		Expect(deployment.Spec.Template.Annotations).To(HaveKeyWithValue("user", "annotation"))
	})

	It("is idempotent", func() {
		deployment := encryptionDeployment()
		Encryption{}.Build(deployment, encryptionTCP(encryptionTestChecksum))
		first := deployment.DeepCopy()

		Encryption{}.Build(deployment, encryptionTCP(encryptionTestChecksum))
		Expect(deployment).To(Equal(first))
	})

	It("removes everything once the configuration is gone", func() {
		deployment := encryptionDeployment()
		Encryption{}.Build(deployment, encryptionTCP(encryptionTestChecksum))
		Encryption{}.Build(deployment, encryptionTCP(""))

		Expect(deployment.Spec.Template.Spec.Volumes).To(BeEmpty())
		Expect(deployment.Spec.Template.Spec.Containers[0].VolumeMounts).To(BeEmpty())
		Expect(deployment.Spec.Template.Annotations).NotTo(HaveKey(kamajiv1alpha1.EncryptionConfigChecksumAnnotation))

		Encryption{}.Build(deployment, kamajiv1alpha1.TenantControlPlane{})
		Expect(deployment.Spec.Template.Spec.Volumes).To(BeEmpty())
	})

	Describe("kube-apiserver flag", func() {
		var d Deployment

		BeforeEach(func() {
			d = Deployment{}
			d.DataStore.Spec.Driver = kamajiv1alpha1.EtcdDriver
		})

		It("renders the managed flag deterministically, winning over extraArgs", func() {
			tcp := encryptionTCP(encryptionTestChecksum)
			tcp.Spec.ControlPlane.Deployment.ExtraArgs = &kamajiv1alpha1.ControlPlaneExtraArgs{APIServer: []string{EncryptionConfigFlag + "=/hand/wired.yaml"}}

			first := d.buildKubeAPIServerCommand(tcp, "192.0.2.1", nil)
			Expect(first).To(ContainElement(EncryptionConfigFlag + "=" + encryptionConfigPath))
			Expect(first).NotTo(ContainElement(EncryptionConfigFlag + "=/hand/wired.yaml"))
			Expect(d.buildKubeAPIServerCommand(tcp, "192.0.2.1", first)).To(Equal(first))
		})

		It("strips the flag once inactive", func() {
			active := d.buildKubeAPIServerCommand(encryptionTCP(encryptionTestChecksum), "192.0.2.1", nil)

			got := d.buildKubeAPIServerCommand(encryptionTCP(""), "192.0.2.1", active)
			Expect(got).NotTo(ContainElement(ContainSubstring(EncryptionConfigFlag)))
			Expect(got).To(Equal(d.buildKubeAPIServerCommand(encryptionTCP(""), "192.0.2.1", nil)))
		})
	})
})
