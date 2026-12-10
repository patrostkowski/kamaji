// Copyright 2022 Clastix Labs
// SPDX-License-Identifier: Apache-2.0

package controlplane

import (
	"slices"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	pointer "k8s.io/utils/ptr"

	kamajiv1alpha1 "github.com/clastix/kamaji/api/v1alpha1"
	"github.com/clastix/kamaji/internal/encryption"
	"github.com/clastix/kamaji/internal/utilities"
)

const (
	// EncryptionConfigVolume is the volume holding the rendered encryption configuration, reserved to Kamaji.
	EncryptionConfigVolume = "encryption-config"

	encryptionConfigMountPath = "/etc/kubernetes/encryption"
	encryptionConfigPath      = encryptionConfigMountPath + "/" + encryption.ConfigSecretKey
	// EncryptionConfigFlag is managed by Kamaji once encryption at rest is set.
	EncryptionConfigFlag = "--encryption-provider-config"
	// EncryptionConfigReloadFlag is not set: the rollout barrier depends on deterministic restarts.
	EncryptionConfigReloadFlag = "--encryption-provider-config-automatic-reload"
)

// Encryption mounts the encryption configuration chosen by the encryption controller, driven by the status only.
type Encryption struct{}

// Build adds the encryption configuration to the kube-apiserver, or removes it once the configuration is gone.
func (e Encryption) Build(deployment *appsv1.Deployment, tcp kamajiv1alpha1.TenantControlPlane) {
	podSpec := &deployment.Spec.Template.Spec

	if !tcp.EncryptionActive() {
		e.removeVolumeMount(podSpec)
		e.removeVolume(podSpec)
		delete(deployment.Spec.Template.Annotations, kamajiv1alpha1.EncryptionConfigChecksumAnnotation)

		return
	}

	e.buildVolume(podSpec, tcp)
	e.buildVolumeMount(podSpec)

	if deployment.Spec.Template.Annotations == nil {
		deployment.Spec.Template.Annotations = map[string]string{}
	}
	// The checksum rolls the pods on every configuration change, and lets the barrier tell which replicas run it.
	deployment.Spec.Template.Annotations[kamajiv1alpha1.EncryptionConfigChecksumAnnotation] = tcp.EncryptionStatus().ConfigChecksum
}

func (e Encryption) buildVolume(podSpec *corev1.PodSpec, tcp kamajiv1alpha1.TenantControlPlane) {
	found, index := utilities.HasNamedVolume(podSpec.Volumes, EncryptionConfigVolume)
	if !found {
		index = len(podSpec.Volumes)
		podSpec.Volumes = append(podSpec.Volumes, corev1.Volume{})
	}

	podSpec.Volumes[index] = corev1.Volume{
		Name: EncryptionConfigVolume,
		VolumeSource: corev1.VolumeSource{
			Secret: &corev1.SecretVolumeSource{
				SecretName:  encryption.ConfigSecretName(tcp.GetName(), tcp.EncryptionStatus().ConfigChecksum),
				DefaultMode: pointer.To(int32(420)),
			},
		},
	}
}

func (e Encryption) buildVolumeMount(podSpec *corev1.PodSpec) {
	found, index := utilities.HasNamedContainer(podSpec.Containers, apiServerContainerName)
	if !found {
		return
	}

	container := &podSpec.Containers[index]

	mountFound, mountIndex := utilities.HasNamedVolumeMount(container.VolumeMounts, EncryptionConfigVolume)
	if !mountFound {
		mountIndex = len(container.VolumeMounts)
		container.VolumeMounts = append(container.VolumeMounts, corev1.VolumeMount{})
	}

	container.VolumeMounts[mountIndex] = corev1.VolumeMount{
		Name:      EncryptionConfigVolume,
		ReadOnly:  true,
		MountPath: encryptionConfigMountPath,
	}
}

func (e Encryption) removeVolume(podSpec *corev1.PodSpec) {
	podSpec.Volumes = slices.DeleteFunc(podSpec.Volumes, func(volume corev1.Volume) bool {
		return volume.Name == EncryptionConfigVolume
	})
}

func (e Encryption) removeVolumeMount(podSpec *corev1.PodSpec) {
	found, index := utilities.HasNamedContainer(podSpec.Containers, apiServerContainerName)
	if !found {
		return
	}

	podSpec.Containers[index].VolumeMounts = slices.DeleteFunc(podSpec.Containers[index].VolumeMounts, func(mount corev1.VolumeMount) bool {
		return mount.Name == EncryptionConfigVolume
	})
}

// encryptionFlags renders the managed flag when active, or strips it from the current arguments.
func encryptionFlags(tcp kamajiv1alpha1.TenantControlPlane, managed map[string]string, current []string) []string {
	if tcp.EncryptionActive() {
		managed[EncryptionConfigFlag] = encryptionConfigPath

		return current
	}

	return slices.DeleteFunc(current, func(arg string) bool {
		flag, _, _ := strings.Cut(arg, "=")

		return flag == EncryptionConfigFlag
	})
}
