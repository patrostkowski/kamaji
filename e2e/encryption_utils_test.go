// Copyright 2022 Clastix Labs
// SPDX-License-Identifier: Apache-2.0

package e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"

	kamajiv1alpha1 "github.com/clastix/kamaji/api/v1alpha1"
)

const (
	// The kamaji-etcd release installed along with Kamaji backs the default DataStore.
	encryptionEtcdNamespace   = "kamaji-system"
	encryptionEtcdStatefulSet = "kamaji-etcd"
	encryptionEtcdContainer   = "etcd"

	encryptionCertsPath = "/certs"
	encryptionCAFile    = "ca.crt"
	encryptionCertFile  = "tls.crt"
	encryptionKeyFile   = "tls.key"

	// SecretboxPrefix starts every value encrypted by the secretbox provider.
	SecretboxPrefix = "k8s:enc:secretbox:v1:"
	// PlaintextPrefix starts every protobuf encoded value stored without encryption.
	PlaintextPrefix = "k8s\x00"
)

// TenantClientset returns a client for the tenant API server, reached through its admin kubeconfig.
func TenantClientset(tcp *kamajiv1alpha1.TenantControlPlane) kubernetes.Interface {
	ctx := context.Background()

	Expect(k8sClient.Get(ctx, types.NamespacedName{Name: tcp.GetName(), Namespace: tcp.GetNamespace()}, tcp)).To(Succeed())

	var secret corev1.Secret
	Expect(k8sClient.Get(ctx, types.NamespacedName{Namespace: tcp.GetNamespace(), Name: tcp.Status.KubeConfig.Admin.SecretName}, &secret)).To(Succeed())

	config, err := clientcmd.RESTConfigFromKubeConfig(secret.Data["admin.conf"])
	Expect(err).NotTo(HaveOccurred())

	clientset, err := kubernetes.NewForConfig(config)
	Expect(err).NotTo(HaveOccurred())

	return clientset
}

// RawDatastoreSecret reads a tenant Secret as stored in etcd.
func RawDatastoreSecret(tcp *kamajiv1alpha1.TenantControlPlane, namespace, name string) string {
	Expect(k8sClient.Get(context.Background(), types.NamespacedName{Name: tcp.GetName(), Namespace: tcp.GetNamespace()}, tcp)).To(Succeed())

	return string(runEtcdctl(tcp, "get", fmt.Sprintf("/%s/secrets/%s/%s", tcp.Status.Storage.Setup.Schema, namespace, name), "--print-value-only"))
}

// RawScan counts the stored values of a tenant resource by encryption: plaintext, or the secretbox key name.
type RawScan struct {
	Plaintext int
	ByKey     map[string]int
	Other     int
}

// Total is the number of values scanned.
func (s RawScan) Total() int {
	total := s.Plaintext + s.Other
	for _, count := range s.ByKey {
		total += count
	}

	return total
}

// RawDatastoreScan reads every stored value of a tenant resource, e.g. secrets, and classifies it.
func RawDatastoreScan(tcp *kamajiv1alpha1.TenantControlPlane, resource string) RawScan {
	Expect(k8sClient.Get(context.Background(), types.NamespacedName{Name: tcp.GetName(), Namespace: tcp.GetNamespace()}, tcp)).To(Succeed())

	output := runEtcdctl(tcp, "get", fmt.Sprintf("/%s/%s/", tcp.Status.Storage.Setup.Schema, resource), "--prefix", "-w", "json")

	var response struct {
		Kvs []struct {
			Value []byte `json:"value"`
		} `json:"kvs"`
	}
	Expect(json.Unmarshal(output, &response)).To(Succeed())

	scan := RawScan{ByKey: map[string]int{}}

	for _, kv := range response.Kvs {
		value := string(kv.Value)

		switch {
		case strings.HasPrefix(value, SecretboxPrefix):
			key, _, _ := strings.Cut(strings.TrimPrefix(value, SecretboxPrefix), ":")
			scan.ByKey[key]++
		case strings.HasPrefix(value, PlaintextPrefix):
			scan.Plaintext++
		default:
			scan.Other++
		}
	}

	return scan
}

// runEtcdctl runs etcdctl in a Pod with the client certificates of the DataStore of the TenantControlPlane.
func runEtcdctl(tcp *kamajiv1alpha1.TenantControlPlane, args ...string) []byte {
	ctx := context.Background()

	Expect(k8sClient.Get(ctx, types.NamespacedName{Name: tcp.GetName(), Namespace: tcp.GetNamespace()}, tcp)).To(Succeed())

	var ds kamajiv1alpha1.DataStore
	Expect(k8sClient.Get(ctx, types.NamespacedName{Name: tcp.Status.Storage.DataStoreName}, &ds)).To(Succeed())

	if ds.Spec.Driver != kamajiv1alpha1.EtcdDriver || ds.Spec.TLSConfig == nil || ds.Spec.TLSConfig.ClientCertificate == nil {
		Skip("the raw datastore check requires an etcd DataStore with client certificates")
	}

	tlsConfig := ds.Spec.TLSConfig
	refs := map[string]*kamajiv1alpha1.SecretReference{
		encryptionCAFile:   tlsConfig.CertificateAuthority.Certificate.SecretRef,
		encryptionCertFile: tlsConfig.ClientCertificate.Certificate.SecretRef,
		encryptionKeyFile:  tlsConfig.ClientCertificate.PrivateKey.SecretRef,
	}

	volumes, mounts := make([]corev1.Volume, 0, len(refs)), make([]corev1.VolumeMount, 0, len(refs))

	for file, ref := range refs {
		if ref == nil || ref.Namespace != encryptionEtcdNamespace {
			Skip("the raw datastore check requires DataStore certificates stored as Secrets in " + encryptionEtcdNamespace)
		}

		volumeName := fmt.Sprintf("cert-%d", len(volumes))
		volumes = append(volumes, corev1.Volume{Name: volumeName, VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{
			SecretName: ref.Name,
			Items:      []corev1.KeyToPath{{Key: string(ref.KeyPath), Path: file}},
		}}})
		mounts = append(mounts, corev1.VolumeMount{Name: volumeName, MountPath: encryptionCertsPath + "/" + volumeName, ReadOnly: true})
	}

	var sts appsv1.StatefulSet
	Expect(k8sClient.Get(ctx, types.NamespacedName{Namespace: encryptionEtcdNamespace, Name: encryptionEtcdStatefulSet}, &sts)).To(Succeed())

	image := ""
	for _, container := range sts.Spec.Template.Spec.Containers {
		if container.Name == encryptionEtcdContainer {
			image = container.Image
		}
	}
	Expect(image).NotTo(BeEmpty())

	certPath := func(file string) string {
		for i, mount := range mounts {
			if volumes[i].Secret.Items[0].Path == file {
				return mount.MountPath + "/" + file
			}
		}

		return ""
	}

	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{GenerateName: "e2e-etcd-read-", Namespace: encryptionEtcdNamespace},
		Spec: corev1.PodSpec{
			RestartPolicy: corev1.RestartPolicyNever,
			Volumes:       volumes,
			Containers: []corev1.Container{{
				Name:         "etcdctl",
				Image:        image,
				VolumeMounts: mounts,
				Command: append([]string{
					"etcdctl",
					"--endpoints=https://" + ds.Spec.Endpoints[0],
					"--cacert=" + certPath(encryptionCAFile),
					"--cert=" + certPath(encryptionCertFile),
					"--key=" + certPath(encryptionKeyFile),
				}, args...),
			}},
		},
	}
	Expect(k8sClient.Create(ctx, pod)).To(Succeed())
	DeferCleanup(func() {
		Expect(k8sClient.Delete(context.Background(), pod)).To(Succeed())
	})

	Eventually(func() corev1.PodPhase {
		Expect(k8sClient.Get(ctx, types.NamespacedName{Namespace: pod.Namespace, Name: pod.Name}, pod)).To(Succeed())

		return pod.Status.Phase
	}).WithTimeout(2 * time.Minute).WithPolling(time.Second).Should(Equal(corev1.PodSucceeded))

	clientset, err := kubernetes.NewForConfig(cfg)
	Expect(err).NotTo(HaveOccurred())

	logs, err := clientset.CoreV1().Pods(pod.Namespace).GetLogs(pod.Name, &corev1.PodLogOptions{}).DoRaw(ctx)
	Expect(err).NotTo(HaveOccurred())

	return logs
}

// EncryptionStatusMustReach waits for the encryption at rest status to satisfy the given check.
func EncryptionStatusMustReach(tcp *kamajiv1alpha1.TenantControlPlane, check func(*kamajiv1alpha1.EncryptionStatus) bool) *kamajiv1alpha1.EncryptionStatus {
	var status *kamajiv1alpha1.EncryptionStatus

	Eventually(func() bool {
		Expect(k8sClient.Get(context.Background(), types.NamespacedName{Name: tcp.GetName(), Namespace: tcp.GetNamespace()}, tcp)).To(Succeed())
		status = tcp.EncryptionStatus()

		return status != nil && check(status)
	}).WithTimeout(10 * time.Minute).WithPolling(5 * time.Second).Should(BeTrue())

	return status
}
