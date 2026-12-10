// Copyright 2022 Clastix Labs
// SPDX-License-Identifier: Apache-2.0

package e2e

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	pointer "k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	kamajiv1alpha1 "github.com/clastix/kamaji/api/v1alpha1"
	"github.com/clastix/kamaji/internal/constants"
)

const (
	// encryptionLabel selects every encryption at rest spec, encryptionSlowLabel the ones creating many objects.
	encryptionLabel     = "encryption"
	encryptionSlowLabel = "encryption-slow"

	encryptionTrafficSecret = "e2e-traffic"
	encryptionTrafficPeriod = 200 * time.Millisecond
)

// transformErrorMarkers are in the errors the API server returns when a stored value cannot be decrypted.
var transformErrorMarkers = []string{"transform", "decrypt", "no matching prefix", "identity transformer"}

// newEncryptionTCP returns a NodePort TenantControlPlane for the encryption at rest specs.
func newEncryptionTCP(name string, port int32, replicas int32) *kamajiv1alpha1.TenantControlPlane {
	return &kamajiv1alpha1.TenantControlPlane{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
		Spec: kamajiv1alpha1.TenantControlPlaneSpec{
			ControlPlane: kamajiv1alpha1.ControlPlane{
				Deployment: kamajiv1alpha1.DeploymentSpec{Replicas: pointer.To(replicas)},
				Service:    kamajiv1alpha1.ServiceSpec{ServiceType: "NodePort"},
			},
			NetworkProfile: kamajiv1alpha1.NetworkProfileSpec{Port: port, Address: GetKindIPAddress()},
			Kubernetes: kamajiv1alpha1.KubernetesSpec{
				Version: kamajiv1alpha1.DefaultKubernetesVersion,
				Kubelet: kamajiv1alpha1.KubeletSpec{
					ConfigurationJSONPatches: kamajiv1alpha1.JSONPatches{{
						Op:    "replace",
						Path:  "/cgroupDriver",
						Value: &apiextensionsv1.JSON{Raw: []byte(`"cgroupfs"`)},
					}},
				},
			},
		},
	}
}

// deleteEncryptionKeys removes the keys of a TenantControlPlane, archives included: they outlive it on purpose.
func deleteEncryptionKeys(tcpName string) {
	Eventually(func() error {
		return k8sClient.DeleteAllOf(context.Background(), &corev1.Secret{}, client.InNamespace("default"), client.MatchingLabels{
			constants.ControlPlaneLabelKey:     tcpName,
			kamajiv1alpha1.EncryptionKeysLabel: "true",
		})
	}).WithTimeout(time.Minute).Should(Succeed())
}

// setEncryption patches spec.security.encryption, nil disables it.
func setEncryption(tcp *kamajiv1alpha1.TenantControlPlane, encryption *kamajiv1alpha1.EncryptionSpec) {
	Expect(k8sClient.Get(context.Background(), types.NamespacedName{Name: tcp.GetName(), Namespace: tcp.GetNamespace()}, tcp)).To(Succeed())

	patch := client.MergeFrom(tcp.DeepCopy())
	tcp.Spec.Security.Encryption = encryption
	Expect(k8sClient.Patch(context.Background(), tcp, patch)).To(Succeed())
}

// createTenantSecrets creates many Secrets in the tenant, enough to span several rewrite pages.
func createTenantSecrets(tenant kubernetes.Interface, prefix string, count int) {
	for i := range count {
		secret := encryptionTenantSecret(fmt.Sprintf("%s-%d", prefix, i))
		// The admin RBAC binding is created by the kubeadm phases, after the TenantControlPlane reports Ready.
		Eventually(func() error {
			_, err := tenant.CoreV1().Secrets(encryptionTenantNamespace).Create(context.Background(), secret, metav1.CreateOptions{})

			return client.IgnoreAlreadyExists(err)
		}).WithTimeout(5 * time.Minute).WithPolling(5 * time.Second).Should(Succeed())
	}
}

// deploymentReplicaSets returns the names of the ReplicaSets of a TenantControlPlane, one per rollout.
func deploymentReplicaSets(tcp *kamajiv1alpha1.TenantControlPlane) []string {
	var replicaSets appsv1.ReplicaSetList
	Expect(k8sClient.List(context.Background(), &replicaSets, client.InNamespace(tcp.GetNamespace()), client.MatchingLabels{
		constants.ControlPlaneLabelKey: tcp.GetName(),
	})).To(Succeed())

	names := make([]string, 0, len(replicaSets.Items))
	for _, replicaSet := range replicaSets.Items {
		names = append(names, replicaSet.GetName())
	}

	return names
}

// TenantTraffic writes and reads tenant Secrets continuously, through every replica behind the Service.
type TenantTraffic struct {
	cancel context.CancelFunc
	done   sync.WaitGroup

	operations atomic.Int64

	mu              sync.Mutex
	transformErrors []string
}

// StartTenantTraffic starts the traffic, stopped by Stop.
func StartTenantTraffic(tenant kubernetes.Interface) *TenantTraffic {
	ctx, cancel := context.WithCancel(context.Background())
	traffic := &TenantTraffic{cancel: cancel}

	traffic.done.Add(1)

	go func() {
		defer GinkgoRecover()
		defer traffic.done.Done()

		secrets := tenant.CoreV1().Secrets(encryptionTenantNamespace)

		for i := 0; ctx.Err() == nil; i++ {
			name := fmt.Sprintf("%s-%d", encryptionTrafficSecret, i%20)

			_, err := secrets.Create(ctx, encryptionTenantSecret(name), metav1.CreateOptions{})
			traffic.record(client.IgnoreAlreadyExists(err))

			_, err = secrets.Get(ctx, name, metav1.GetOptions{})
			traffic.record(err)

			_, err = secrets.List(ctx, metav1.ListOptions{Limit: 50})
			traffic.record(err)

			time.Sleep(encryptionTrafficPeriod)
		}
	}()

	return traffic
}

// record keeps the decryption failures only: replicas restarting during a rollout may refuse some connections.
func (t *TenantTraffic) record(err error) {
	t.operations.Add(1)

	if err == nil {
		return
	}

	message := strings.ToLower(err.Error())
	for _, marker := range transformErrorMarkers {
		if strings.Contains(message, marker) {
			t.mu.Lock()
			t.transformErrors = append(t.transformErrors, err.Error())
			t.mu.Unlock()

			return
		}
	}
}

// TransformErrors returns the decryption failures observed so far.
func (t *TenantTraffic) TransformErrors() []string {
	t.mu.Lock()
	defer t.mu.Unlock()

	return append([]string(nil), t.transformErrors...)
}

// Operations returns the number of requests sent so far.
func (t *TenantTraffic) Operations() int64 {
	return t.operations.Load()
}

// Stop ends the traffic and waits for the last request.
func (t *TenantTraffic) Stop() {
	t.cancel()
	t.done.Wait()
}
