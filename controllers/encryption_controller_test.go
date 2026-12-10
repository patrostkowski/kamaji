// Copyright 2022 Clastix Labs
// SPDX-License-Identifier: Apache-2.0

package controllers

import (
	"context"
	"errors"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	kamajiv1alpha1 "github.com/clastix/kamaji/api/v1alpha1"
	"github.com/clastix/kamaji/internal/constants"
	"github.com/clastix/kamaji/internal/encryption"
)

const (
	encryptionTestNamespace = "default"
	encryptionTestName      = "tenant-00"
)

func newEncryptionTestReconciler(t *testing.T, objects ...client.Object) (*Encryption, client.Client) {
	t.Helper()

	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		t.Fatalf("failed adding client-go scheme: %v", err)
	}

	if err := kamajiv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatalf("failed adding kamaji scheme: %v", err)
	}

	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objects...).WithStatusSubresource(&kamajiv1alpha1.TenantControlPlane{}).Build()

	return &Encryption{Client: c, APIReader: c, RewriteQPS: DefaultEncryptionRewriteQPS}, c
}

func newEncryptionTestTCP() *kamajiv1alpha1.TenantControlPlane {
	return &kamajiv1alpha1.TenantControlPlane{
		ObjectMeta: metav1.ObjectMeta{Name: encryptionTestName, Namespace: encryptionTestNamespace, UID: "tcp-uid", Generation: 1},
		Spec: kamajiv1alpha1.TenantControlPlaneSpec{
			Security: kamajiv1alpha1.SecuritySpec{
				Encryption: &kamajiv1alpha1.EncryptionSpec{
					Resources: []string{"secrets"},
					Rotation:  kamajiv1alpha1.EncryptionRotation{RetiredKeyRetention: &metav1.Duration{Duration: time.Hour}},
				},
			},
		},
	}
}

func encryptionTestRequest() reconcile.Request {
	return reconcile.Request{NamespacedName: client.ObjectKey{Namespace: encryptionTestNamespace, Name: encryptionTestName}}
}

func reconcileEncryption(t *testing.T, r *Encryption) reconcile.Result {
	t.Helper()

	result, err := r.Reconcile(context.Background(), encryptionTestRequest())
	if err != nil {
		t.Fatalf("reconcile failed: %v", err)
	}

	return result
}

func getEncryptionTestTCP(t *testing.T, c client.Client) *kamajiv1alpha1.TenantControlPlane {
	t.Helper()

	var tcp kamajiv1alpha1.TenantControlPlane
	if err := c.Get(context.Background(), encryptionTestRequest().NamespacedName, &tcp); err != nil {
		t.Fatalf("cannot get the TenantControlPlane: %v", err)
	}

	return &tcp
}

// rollOut simulates the Tenant Control Plane controller rolling the pods to the current configuration.
func rollOut(t *testing.T, c client.Client, checksum string) {
	t.Helper()

	ctx := context.Background()

	deployment := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: encryptionTestName, Namespace: encryptionTestNamespace},
		Spec:       appsv1.DeploymentSpec{Replicas: ptr.To(int32(1))},
	}
	if err := c.Create(ctx, deployment); client.IgnoreAlreadyExists(err) != nil {
		t.Fatalf("cannot create the Deployment: %v", err)
	}

	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
		Name:      encryptionTestName + "-pod",
		Namespace: encryptionTestNamespace,
		Labels:    map[string]string{constants.ControlPlaneLabelKey: encryptionTestName, constants.ControlPlaneLabelResource: "deployment"},
	}}
	_ = c.Delete(ctx, pod)

	pod.ResourceVersion = ""
	pod.Annotations = map[string]string{kamajiv1alpha1.EncryptionConfigChecksumAnnotation: checksum}
	pod.Status = corev1.PodStatus{Phase: corev1.PodRunning, Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}}

	if err := c.Create(ctx, pod); err != nil {
		t.Fatalf("cannot create the Pod: %v", err)
	}
}

func TestEncryptionEnableStoresKeysThenConfigThenStatus(t *testing.T) {
	r, c := newEncryptionTestReconciler(t, newEncryptionTestTCP())
	ctx := context.Background()

	reconcileEncryption(t, r)

	tcp := getEncryptionTestTCP(t, c)
	status := tcp.EncryptionStatus()

	if status == nil || status.Phase != kamajiv1alpha1.EncryptionPhaseAddingProvider {
		t.Fatalf("expected the AddingKey phase, got %+v", status)
	}

	if status.ConfigChecksum == "" {
		t.Fatal("expected a configuration checksum")
	}

	if !controllerutil.ContainsFinalizer(tcp, kamajiv1alpha1.EncryptionFinalizer) {
		t.Fatal("expected the encryption finalizer")
	}

	var keys corev1.Secret
	if err := c.Get(ctx, client.ObjectKey{Namespace: encryptionTestNamespace, Name: encryption.KeysSecretName(encryptionTestName)}, &keys); err != nil {
		t.Fatalf("expected the keys Secret: %v", err)
	}

	if len(keys.OwnerReferences) != 0 {
		t.Fatal("the keys Secret must not be garbage collected with the TenantControlPlane")
	}

	if keys.Labels[kamajiv1alpha1.EncryptionKeysLabel] != encryptionKeysLabelValue {
		t.Fatal("expected the backup label on the keys Secret")
	}

	if _, ok := keys.Data[status.Keys[0].Name]; !ok {
		t.Fatal("expected the key material in the keys Secret")
	}

	var config corev1.Secret
	if err := c.Get(ctx, client.ObjectKey{Namespace: encryptionTestNamespace, Name: encryption.ConfigSecretName(encryptionTestName, status.ConfigChecksum)}, &config); err != nil {
		t.Fatalf("expected the configuration Secret: %v", err)
	}

	if len(config.OwnerReferences) != 1 {
		t.Fatal("expected the configuration Secret to be owned by the TenantControlPlane")
	}

	condition := meta.FindStatusCondition(tcp.Status.Conditions, kamajiv1alpha1.TenantControlPlaneConditionEncryptionReadyType)
	if condition == nil || condition.Reason != kamajiv1alpha1.EncryptionReasonWaitingForRollout || condition.Message == "" {
		t.Fatalf("expected WaitingForRollout once the configuration is written, got %+v", condition)
	}

	reconcileEncryption(t, r)

	condition = meta.FindStatusCondition(getEncryptionTestTCP(t, c).Status.Conditions, kamajiv1alpha1.TenantControlPlaneConditionEncryptionReadyType)
	if condition == nil || condition.Reason != kamajiv1alpha1.EncryptionReasonWaitingForControlPlane {
		t.Fatalf("expected WaitingForControlPlane without a Deployment, got %+v", condition)
	}
}

func TestEncryptionAdvancesOnlyOnceEveryReplicaRunsTheConfiguration(t *testing.T) {
	r, c := newEncryptionTestReconciler(t, newEncryptionTestTCP())

	reconcileEncryption(t, r)
	addingKey := getEncryptionTestTCP(t, c).EncryptionStatus()

	rollOut(t, c, "a previous configuration")
	reconcileEncryption(t, r)

	if phase := getEncryptionTestTCP(t, c).EncryptionStatus().Phase; phase != kamajiv1alpha1.EncryptionPhaseAddingProvider {
		t.Fatalf("expected to wait in AddingProvider, got %s", phase)
	}

	rollOut(t, c, addingKey.ConfigChecksum)
	reconcileEncryption(t, r)

	promoting := getEncryptionTestTCP(t, c).EncryptionStatus()
	if promoting.Phase != kamajiv1alpha1.EncryptionPhasePromotingProvider {
		t.Fatalf("expected PromotingProvider, got %s", promoting.Phase)
	}

	if promoting.ConfigChecksum == addingKey.ConfigChecksum {
		t.Fatal("promoting the key must change the configuration")
	}

	if names := encryptionConfigSecretNames(t, c); len(names) != 2 {
		t.Fatalf("expected the running and the next configurations to be kept during the rollout, got %v", names)
	}

	rollOut(t, c, promoting.ConfigChecksum)
	reconcileEncryption(t, r)

	names := encryptionConfigSecretNames(t, c)
	if len(names) != 1 || names[0] != encryption.ConfigSecretName(encryptionTestName, promoting.ConfigChecksum) {
		t.Fatalf("expected only the configuration every replica runs, got %v", names)
	}
}

func encryptionConfigSecretNames(t *testing.T, c client.Client) []string {
	t.Helper()

	var secrets corev1.SecretList
	if err := c.List(context.Background(), &secrets, client.InNamespace(encryptionTestNamespace), client.MatchingLabels{constants.ControlPlaneLabelResource: encryptionConfigComponent}); err != nil {
		t.Fatal(err)
	}

	names := make([]string, 0, len(secrets.Items))
	for _, secret := range secrets.Items {
		if secret.Immutable == nil || !*secret.Immutable {
			t.Fatalf("the configuration Secret %s must be immutable", secret.Name)
		}

		names = append(names, secret.Name)
	}

	return names
}

func TestEncryptionConsumesTheRotateAnnotation(t *testing.T) {
	tcp := newEncryptionTestTCP()
	tcp.Finalizers = []string{kamajiv1alpha1.EncryptionFinalizer}
	tcp.Status.Security.Encryption = &kamajiv1alpha1.EncryptionStatus{
		Phase:     kamajiv1alpha1.EncryptionPhaseReady,
		FlowID:    1,
		Resources: []string{"secrets"},
		Readers:   []kamajiv1alpha1.EncryptionReader{{Type: kamajiv1alpha1.EncryptionProviderSecretbox, Key: "key-a"}},
		Keys:      []kamajiv1alpha1.EncryptionKeyStatus{{Name: "key-a", State: kamajiv1alpha1.EncryptionKeyActive, CreatedAt: metav1.Now()}},
	}

	key, _ := encryption.GenerateKey()
	keys := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:        encryption.KeysSecretName(encryptionTestName),
			Namespace:   encryptionTestNamespace,
			Annotations: map[string]string{kamajiv1alpha1.EncryptionRotateAnnotation: ""},
		},
		Data: map[string][]byte{"key-a": key},
	}

	r, c := newEncryptionTestReconciler(t, tcp, keys)
	reconcileEncryption(t, r)

	status := getEncryptionTestTCP(t, c).EncryptionStatus()
	if status.Flow != kamajiv1alpha1.EncryptionFlowRotate || status.Phase != kamajiv1alpha1.EncryptionPhaseAddingProvider {
		t.Fatalf("expected a rotation to start, got %s/%s", status.Flow, status.Phase)
	}

	if err := c.Get(context.Background(), client.ObjectKeyFromObject(keys), keys); err != nil {
		t.Fatal(err)
	}

	if keys.Annotations[kamajiv1alpha1.EncryptionRotateAnnotation] == "" {
		t.Fatal("expected the rotate annotation to be marked as accepted")
	}

	if len(keys.Data) != 3 {
		t.Fatalf("expected two keys and the metadata, got %d entries", len(keys.Data))
	}
}

func encryptionTestKeysSecret(owner, metadata string, annotations map[string]string) *corev1.Secret {
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:        encryption.KeysSecretName(encryptionTestName),
			Namespace:   encryptionTestNamespace,
			Annotations: map[string]string{kamajiv1alpha1.EncryptionOwnerUIDAnnotation: owner},
		},
		Data: map[string][]byte{"key-a": make([]byte, 32), encryption.MetadataSecretKey: []byte(metadata)},
	}
	for key, value := range annotations {
		secret.Annotations[key] = value
	}

	return secret
}

const encryptionPrimaryMetadata = `{"resources":["secrets"],"readers":[{"type":"secretbox","key":"key-a"}],"keys":[{"name":"key-a","state":"Active","createdAt":"2026-12-10T10:00:00Z"}]}`

func TestEncryptionDeletionArchivesKeysStillInUse(t *testing.T) {
	tcp := newEncryptionTestTCP()
	tcp.Finalizers = []string{kamajiv1alpha1.EncryptionFinalizer}
	tcp.DeletionTimestamp = ptr.To(metav1.Now())

	keys := encryptionTestKeysSecret(string(tcp.UID), encryptionPrimaryMetadata, nil)

	r, c := newEncryptionTestReconciler(t, tcp, keys)
	reconcileEncryption(t, r)

	if err := c.Get(context.Background(), client.ObjectKeyFromObject(keys), &corev1.Secret{}); !apierrors.IsNotFound(err) {
		t.Fatalf("the keys Secret name must be freed for a new TenantControlPlane, got %v", err)
	}

	var archived corev1.Secret
	if err := c.Get(context.Background(), client.ObjectKey{Namespace: encryptionTestNamespace, Name: encryption.OrphanKeysSecretName(encryptionTestName, string(tcp.UID))}, &archived); err != nil {
		t.Fatalf("expected the keys to be archived: %v", err)
	}

	if archived.Annotations[kamajiv1alpha1.EncryptionOrphanedAtAnnotation] == "" || archived.Labels[kamajiv1alpha1.EncryptionKeysLabel] != encryptionKeysLabelValue {
		t.Fatalf("expected the archive to be marked as orphaned and kept for backups, got %v %v", archived.Annotations, archived.Labels)
	}

	if string(archived.Data["key-a"]) != string(keys.Data["key-a"]) {
		t.Fatal("expected the archive to hold the key material")
	}
}

func TestEncryptionDeletionDropsPurgeableKeys(t *testing.T) {
	tcp := newEncryptionTestTCP()
	tcp.Finalizers = []string{kamajiv1alpha1.EncryptionFinalizer}
	tcp.DeletionTimestamp = ptr.To(metav1.Now())

	purged := `{"keys":[{"name":"key-a","state":"Retired","createdAt":"2026-01-01T00:00:00Z","retiredAt":"2026-01-02T00:00:00Z","purgeAt":"2026-01-03T00:00:00Z"}]}`
	keys := encryptionTestKeysSecret(string(tcp.UID), purged, nil)

	r, c := newEncryptionTestReconciler(t, tcp, keys)
	reconcileEncryption(t, r)

	var secrets corev1.SecretList
	if err := c.List(context.Background(), &secrets, client.InNamespace(encryptionTestNamespace)); err != nil {
		t.Fatal(err)
	}

	if len(secrets.Items) != 0 {
		t.Fatalf("expected no keys left, got %d Secrets", len(secrets.Items))
	}
}

func TestEncryptionNeverUsesTheKeysOfAnotherTenantControlPlane(t *testing.T) {
	keys := encryptionTestKeysSecret("deleted-tcp-uid", encryptionPrimaryMetadata, nil)
	r, c := newEncryptionTestReconciler(t, newEncryptionTestTCP(), keys)

	reconcileEncryption(t, r)

	tcp := getEncryptionTestTCP(t, c)
	if tcp.EncryptionStatus() != nil {
		t.Fatalf("expected no flow with foreign keys, got %+v", tcp.EncryptionStatus())
	}

	condition := meta.FindStatusCondition(tcp.Status.Conditions, kamajiv1alpha1.TenantControlPlaneConditionEncryptionReadyType)
	if condition == nil || condition.Reason != kamajiv1alpha1.EncryptionReasonKeysSecretConflict {
		t.Fatalf("expected KeysSecretConflict, got %+v", condition)
	}

	if controllerutil.ContainsFinalizer(tcp, kamajiv1alpha1.EncryptionFinalizer) {
		t.Fatal("no finalizer is needed without keys of its own")
	}

	var untouched corev1.Secret
	if err := c.Get(context.Background(), client.ObjectKeyFromObject(keys), &untouched); err != nil {
		t.Fatal(err)
	}

	if untouched.Annotations[kamajiv1alpha1.EncryptionOwnerUIDAnnotation] != "deleted-tcp-uid" || len(untouched.Data) != 2 {
		t.Fatal("the foreign keys Secret must be left untouched")
	}
}

func TestEncryptionIgnoresForeignKeysWithoutEncryption(t *testing.T) {
	tcp := newEncryptionTestTCP()
	tcp.Spec.Security.Encryption = nil
	keys := encryptionTestKeysSecret("deleted-tcp-uid", encryptionPrimaryMetadata, nil)

	r, c := newEncryptionTestReconciler(t, tcp, keys)
	reconcileEncryption(t, r)

	tcp = getEncryptionTestTCP(t, c)
	if tcp.EncryptionStatus() != nil || len(tcp.Status.Conditions) != 0 || len(tcp.Finalizers) != 0 {
		t.Fatalf("a TenantControlPlane without encryption must not be touched, got %+v", tcp.Status)
	}
}

func TestEncryptionBindsTheKeysItGenerates(t *testing.T) {
	r, c := newEncryptionTestReconciler(t, newEncryptionTestTCP())
	reconcileEncryption(t, r)

	var keys corev1.Secret
	if err := c.Get(context.Background(), client.ObjectKey{Namespace: encryptionTestNamespace, Name: encryption.KeysSecretName(encryptionTestName)}, &keys); err != nil {
		t.Fatal(err)
	}

	if keys.Annotations[kamajiv1alpha1.EncryptionOwnerUIDAnnotation] != "tcp-uid" {
		t.Fatalf("expected the owner UID annotation, got %v", keys.Annotations)
	}
}

func TestEncryptionIgnoresTenantControlPlanesWithoutEncryption(t *testing.T) {
	tcp := newEncryptionTestTCP()
	tcp.Spec.Security.Encryption = nil

	r, c := newEncryptionTestReconciler(t, tcp)
	result := reconcileEncryption(t, r)

	if result.RequeueAfter != 0 {
		t.Fatalf("expected no requeue, got %v", result.RequeueAfter)
	}

	if getEncryptionTestTCP(t, c).EncryptionStatus() != nil {
		t.Fatal("expected no encryption status")
	}
}

func newEncryptionReadyTCPWithRotateRequest(t *testing.T) (*kamajiv1alpha1.TenantControlPlane, *corev1.Secret) {
	t.Helper()

	tcp := newEncryptionTestTCP()
	tcp.Finalizers = []string{kamajiv1alpha1.EncryptionFinalizer}
	tcp.Status.Security.Encryption = &kamajiv1alpha1.EncryptionStatus{
		Phase:     kamajiv1alpha1.EncryptionPhaseReady,
		FlowID:    1,
		Resources: []string{"secrets"},
		Readers:   []kamajiv1alpha1.EncryptionReader{{Type: kamajiv1alpha1.EncryptionProviderSecretbox, Key: "key-a"}},
		Keys:      []kamajiv1alpha1.EncryptionKeyStatus{{Name: "key-a", State: kamajiv1alpha1.EncryptionKeyActive, CreatedAt: metav1.Now()}},
	}

	key, err := encryption.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}

	keys := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:        encryption.KeysSecretName(encryptionTestName),
			Namespace:   encryptionTestNamespace,
			Annotations: map[string]string{kamajiv1alpha1.EncryptionRotateAnnotation: ""},
		},
		Data: map[string][]byte{"key-a": key},
	}

	return tcp, keys
}

// A reconciliation reading a TenantControlPlane older than the last transition must not overwrite it.
func TestEncryptionStaleReadDoesNotRevertATransition(t *testing.T) {
	tcp, keys := newEncryptionReadyTCPWithRotateRequest(t)
	r, c := newEncryptionTestReconciler(t, tcp, keys)

	stale := getEncryptionTestTCP(t, c).DeepCopy()

	reconcileEncryption(t, r)

	rotating := getEncryptionTestTCP(t, c).EncryptionStatus()
	if rotating.Flow != kamajiv1alpha1.EncryptionFlowRotate {
		t.Fatalf("expected the rotation to start, got %+v", rotating)
	}

	staleReader := interceptor.NewClient(c.(client.WithWatch), interceptor.Funcs{
		Get: func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if tcp, ok := obj.(*kamajiv1alpha1.TenantControlPlane); ok {
				stale.DeepCopyInto(tcp)

				return nil
			}

			return cl.Get(ctx, key, obj, opts...)
		},
	})
	staleReconciler := &Encryption{Client: staleReader, APIReader: staleReader, RewriteQPS: DefaultEncryptionRewriteQPS}

	result := reconcileEncryption(t, staleReconciler)
	if result.RequeueAfter == 0 {
		t.Fatal("expected a requeue to compute the transition again")
	}

	status := getEncryptionTestTCP(t, c).EncryptionStatus()
	if status.Flow != kamajiv1alpha1.EncryptionFlowRotate || status.Phase != kamajiv1alpha1.EncryptionPhaseAddingProvider {
		t.Fatalf("the stale reconciliation reverted the rotation: %s/%s", status.Flow, status.Phase)
	}

	found := false
	for _, name := range encryptionConfigSecretNames(t, c) {
		found = found || name == encryption.ConfigSecretName(encryptionTestName, rotating.ConfigChecksum)
	}

	if !found {
		t.Fatal("the stale reconciliation pruned the configuration of the running phase")
	}
}

// The rotate request is consumed only once the transition recording it is persisted.
func TestEncryptionKeepsTheRotateRequestWhenTheStatusIsNotWritten(t *testing.T) {
	tcp, keys := newEncryptionReadyTCPWithRotateRequest(t)
	r, c := newEncryptionTestReconciler(t, tcp, keys)

	conflicting := interceptor.NewClient(c.(client.WithWatch), interceptor.Funcs{
		SubResourceUpdate: func(context.Context, client.Client, string, client.Object, ...client.SubResourceUpdateOption) error {
			return apierrors.NewConflict(kamajiv1alpha1.GroupVersion.WithResource("tenantcontrolplanes").GroupResource(), encryptionTestName, errors.New("changed"))
		},
	})
	r.Client = conflicting

	reconcileEncryption(t, r)

	if err := c.Get(context.Background(), client.ObjectKeyFromObject(keys), keys); err != nil {
		t.Fatal(err)
	}

	if value := keys.Annotations[kamajiv1alpha1.EncryptionRotateAnnotation]; value != "" {
		t.Fatalf("the rotate request was consumed without being recorded: %q", value)
	}

	if phase := getEncryptionTestTCP(t, c).EncryptionStatus().Phase; phase != kamajiv1alpha1.EncryptionPhaseReady {
		t.Fatalf("expected the status untouched, got %s", phase)
	}
}
