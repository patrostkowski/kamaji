// Copyright 2022 Clastix Labs
// SPDX-License-Identifier: Apache-2.0

package encryption

import (
	"context"
	"errors"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	fakediscovery "k8s.io/client-go/discovery/fake"
	fakedynamic "k8s.io/client-go/dynamic/fake"
	clienttesting "k8s.io/client-go/testing"

	kamajiv1alpha1 "github.com/clastix/kamaji/api/v1alpha1"
)

var (
	secretsGVR    = schema.GroupVersionResource{Version: "v1", Resource: "secrets"}
	configMapsGVR = schema.GroupVersionResource{Version: "v1", Resource: "configmaps"}
)

func rewriteSecret(name string) *corev1.Secret {
	return &corev1.Secret{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"}, ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"}}
}

func newRewriter(objects ...runtime.Object) (Rewriter, *fakedynamic.FakeDynamicClient) {
	scheme := runtime.NewScheme()
	Expect(corev1.AddToScheme(scheme)).To(Succeed())

	dynamicClient := fakedynamic.NewSimpleDynamicClientWithCustomListKinds(scheme, map[schema.GroupVersionResource]string{
		apiServicesGVR: "APIServiceList",
		{Group: "metrics.k8s.io", Version: "v1beta1", Resource: "pods"}: "PodMetricsList",
	}, objects...)

	discoveryClient := &fakediscovery.FakeDiscovery{Fake: &clienttesting.Fake{}}
	discoveryClient.Resources = []*metav1.APIResourceList{
		{
			GroupVersion: "v1",
			APIResources: []metav1.APIResource{
				{Name: "secrets", Namespaced: true, Kind: "Secret", Verbs: []string{"list", "update"}},
				{Name: "configmaps", Namespaced: true, Kind: "ConfigMap", Verbs: []string{"list", "update"}},
				{Name: "secrets/status", Namespaced: true, Kind: "Secret", Verbs: []string{"update"}},
				{Name: "bindings", Namespaced: true, Kind: "Binding", Verbs: []string{"create"}},
			},
		},
		{
			GroupVersion: "apps/v1",
			APIResources: []metav1.APIResource{{Name: "deployments", Namespaced: true, Kind: "Deployment", Verbs: []string{"list", "update"}}},
		},
		{
			GroupVersion: "metrics.k8s.io/v1beta1",
			APIResources: []metav1.APIResource{{Name: "pods", Namespaced: true, Kind: "PodMetrics", Verbs: []string{"list", "update"}}},
		},
	}

	return Rewriter{Dynamic: dynamicClient, Discovery: discoveryClient}, dynamicClient
}

func aggregatedAPIService() *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "apiregistration.k8s.io/v1",
		"kind":       "APIService",
		"metadata":   map[string]any{"name": "v1beta1.metrics.k8s.io"},
		"spec":       map[string]any{"group": "metrics.k8s.io", "service": map[string]any{"name": "metrics-server"}},
	}}
}

var _ = Describe("Encryption data rewrite", func() {
	ctx := context.Background()

	DescribeTable("resolves the configured resources",
		func(resources []string, expected []schema.GroupVersionResource) {
			rewriter, _ := newRewriter(aggregatedAPIService())
			gvrs, err := rewriter.ResolveResources(ctx, resources)
			Expect(err).NotTo(HaveOccurred())
			Expect(gvrs).To(Equal(expected))
		},
		Entry("core resource", []string{"secrets"}, []schema.GroupVersionResource{secretsGVR}),
		Entry("core wildcard", []string{"*."}, []schema.GroupVersionResource{configMapsGVR, secretsGVR}),
		Entry("group wildcard", []string{"*.apps"}, []schema.GroupVersionResource{{Group: "apps", Version: "v1", Resource: "deployments"}}),
		Entry("everything but aggregated APIs and subresources", []string{"*.*"}, []schema.GroupVersionResource{
			configMapsGVR, secretsGVR, {Group: "apps", Version: "v1", Resource: "deployments"},
		}),
	)

	It("rewrites every object and completes the pass", func() {
		rewriter, dynamicClient := newRewriter(rewriteSecret("a"), rewriteSecret("b"))
		progress := &kamajiv1alpha1.EncryptionRewriteStatus{Pass: 1}

		done, err := rewriter.Step(ctx, []schema.GroupVersionResource{secretsGVR}, progress)
		Expect(err).NotTo(HaveOccurred())
		Expect(done).To(BeTrue())
		Expect(progress.Processed).To(Equal(int64(2)))
		Expect(progress.Completed).To(ConsistOf(secretsGVR.String()))

		updates := 0
		for _, action := range dynamicClient.Actions() {
			if action.GetVerb() == "update" {
				updates++
			}
		}
		Expect(updates).To(Equal(2))
	})

	It("moves to the next resource before completing", func() {
		rewriter, _ := newRewriter(rewriteSecret("a"))
		progress := &kamajiv1alpha1.EncryptionRewriteStatus{Pass: 1}

		done, err := rewriter.Step(ctx, []schema.GroupVersionResource{configMapsGVR, secretsGVR}, progress)
		Expect(err).NotTo(HaveOccurred())
		Expect(done).To(BeFalse())

		done, err = rewriter.Step(ctx, []schema.GroupVersionResource{configMapsGVR, secretsGVR}, progress)
		Expect(err).NotTo(HaveOccurred())
		Expect(done).To(BeTrue())
		Expect(progress.Completed).To(ConsistOf(configMapsGVR.String(), secretsGVR.String()))
	})

	It("retries conflicts and skips deleted objects", func() {
		rewriter, dynamicClient := newRewriter(rewriteSecret("conflict"), rewriteSecret("gone"))
		conflicts := 0
		dynamicClient.PrependReactor("update", "secrets", func(action clienttesting.Action) (bool, runtime.Object, error) {
			name := action.(clienttesting.UpdateAction).GetObject().(*unstructured.Unstructured).GetName() //nolint:forcetypeassert
			if name == "gone" {
				return true, nil, apierrors.NewNotFound(secretsGVR.GroupResource(), name)
			}
			if conflicts == 0 {
				conflicts++

				return true, nil, apierrors.NewConflict(secretsGVR.GroupResource(), name, errors.New("changed"))
			}

			return false, nil, nil
		})

		progress := &kamajiv1alpha1.EncryptionRewriteStatus{Pass: 1}
		_, err := rewriter.Step(ctx, []schema.GroupVersionResource{secretsGVR}, progress)
		Expect(err).NotTo(HaveOccurred())
		Expect(conflicts).To(Equal(1))
		Expect(progress.Processed).To(Equal(int64(1)))
		Expect(progress.Failed).To(BeZero())
	})

	It("accounts for rejected objects", func() {
		rewriter, dynamicClient := newRewriter(rewriteSecret("blocked"))
		dynamicClient.PrependReactor("update", "secrets", func(clienttesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(secretsGVR.GroupResource(), "blocked", errors.New("denied by policy"))
		})

		progress := &kamajiv1alpha1.EncryptionRewriteStatus{Pass: 1, FailedRefs: []string{"secrets/default/blocked"}}
		done, err := rewriter.Step(ctx, []schema.GroupVersionResource{secretsGVR}, progress)
		Expect(err).NotTo(HaveOccurred())
		Expect(done).To(BeTrue())
		Expect(progress.Failed).To(Equal(int64(1)))
		Expect(progress.FailedRefs).To(Equal([]string{"secrets/default/blocked"}))
	})

	It("restarts a resource when the continue token expired", func() {
		rewriter, dynamicClient := newRewriter(rewriteSecret("a"))
		dynamicClient.PrependReactor("list", "secrets", func(clienttesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewResourceExpired("continue token expired")
		})

		progress := &kamajiv1alpha1.EncryptionRewriteStatus{Pass: 1, Current: secretsGVR.String(), Continue: "token"}
		done, err := rewriter.Step(ctx, []schema.GroupVersionResource{secretsGVR}, progress)
		Expect(err).NotTo(HaveOccurred())
		Expect(done).To(BeFalse())
		Expect(progress.Continue).To(BeEmpty())
		Expect(progress.Current).To(Equal(secretsGVR.String()))
	})

	It("is done when nothing is left to rewrite", func() {
		rewriter, _ := newRewriter()
		done, err := rewriter.Step(ctx, nil, &kamajiv1alpha1.EncryptionRewriteStatus{Pass: 1})
		Expect(err).NotTo(HaveOccurred())
		Expect(done).To(BeTrue())
	})
})
