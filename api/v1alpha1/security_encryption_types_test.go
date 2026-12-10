// Copyright 2022 Clastix Labs
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import (
	"context"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func encryptionTCP(encryption map[string]any) *unstructured.Unstructured {
	spec := map[string]any{
		"controlPlane": map[string]any{
			"service": map[string]any{"serviceType": string(ServiceTypeClusterIP)},
		},
		"kubernetes": map[string]any{
			"version": "v1.36.3",
			"kubelet": map[string]any{"cgroupfs": "systemd"},
		},
	}
	if encryption != nil {
		spec["security"] = map[string]any{"encryption": encryption}
	}

	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": GroupVersion.String(),
		"kind":       "TenantControlPlane",
		"metadata": map[string]any{
			"generateName": "tcp-encryption-",
			"namespace":    "default",
		},
		"spec": spec,
	}}
}

func createEncryptionTCP(ctx context.Context, encryption map[string]any) *unstructured.Unstructured {
	obj := encryptionTCP(encryption)
	Expect(k8sClient.Create(ctx, obj)).To(Succeed())
	DeferCleanup(func() {
		Expect(k8sClient.Delete(ctx, obj)).To(Succeed())
	})

	return obj
}

var _ = Describe("Encryption at rest validation", func() {
	var ctx context.Context

	BeforeEach(func() {
		ctx = context.Background()
	})

	It("defaults an empty encryption block", func() {
		obj := createEncryptionTCP(ctx, map[string]any{})

		resources, found, err := unstructured.NestedStringSlice(obj.Object, "spec", "security", "encryption", "resources")
		Expect(err).NotTo(HaveOccurred())
		Expect(found).To(BeTrue())
		Expect(resources).To(Equal([]string{"secrets"}))

		retention, found, err := unstructured.NestedString(obj.Object, "spec", "security", "encryption", "rotation", "retiredKeyRetention")
		Expect(err).NotTo(HaveOccurred())
		Expect(found).To(BeTrue())
		Expect(retention).To(Equal("720h"))

		provider, found, err := unstructured.NestedString(obj.Object, "spec", "security", "encryption", "provider", "type")
		Expect(err).NotTo(HaveOccurred())
		Expect(found).To(BeTrue())
		Expect(provider).To(Equal(string(EncryptionProviderSecretbox)))
	})

	DescribeTable("rejects providers not supported as a target",
		func(providerType string) {
			obj := encryptionTCP(map[string]any{"provider": map[string]any{"type": providerType}})
			Expect(k8sClient.Create(ctx, obj)).NotTo(Succeed())
		},
		Entry("identity is internal", "identity"),
		Entry("aescbc", "aescbc"),
		Entry("kms not yet", "kms"),
	)

	It("does not add encryption when omitted", func() {
		obj := createEncryptionTCP(ctx, nil)

		_, found, err := unstructured.NestedMap(obj.Object, "spec", "security", "encryption")
		Expect(err).NotTo(HaveOccurred())
		Expect(found).To(BeFalse())
	})

	DescribeTable("accepts well formed resources",
		func(resources []any) {
			createEncryptionTCP(ctx, map[string]any{"resources": resources})
		},
		Entry("core resource", []any{"secrets"}),
		Entry("grouped resource", []any{"deployments.apps"}),
		Entry("core wildcard", []any{"*."}),
		Entry("group wildcard", []any{"*.apps"}),
		Entry("everything", []any{"*.*"}),
		Entry("several", []any{"secrets", "configmaps"}),
	)

	DescribeTable("rejects malformed resources",
		func(resources []any) {
			Expect(k8sClient.Create(ctx, encryptionTCP(map[string]any{"resources": resources}))).NotTo(Succeed())
		},
		Entry("capital letters", []any{"Secrets"}),
		Entry("bare star", []any{"*"}),
		Entry("empty list", []any{}),
		Entry("leading dot", []any{".secrets"}),
	)

	It("rejects a negative retention", func() {
		obj := encryptionTCP(map[string]any{"rotation": map[string]any{"retiredKeyRetention": "-1h"}})
		Expect(k8sClient.Create(ctx, obj)).NotTo(Succeed())
	})

	It("rejects changing resources while encryption is set", func() {
		obj := createEncryptionTCP(ctx, map[string]any{"resources": []any{"secrets"}})

		Expect(unstructured.SetNestedStringSlice(obj.Object, []string{"secrets", "configmaps"}, "spec", "security", "encryption", "resources")).To(Succeed())
		Expect(k8sClient.Update(ctx, obj)).NotTo(Succeed())
	})

	It("allows removing the encryption block", func() {
		obj := createEncryptionTCP(ctx, map[string]any{})

		unstructured.RemoveNestedField(obj.Object, "spec", "security", "encryption")
		Expect(k8sClient.Update(ctx, obj)).To(Succeed())
	})
})
