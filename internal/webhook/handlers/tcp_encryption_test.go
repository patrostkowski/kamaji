// Copyright 2022 Clastix Labs
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"context"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	kamajiv1alpha1 "github.com/clastix/kamaji/api/v1alpha1"
	"github.com/clastix/kamaji/internal/builders/controlplane"
)

var _ = Describe("TCP encryption webhook", func() {
	var (
		ctx context.Context
		t   TenantControlPlaneEncryption
		tcp *kamajiv1alpha1.TenantControlPlane
	)

	create := func(object *kamajiv1alpha1.TenantControlPlane) error {
		_, err := t.OnCreate(object)(ctx, admission.Request{})

		return err
	}
	update := func(object, previous *kamajiv1alpha1.TenantControlPlane) error {
		_, err := t.OnUpdate(object, previous)(ctx, admission.Request{})

		return err
	}
	handWired := func(object *kamajiv1alpha1.TenantControlPlane, flag string) {
		object.Spec.ControlPlane.Deployment.ExtraArgs = &kamajiv1alpha1.ControlPlaneExtraArgs{APIServer: []string{flag}}
	}

	BeforeEach(func() {
		ctx = context.Background()
		tcp = &kamajiv1alpha1.TenantControlPlane{
			ObjectMeta: metav1.ObjectMeta{Name: "tcp", Namespace: "default"},
			Spec: kamajiv1alpha1.TenantControlPlaneSpec{
				DataStore:  "foo",
				Kubernetes: kamajiv1alpha1.KubernetesSpec{Version: "v1.36.0"},
				Security: kamajiv1alpha1.SecuritySpec{
					Encryption: &kamajiv1alpha1.EncryptionSpec{Resources: []string{"secrets"}},
				},
			},
		}
	})

	It("allows a managed encryption setup", func() {
		Expect(create(tcp)).To(Succeed())
	})

	It("allows everything without encryption", func() {
		tcp.Spec.Security.Encryption = nil
		handWired(tcp, controlplane.EncryptionConfigFlag+"=/etc/hand/wired.yaml")
		tcp.Spec.ControlPlane.Deployment.AdditionalVolumes = []corev1.Volume{{Name: controlplane.EncryptionConfigVolume}}
		Expect(create(tcp)).To(Succeed())

		previous := tcp.DeepCopy()
		tcp.Spec.DataStore = "bar"
		Expect(update(tcp, previous)).To(Succeed())
	})

	DescribeTable("rejects hand wired encryption flags",
		func(flag string) {
			handWired(tcp, flag)
			Expect(create(tcp)).To(MatchError(ContainSubstring("managed by Kamaji")))
		},
		Entry("config", controlplane.EncryptionConfigFlag+"=/etc/hand/wired.yaml"),
		Entry("automatic reload", controlplane.EncryptionConfigReloadFlag),
	)

	It("rejects the reserved volume name", func() {
		tcp.Spec.ControlPlane.Deployment.AdditionalVolumes = []corev1.Volume{{Name: controlplane.EncryptionConfigVolume}}
		Expect(create(tcp)).To(MatchError(ContainSubstring("reserved")))
	})

	It("rejects resources the upstream validation refuses", func() {
		tcp.Spec.Security.Encryption.Resources = []string{"secrets", "*."}
		Expect(create(tcp)).To(MatchError(ContainSubstring("spec.security.encryption.resources")))
	})

	It("keeps guarding while a disable flow runs", func() {
		tcp.Spec.Security.Encryption = nil
		tcp.Status.Security.Encryption = &kamajiv1alpha1.EncryptionStatus{Phase: kamajiv1alpha1.EncryptionPhasePromotingProvider}
		handWired(tcp, controlplane.EncryptionConfigFlag+"=/etc/hand/wired.yaml")
		Expect(create(tcp)).NotTo(Succeed())
	})

	Describe("while a flow runs", func() {
		var previous *kamajiv1alpha1.TenantControlPlane

		BeforeEach(func() {
			tcp.Status.Security.Encryption = &kamajiv1alpha1.EncryptionStatus{Phase: kamajiv1alpha1.EncryptionPhaseRewritingData}
			previous = tcp.DeepCopy()
		})

		It("rejects a datastore migration", func() {
			tcp.Spec.DataStore = "bar"
			Expect(update(tcp, previous)).To(MatchError(ContainSubstring("RewritingData")))
		})

		It("rejects a version upgrade", func() {
			tcp.Spec.Kubernetes.Version = "v1.37.0"
			Expect(update(tcp, previous)).To(MatchError(ContainSubstring("Kubernetes version")))
		})

		It("allows removing encryption", func() {
			tcp.Spec.Security.Encryption = nil
			Expect(update(tcp, previous)).To(Succeed())
		})

		It("allows both once Ready", func() {
			tcp.Status.Security.Encryption.Phase = kamajiv1alpha1.EncryptionPhaseReady
			previous = tcp.DeepCopy()
			tcp.Spec.DataStore = "bar"
			tcp.Spec.Kubernetes.Version = "v1.37.0"
			Expect(update(tcp, previous)).To(Succeed())
		})
	})
})
