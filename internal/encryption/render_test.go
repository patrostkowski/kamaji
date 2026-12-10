// Copyright 2022 Clastix Labs
// SPDX-License-Identifier: Apache-2.0

package encryption

import (
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	apiserverv1 "k8s.io/apiserver/pkg/apis/apiserver/v1"
	"sigs.k8s.io/yaml"

	kamajiv1alpha1 "github.com/clastix/kamaji/api/v1alpha1"
)

func renderedProviders(status *kamajiv1alpha1.EncryptionStatus, material KeyMaterial) []apiserverv1.ProviderConfiguration {
	rendered, err := Render(status, material)
	Expect(err).NotTo(HaveOccurred())

	var config apiserverv1.EncryptionConfiguration
	Expect(yaml.Unmarshal(rendered.Data, &config)).To(Succeed())
	Expect(config.Resources).To(HaveLen(1))

	return config.Resources[0].Providers
}

func keyNames(provider apiserverv1.ProviderConfiguration) []string {
	names := make([]string, 0, len(provider.Secretbox.Keys))
	for _, key := range provider.Secretbox.Keys {
		names = append(names, key.Name)
	}

	return names
}

var _ = Describe("Encryption configuration rendering", func() {
	var material KeyMaterial

	BeforeEach(func() {
		material = KeyMaterial{}
		for _, name := range []string{"key-old", "key-new"} {
			material[name], _ = GenerateKey()
		}
	})

	status := func(readers ...kamajiv1alpha1.EncryptionReader) *kamajiv1alpha1.EncryptionStatus {
		return &kamajiv1alpha1.EncryptionStatus{Resources: []string{"secrets"}, Readers: readers}
	}

	It("renders nothing for identity alone", func() {
		for _, s := range []*kamajiv1alpha1.EncryptionStatus{nil, status(), status(identityReader)} {
			rendered, err := Render(s, material)
			Expect(err).NotTo(HaveOccurred())
			Expect(rendered).To(BeNil())
		}
	})

	It("renders the readers in order, the first one encrypting", func() {
		providers := renderedProviders(status(identityReader, secretboxReader("key-new")), material)
		Expect(providers).To(HaveLen(2))
		Expect(providers[0].Identity).NotTo(BeNil())
		Expect(keyNames(providers[1])).To(Equal([]string{"key-new"}))

		providers = renderedProviders(status(secretboxReader("key-new"), identityReader), material)
		Expect(providers[0].Secretbox).NotTo(BeNil())
		Expect(providers[1].Identity).NotTo(BeNil())
	})

	It("groups consecutive keys in a single secretbox provider, keeping their order", func() {
		providers := renderedProviders(status(secretboxReader("key-new"), secretboxReader("key-old")), material)
		Expect(providers).To(HaveLen(1))
		Expect(keyNames(providers[0])).To(Equal([]string{"key-new", "key-old"}))
	})

	It("is deterministic", func() {
		s := status(secretboxReader("key-old"))
		first, err := Render(s, material)
		Expect(err).NotTo(HaveOccurred())
		second, err := Render(s, material)
		Expect(err).NotTo(HaveOccurred())
		Expect(second.Checksum).To(Equal(first.Checksum))
	})

	It("fails without material or with an unknown provider", func() {
		_, err := Render(status(secretboxReader("key-missing")), material)
		Expect(err).To(HaveOccurred())

		_, err = Render(status(kamajiv1alpha1.EncryptionReader{Type: "aescbc", Key: "key-old"}), material)
		Expect(err).To(MatchError(ContainSubstring("unsupported encryption provider")))
	})

	DescribeTable("validates resources with the upstream rules",
		func(resources []string, valid bool) {
			err := ValidateResources(resources)
			if valid {
				Expect(err).NotTo(HaveOccurred())
			} else {
				Expect(err).To(HaveOccurred())
			}
		},
		Entry("secrets", []string{"secrets"}, true),
		Entry("everything", []string{"*.*"}, true),
		Entry("bare star", []string{"*"}, false),
		Entry("overlap", []string{"secrets", "*."}, false),
		Entry("events group", []string{"*.events.k8s.io"}, false),
		Entry("resource across groups", []string{"secrets.*"}, false),
	)
})
