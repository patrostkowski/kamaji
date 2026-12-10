// Copyright 2022 Clastix Labs
// SPDX-License-Identifier: Apache-2.0

package encryption

import (
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	kamajiv1alpha1 "github.com/clastix/kamaji/api/v1alpha1"
)

var _ = Describe("Encryption keys", func() {
	It("generates random 32 bytes keys", func() {
		first, err := GenerateKey()
		Expect(err).NotTo(HaveOccurred())
		second, err := GenerateKey()
		Expect(err).NotTo(HaveOccurred())

		Expect(first).To(HaveLen(32))
		Expect(first).NotTo(Equal(second))
	})

	It("names keys after the time, never reusing a name", func() {
		now := time.Date(2026, 12, 10, 10, 15, 0, 0, time.UTC)
		Expect(NewKeyName(now, func(string) bool { return false })).To(Equal("key-20261210t101500z"))

		taken := map[string]bool{"key-20261210t101500z": true, "key-20261210t101500z-1": true}
		Expect(NewKeyName(now, func(name string) bool { return taken[name] })).To(Equal("key-20261210t101500z-2"))
	})

	It("round trips the keys Secret, keeping unknown keys and dropping purged ones", func() {
		secret := &corev1.Secret{Data: map[string][]byte{"key-orphan": []byte("orphan"), "key-purged": []byte("purged")}}
		metadata := Metadata{
			Resources: []string{"secrets"},
			Keys:      []kamajiv1alpha1.EncryptionKeyStatus{{Name: "key-a", State: kamajiv1alpha1.EncryptionKeyActive, CreatedAt: metav1.NewTime(time.Unix(100, 0).UTC())}},
		}

		Expect(WriteKeysSecret(secret, WriteKeysSecretParams{
			Material: KeyMaterial{"key-a": []byte("a")},
			Metadata: metadata,
			Purged:   []string{"key-purged"},
		})).To(Succeed())

		material, read, err := ReadKeysSecret(secret)
		Expect(err).NotTo(HaveOccurred())
		Expect(material).To(HaveKey("key-a"))
		Expect(material).To(HaveKey("key-orphan"))
		Expect(material).NotTo(HaveKey("key-purged"))
		Expect(material).NotTo(HaveKey(MetadataSecretKey))
		Expect(read.Resources).To(Equal(metadata.Resources))
		Expect(read.Keys).To(HaveLen(1))
		Expect(read.Keys[0].Name).To(Equal("key-a"))
	})

	It("rejects corrupted metadata", func() {
		_, _, err := ReadKeysSecret(&corev1.Secret{Data: map[string][]byte{MetadataSecretKey: []byte("{")}})
		Expect(err).To(HaveOccurred())
	})
})
