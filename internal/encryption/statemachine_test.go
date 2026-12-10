// Copyright 2022 Clastix Labs
// SPDX-License-Identifier: Apache-2.0

package encryption

import (
	"fmt"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	kamajiv1alpha1 "github.com/clastix/kamaji/api/v1alpha1"
)

// machine drives the state machine like the controller does, generating the material of the added keys.
type machine struct {
	spec     *kamajiv1alpha1.EncryptionSpec
	status   *kamajiv1alpha1.EncryptionStatus
	material KeyMaterial
	now      time.Time
	keys     int
}

func newMachine() *machine {
	return &machine{
		spec:     &kamajiv1alpha1.EncryptionSpec{Resources: []string{"secrets"}},
		material: KeyMaterial{},
		now:      time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC),
	}
}

type stepOptions struct {
	barrier, rewriteDone, rotate bool
}

func (m *machine) step(opts stepOptions) Output {
	m.now = m.now.Add(time.Minute)
	m.keys++

	out := Next(Input{
		Spec:            m.spec,
		Status:          m.status,
		Now:             m.now,
		NewKeyName:      fmt.Sprintf("key-%d", m.keys),
		RotateRequested: opts.rotate,
		BarrierMet:      opts.barrier,
		RewriteDone:     opts.rewriteDone,
	})

	if out.AddedKey != "" {
		key, err := GenerateKey()
		Expect(err).NotTo(HaveOccurred())
		m.material[out.AddedKey] = key
	}

	rendered, err := Render(out.Status, m.material)
	Expect(err).NotTo(HaveOccurred(), "every phase must render a valid configuration")

	if out.Status != nil {
		out.Status.ConfigChecksum = ""
		if rendered != nil {
			out.Status.ConfigChecksum = rendered.Checksum
		}
	}

	m.status = out.Status

	return out
}

func (m *machine) phase() kamajiv1alpha1.EncryptionPhase {
	if m.status == nil {
		return kamajiv1alpha1.EncryptionPhaseDisabled
	}

	return m.status.Phase
}

func (m *machine) keyState(name string) kamajiv1alpha1.EncryptionKeyState {
	for _, key := range m.status.Keys {
		if key.Name == name {
			return key.State
		}
	}

	return ""
}

func (m *machine) readers() []kamajiv1alpha1.EncryptionReader {
	return m.status.Readers
}

func secretboxReader(key string) kamajiv1alpha1.EncryptionReader {
	return kamajiv1alpha1.EncryptionReader{Type: kamajiv1alpha1.EncryptionProviderSecretbox, Key: key}
}

// enable runs the whole enable flow and returns the primary key.
func (m *machine) enable() string {
	out := m.step(stepOptions{})
	Expect(m.phase()).To(Equal(kamajiv1alpha1.EncryptionPhaseAddingProvider))
	m.step(stepOptions{barrier: true})
	m.step(stepOptions{barrier: true})
	m.step(stepOptions{rewriteDone: true})
	m.step(stepOptions{barrier: true})
	Expect(m.phase()).To(Equal(kamajiv1alpha1.EncryptionPhaseReady))

	return out.AddedKey
}

// disable runs the whole disable flow.
func (m *machine) disable() {
	m.spec = nil
	m.step(stepOptions{})
	m.step(stepOptions{barrier: true})
	m.step(stepOptions{barrier: true})
	m.step(stepOptions{rewriteDone: true})
	m.step(stepOptions{barrier: true})
	Expect(m.phase()).To(Equal(kamajiv1alpha1.EncryptionPhaseDisabled))
}

var _ = Describe("Encryption state machine", func() {
	var m *machine

	BeforeEach(func() {
		m = newMachine()
	})

	It("does nothing when encryption was never requested", func() {
		m.spec = nil
		out := m.step(stepOptions{barrier: true})
		Expect(out.Status).To(BeNil())
	})

	It("enables encryption on plaintext data", func() {
		out := m.step(stepOptions{})
		key := secretboxReader(out.AddedKey)
		Expect(m.phase()).To(Equal(kamajiv1alpha1.EncryptionPhaseAddingProvider))
		Expect(m.status.Flow).To(Equal(kamajiv1alpha1.EncryptionFlowEnable))
		Expect(m.status.FlowID).To(Equal(int64(1)))
		Expect(m.status.Resources).To(Equal([]string{"secrets"}))
		Expect(m.status.Target).To(Equal(&key))
		Expect(m.readers()).To(Equal([]kamajiv1alpha1.EncryptionReader{identityReader, key}), "the key decrypts everywhere before encrypting")
		Expect(m.keyState(out.AddedKey)).To(Equal(kamajiv1alpha1.EncryptionKeyActive))
		Expect(m.status.PrimaryKey).To(BeEmpty())

		By("waiting for the rollout")
		m.step(stepOptions{})
		Expect(m.phase()).To(Equal(kamajiv1alpha1.EncryptionPhaseAddingProvider))

		m.step(stepOptions{barrier: true})
		Expect(m.phase()).To(Equal(kamajiv1alpha1.EncryptionPhasePromotingProvider))
		Expect(m.readers()).To(Equal([]kamajiv1alpha1.EncryptionReader{key, identityReader}), "plaintext stays readable until the rewrite")
		Expect(m.status.PrimaryKey).To(Equal(out.AddedKey))

		m.step(stepOptions{barrier: true})
		Expect(m.phase()).To(Equal(kamajiv1alpha1.EncryptionPhaseRewritingData))
		Expect(m.status.Rewrite.Pass).To(Equal(int32(1)))

		By("rewriting until the pass is done")
		m.step(stepOptions{barrier: true})
		Expect(m.phase()).To(Equal(kamajiv1alpha1.EncryptionPhaseRewritingData))

		m.step(stepOptions{rewriteDone: true})
		Expect(m.phase()).To(Equal(kamajiv1alpha1.EncryptionPhaseRetiringProvider))
		Expect(m.readers()).To(Equal([]kamajiv1alpha1.EncryptionReader{key}))

		m.step(stepOptions{barrier: true})
		Expect(m.phase()).To(Equal(kamajiv1alpha1.EncryptionPhaseReady))
		Expect(m.status.Flow).To(BeEmpty())
		Expect(m.status.Target).To(BeNil())
		Expect(m.status.ConfigChecksum).NotTo(BeEmpty())
	})

	It("rotates the key and retires the old one", func() {
		old := m.enable()

		out := m.step(stepOptions{rotate: true})
		Expect(out.RotateConsumed).To(BeTrue())
		Expect(m.phase()).To(Equal(kamajiv1alpha1.EncryptionPhaseAddingProvider))
		Expect(m.status.Flow).To(Equal(kamajiv1alpha1.EncryptionFlowRotate))
		Expect(m.status.Pending).To(BeEmpty())
		Expect(m.readers()).To(Equal([]kamajiv1alpha1.EncryptionReader{secretboxReader(old), secretboxReader(out.AddedKey)}))

		m.step(stepOptions{barrier: true})
		Expect(m.readers()).To(Equal([]kamajiv1alpha1.EncryptionReader{secretboxReader(out.AddedKey), secretboxReader(old)}))
		Expect(m.status.PrimaryKey).To(Equal(out.AddedKey))

		m.step(stepOptions{barrier: true})
		retired := m.step(stepOptions{rewriteDone: true})
		Expect(retired.RetiredKeys).To(ConsistOf(old))
		Expect(m.keyState(old)).To(Equal(kamajiv1alpha1.EncryptionKeyRetired))
		Expect(m.keyState(out.AddedKey)).To(Equal(kamajiv1alpha1.EncryptionKeyActive))

		m.step(stepOptions{barrier: true})
		Expect(m.phase()).To(Equal(kamajiv1alpha1.EncryptionPhaseReady))
		Expect(m.status.LastRotationTime).NotTo(BeNil())
		Expect(m.status.FlowID).To(Equal(int64(2)))
	})

	It("queues a rotation requested during a flow", func() {
		m.step(stepOptions{})
		m.step(stepOptions{barrier: true, rotate: true})
		Expect(m.status.Pending).To(ConsistOf(kamajiv1alpha1.EncryptionRequestRotate))
		Expect(m.status.Flow).To(Equal(kamajiv1alpha1.EncryptionFlowEnable))

		m.step(stepOptions{barrier: true, rotate: true})
		Expect(m.status.Pending).To(HaveLen(1), "a rotation is queued once")

		m.step(stepOptions{rewriteDone: true})
		m.step(stepOptions{barrier: true})
		Expect(m.phase()).To(Equal(kamajiv1alpha1.EncryptionPhaseReady))

		m.step(stepOptions{})
		Expect(m.status.Flow).To(Equal(kamajiv1alpha1.EncryptionFlowRotate))
		Expect(m.status.Pending).To(BeEmpty())
	})

	It("keeps the old key while the rewrite fails", func() {
		old := m.enable()
		m.step(stepOptions{rotate: true})
		m.step(stepOptions{barrier: true})
		m.step(stepOptions{barrier: true})

		m.status.Rewrite.Failed = 1
		m.status.Rewrite.FailedRefs = []string{"secrets/default/blocked"}
		m.step(stepOptions{rewriteDone: true})
		Expect(m.phase()).To(Equal(kamajiv1alpha1.EncryptionPhaseRewritingData))
		Expect(m.status.Rewrite.Pass).To(Equal(int32(2)))
		Expect(m.status.Rewrite.FailedRefs).To(ConsistOf("secrets/default/blocked"))
		Expect(m.readers()).To(ContainElement(secretboxReader(old)))

		m.step(stepOptions{rewriteDone: true})
		Expect(m.phase()).To(Equal(kamajiv1alpha1.EncryptionPhaseRetiringProvider))
		Expect(m.keyState(old)).To(Equal(kamajiv1alpha1.EncryptionKeyRetired))
	})

	It("disables encryption keeping every replica able to read every value", func() {
		key := secretboxReader(m.enable())
		m.spec = nil

		m.step(stepOptions{})
		Expect(m.phase()).To(Equal(kamajiv1alpha1.EncryptionPhaseAddingProvider))
		Expect(m.status.Flow).To(Equal(kamajiv1alpha1.EncryptionFlowDisable))
		Expect(m.readers()).To(Equal([]kamajiv1alpha1.EncryptionReader{key, identityReader}), "plaintext is readable everywhere before being written anywhere")

		m.step(stepOptions{barrier: true})
		Expect(m.phase()).To(Equal(kamajiv1alpha1.EncryptionPhasePromotingProvider))
		Expect(m.readers()).To(Equal([]kamajiv1alpha1.EncryptionReader{identityReader, key}))

		m.step(stepOptions{barrier: true})
		Expect(m.phase()).To(Equal(kamajiv1alpha1.EncryptionPhaseRewritingData))

		m.step(stepOptions{rewriteDone: true})
		Expect(m.phase()).To(Equal(kamajiv1alpha1.EncryptionPhaseRetiringProvider))
		Expect(m.status.ConfigChecksum).To(BeEmpty(), "identity alone runs without a configuration")

		m.step(stepOptions{barrier: true})
		Expect(m.phase()).To(Equal(kamajiv1alpha1.EncryptionPhaseDisabled))
		Expect(m.keyState(key.Key)).To(Equal(kamajiv1alpha1.EncryptionKeyRetired))
		Expect(m.status.PrimaryKey).To(BeEmpty())
		Expect(m.status.Resources).To(BeEmpty())
	})

	It("completes a running enable before disabling", func() {
		m.step(stepOptions{})
		m.spec = nil

		m.step(stepOptions{barrier: true})
		Expect(m.status.Flow).To(Equal(kamajiv1alpha1.EncryptionFlowEnable))
		m.step(stepOptions{barrier: true})
		m.step(stepOptions{rewriteDone: true})
		m.step(stepOptions{barrier: true})
		Expect(m.phase()).To(Equal(kamajiv1alpha1.EncryptionPhaseReady))

		m.step(stepOptions{})
		Expect(m.status.Flow).To(Equal(kamajiv1alpha1.EncryptionFlowDisable))
	})

	It("enables again once a disable completes", func() {
		m.enable()
		spec := m.spec
		m.disable()
		m.spec = spec

		out := m.step(stepOptions{})
		Expect(m.status.Flow).To(Equal(kamajiv1alpha1.EncryptionFlowEnable))
		Expect(m.readers()).To(Equal([]kamajiv1alpha1.EncryptionReader{identityReader, secretboxReader(out.AddedKey)}))
	})

	It("ignores a rotation while disabled", func() {
		m.spec = nil
		out := m.step(stepOptions{rotate: true})
		Expect(out.RotateConsumed).To(BeTrue())
		Expect(out.Status).To(BeNil())
	})

	It("is idempotent while waiting", func() {
		m.step(stepOptions{})
		before := m.status.DeepCopy()

		out := m.step(stepOptions{})
		Expect(out.PhaseChanged).To(BeFalse())
		Expect(out.AddedKey).To(BeEmpty())
		Expect(m.status.Keys).To(Equal(before.Keys))
		Expect(m.status.Readers).To(Equal(before.Readers))
	})

	It("purges retired keys once their retention expired, then forgets the status", func() {
		m.spec.Rotation.RetiredKeyRetention = &metav1.Duration{Duration: time.Hour}
		m.enable()
		m.disable()
		Expect(m.status.Keys[0].PurgeAt).NotTo(BeNil())
		Expect(NextPurge(m.status)).NotTo(BeNil())

		m.now = m.now.Add(2 * time.Hour)
		out := m.step(stepOptions{})
		Expect(out.PurgedKeys).To(HaveLen(1))
		Expect(out.Status).To(BeNil())
	})

	It("recomputes the purge time when the retention changes", func() {
		m.enable()
		m.step(stepOptions{rotate: true})
		m.step(stepOptions{barrier: true})
		m.step(stepOptions{barrier: true})
		out := m.step(stepOptions{rewriteDone: true})
		retiredAt := m.status.Keys[0].RetiredAt.Time

		m.spec.Rotation.RetiredKeyRetention = &metav1.Duration{Duration: 2 * time.Hour}
		m.step(stepOptions{})
		Expect(out.RetiredKeys).To(HaveLen(1))
		Expect(m.status.Keys[0].PurgeAt.Time).To(Equal(retiredAt.Add(2 * time.Hour)))
	})

	It("recovers from the keys Secret metadata", func() {
		older, newer := metav1.NewTime(m.now.Add(-time.Hour)), metav1.NewTime(m.now)
		for _, name := range []string{"key-a", "key-b"} {
			m.material[name], _ = GenerateKey()
		}

		status := Recover(Metadata{
			Resources: []string{"secrets", "configmaps"},
			Readers:   []kamajiv1alpha1.EncryptionReader{secretboxReader("key-a"), secretboxReader("key-b")},
			Keys: []kamajiv1alpha1.EncryptionKeyStatus{
				{Name: "key-b", State: kamajiv1alpha1.EncryptionKeyActive, CreatedAt: newer},
				{Name: "key-a", State: kamajiv1alpha1.EncryptionKeyActive, CreatedAt: older},
			},
		}, m.spec, m.now)
		Expect(status.Phase).To(Equal(kamajiv1alpha1.EncryptionPhasePromotingProvider))
		Expect(status.Flow).To(Equal(kamajiv1alpha1.EncryptionFlowEnable))
		Expect(status.FlowID).To(Equal(int64(1)))
		Expect(status.FlowStartTime).NotTo(BeNil())
		Expect(status.Resources).To(Equal([]string{"secrets", "configmaps"}))
		Expect(status.Readers).To(Equal([]kamajiv1alpha1.EncryptionReader{secretboxReader("key-a"), secretboxReader("key-b"), identityReader}),
			"the rendered order is kept, plaintext and every active key stay readable")

		rendered, err := Render(status, m.material)
		Expect(err).NotTo(HaveOccurred())
		Expect(string(rendered.Data)).To(ContainSubstring("identity"))

		Expect(Recover(Metadata{}, m.spec, m.now)).To(BeNil())
	})

	It("keeps tracking retired keys when recovering a disabled status", func() {
		status := Recover(Metadata{Keys: []kamajiv1alpha1.EncryptionKeyStatus{{Name: "key-a", State: kamajiv1alpha1.EncryptionKeyRetired}}}, nil, m.now)
		Expect(status.Phase).To(Equal(kamajiv1alpha1.EncryptionPhaseDisabled))
		Expect(HasConfig(status)).To(BeFalse())
	})
})
