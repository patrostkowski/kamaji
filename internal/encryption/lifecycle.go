// Copyright 2022 Clastix Labs
// SPDX-License-Identifier: Apache-2.0

package encryption

import (
	"slices"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	kamajiv1alpha1 "github.com/clastix/kamaji/api/v1alpha1"
)

// Recover rebuilds a status from the keys Secret metadata of this Tenant Control Plane, when its status is gone.
// Data may be plaintext or under any active key, so recovery migrates everything to the primary key,
// keeping the other active keys and identity as readers until the rewrite completes.
func Recover(metadata Metadata, spec *kamajiv1alpha1.EncryptionSpec, now time.Time) *kamajiv1alpha1.EncryptionStatus {
	if len(metadata.Keys) == 0 {
		return nil
	}

	status := &kamajiv1alpha1.EncryptionStatus{
		Phase:     kamajiv1alpha1.EncryptionPhaseDisabled,
		Keys:      slices.Clone(metadata.Keys),
		Resources: recoveredResources(metadata, spec),
		Readers:   []kamajiv1alpha1.EncryptionReader{identityReader},
	}

	active := activeReaders(metadata)
	if len(active) == 0 {
		// Only retired keys are left, tracked until purged.
		return status
	}

	started := metav1.NewTime(now)
	target := active[0]

	status.Readers = append(active, identityReader)
	status.Target = &target
	status.PrimaryKey = target.Key
	status.Phase = kamajiv1alpha1.EncryptionPhasePromotingProvider
	status.Flow, status.FlowID, status.FlowStartTime = kamajiv1alpha1.EncryptionFlowEnable, 1, &started

	return status
}

// activeReaders lists the active keys in the order they were rendered, then the unrendered ones newest first.
func activeReaders(metadata Metadata) []kamajiv1alpha1.EncryptionReader {
	active := map[string]kamajiv1alpha1.EncryptionKeyStatus{}
	for _, key := range metadata.Keys {
		if key.State == kamajiv1alpha1.EncryptionKeyActive {
			active[key.Name] = key
		}
	}

	var readers []kamajiv1alpha1.EncryptionReader

	for _, reader := range metadata.Readers {
		if _, ok := active[reader.Key]; ok && reader.Type == kamajiv1alpha1.EncryptionProviderSecretbox {
			readers = append(readers, reader)
			delete(active, reader.Key)
		}
	}

	remaining := make([]kamajiv1alpha1.EncryptionKeyStatus, 0, len(active))
	for _, key := range active {
		remaining = append(remaining, key)
	}

	slices.SortFunc(remaining, func(a, b kamajiv1alpha1.EncryptionKeyStatus) int {
		return b.CreatedAt.Compare(a.CreatedAt.Time)
	})

	for _, key := range remaining {
		readers = append(readers, kamajiv1alpha1.EncryptionReader{Type: kamajiv1alpha1.EncryptionProviderSecretbox, Key: key.Name})
	}

	return readers
}

func recoveredResources(metadata Metadata, spec *kamajiv1alpha1.EncryptionSpec) []string {
	switch {
	case len(metadata.Resources) > 0:
		return slices.Clone(metadata.Resources)
	case spec != nil && len(spec.Resources) > 0:
		return slices.Clone(spec.Resources)
	default:
		return []string{DefaultResource}
	}
}

// refreshPurgeTimes applies the current retention to every retired key.
func refreshPurgeTimes(status *kamajiv1alpha1.EncryptionStatus) {
	retention := DefaultRetiredKeyRetention
	if status.RetiredKeyRetention != nil {
		retention = status.RetiredKeyRetention.Duration
	}

	for i := range status.Keys {
		if status.Keys[i].RetiredAt == nil {
			continue
		}

		purgeAt := metav1.NewTime(status.Keys[i].RetiredAt.Add(retention))
		status.Keys[i].PurgeAt = &purgeAt
	}
}

func purge(status *kamajiv1alpha1.EncryptionStatus, now time.Time, out *Output) {
	status.Keys = slices.DeleteFunc(status.Keys, func(key kamajiv1alpha1.EncryptionKeyStatus) bool {
		if key.State != kamajiv1alpha1.EncryptionKeyRetired || key.PurgeAt == nil || key.PurgeAt.After(now) {
			return false
		}

		out.PurgedKeys = append(out.PurgedKeys, key.Name)

		return true
	})
}

// NextPurge returns the earliest purge time of the retired keys, nil when there is none.
func NextPurge(status *kamajiv1alpha1.EncryptionStatus) *time.Time {
	if status == nil {
		return nil
	}

	var earliest *time.Time

	for _, key := range status.Keys {
		if key.PurgeAt == nil {
			continue
		}

		if earliest == nil || key.PurgeAt.Time.Before(*earliest) {
			t := key.PurgeAt.Time
			earliest = &t
		}
	}

	return earliest
}
