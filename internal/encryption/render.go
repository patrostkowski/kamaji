// Copyright 2022 Clastix Labs
// SPDX-License-Identifier: Apache-2.0

package encryption

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apiserver/pkg/apis/apiserver"
	"k8s.io/apiserver/pkg/apis/apiserver/install"
	apiserverv1 "k8s.io/apiserver/pkg/apis/apiserver/v1"
	"k8s.io/apiserver/pkg/apis/apiserver/validation"
	"sigs.k8s.io/yaml"

	kamajiv1alpha1 "github.com/clastix/kamaji/api/v1alpha1"
)

const encryptionConfigurationKind = "EncryptionConfiguration"

var (
	errNoReadableKey = errors.New("no readable encryption key for the current phase")

	configScheme = func() *runtime.Scheme {
		scheme := runtime.NewScheme()
		install.Install(scheme)

		return scheme
	}()
)

// Rendered is a validated EncryptionConfiguration ready to be stored.
type Rendered struct {
	Data     []byte
	Checksum string
}

// HasConfig reports whether the readers need a configuration: identity alone is what runs without one.
func HasConfig(status *kamajiv1alpha1.EncryptionStatus) bool {
	if status == nil {
		return false
	}

	for _, reader := range status.Readers {
		if reader.Type != kamajiv1alpha1.EncryptionProviderIdentity {
			return true
		}
	}

	return false
}

// Render builds the EncryptionConfiguration of the status readers, nil when they run without one.
func Render(status *kamajiv1alpha1.EncryptionStatus, material KeyMaterial) (*Rendered, error) {
	if !HasConfig(status) {
		return nil, nil //nolint:nilnil
	}

	providerList, err := providers(status.Readers, material)
	if err != nil {
		return nil, err
	}

	config := newConfiguration(status.Resources, providerList)
	if err = Validate(config); err != nil {
		return nil, err
	}

	data, err := yaml.Marshal(config)
	if err != nil {
		return nil, fmt.Errorf("cannot encode the encryption configuration: %w", err)
	}

	sum := sha256.Sum256(data)

	return &Rendered{Data: data, Checksum: hex.EncodeToString(sum[:])}, nil
}

// ValidateResources checks the resources against the upstream rules, using a placeholder key.
func ValidateResources(resources []string) error {
	placeholder := apiserverv1.Key{Name: keyNamePrefix + "placeholder", Secret: base64.StdEncoding.EncodeToString(make([]byte, keySize))}

	return Validate(newConfiguration(resources, []apiserverv1.ProviderConfiguration{secretbox([]apiserverv1.Key{placeholder})}))
}

// Validate runs the upstream EncryptionConfiguration validation.
func Validate(config *apiserverv1.EncryptionConfiguration) error {
	var internal apiserver.EncryptionConfiguration
	if err := configScheme.Convert(config, &internal, nil); err != nil {
		return fmt.Errorf("cannot convert the encryption configuration: %w", err)
	}

	if errs := validation.ValidateEncryptionConfiguration(&internal, false); len(errs) > 0 {
		return fmt.Errorf("invalid encryption configuration: %w", errs.ToAggregate())
	}

	return nil
}

func newConfiguration(resources []string, providerList []apiserverv1.ProviderConfiguration) *apiserverv1.EncryptionConfiguration {
	config := &apiserverv1.EncryptionConfiguration{
		Resources: []apiserverv1.ResourceConfiguration{{
			Resources: slices.Clone(resources),
			Providers: providerList,
		}},
	}
	config.APIVersion = apiserverv1.SchemeGroupVersion.String()
	config.Kind = encryptionConfigurationKind

	return config
}

// providers renders the readers in order, consecutive readers of the same type as a single provider:
// the first provider encrypts, all of them decrypt, and so do the keys within a provider.
func providers(readers []kamajiv1alpha1.EncryptionReader, material KeyMaterial) ([]apiserverv1.ProviderConfiguration, error) {
	var rendered []apiserverv1.ProviderConfiguration

	for start := 0; start < len(readers); {
		end := start + 1
		for end < len(readers) && readers[end].Type == readers[start].Type {
			end++
		}

		provider, err := ProviderFor(readers[start].Type)
		if err != nil {
			return nil, err
		}

		configuration, err := provider.Configuration(readers[start:end], material)
		if err != nil {
			return nil, err
		}

		rendered = append(rendered, configuration)
		start = end
	}

	if len(rendered) == 0 {
		return nil, errNoReadableKey
	}

	return rendered, nil
}
