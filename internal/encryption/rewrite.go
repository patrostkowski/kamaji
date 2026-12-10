// Copyright 2022 Clastix Labs
// SPDX-License-Identifier: Apache-2.0

package encryption

import (
	"context"
	"fmt"
	"path"
	"slices"
	"strings"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/util/retry"

	kamajiv1alpha1 "github.com/clastix/kamaji/api/v1alpha1"
)

const (
	rewritePageSize = 100
	maxFailedRefs   = 10

	verbList   = "list"
	verbUpdate = "update"
	wildcard   = "*"
)

var apiServicesGVR = schema.GroupVersionResource{Group: "apiregistration.k8s.io", Version: "v1", Resource: "apiservices"}

// Rewriter re-saves objects through the tenant API, so the apiserver stores them with the first provider.
type Rewriter struct {
	Dynamic   dynamic.Interface
	Discovery discovery.DiscoveryInterface
}

// ResolveResources expands the configured resources to the served GroupVersionResources, in a stable order.
func (r Rewriter) ResolveResources(ctx context.Context, resources []string) ([]schema.GroupVersionResource, error) {
	aggregated, err := r.aggregatedGroups(ctx)
	if err != nil {
		return nil, err
	}

	lists, err := discovery.ServerPreferredResources(r.Discovery)
	if err != nil && len(lists) == 0 {
		return nil, fmt.Errorf("cannot discover the tenant resources: %w", err)
	}

	patterns := make([]schema.GroupResource, 0, len(resources))
	for _, resource := range resources {
		patterns = append(patterns, schema.ParseGroupResource(resource))
	}

	found := sets.New[schema.GroupVersionResource]()

	for _, list := range lists {
		gv, parseErr := schema.ParseGroupVersion(list.GroupVersion)
		if parseErr != nil || aggregated.Has(gv.Group) {
			continue
		}

		for _, resource := range list.APIResources {
			if strings.Contains(resource.Name, "/") || !slices.Contains(resource.Verbs, verbList) || !slices.Contains(resource.Verbs, verbUpdate) {
				continue
			}

			if matchesAny(patterns, gv.Group, resource.Name) {
				found.Insert(gv.WithResource(resource.Name))
			}
		}
	}

	gvrs := found.UnsortedList()
	slices.SortFunc(gvrs, func(a, b schema.GroupVersionResource) int {
		return strings.Compare(a.String(), b.String())
	})

	return gvrs, nil
}

// aggregatedGroups returns the API groups served by aggregated API servers, whose data is not in the tenant datastore.
func (r Rewriter) aggregatedGroups(ctx context.Context) (sets.Set[string], error) {
	list, err := r.Dynamic.Resource(apiServicesGVR).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("cannot list the tenant APIServices: %w", err)
	}

	groups := sets.New[string]()

	for _, item := range list.Items {
		if _, hasService, _ := unstructured.NestedMap(item.Object, "spec", "service"); !hasService {
			continue
		}

		group, _, _ := unstructured.NestedString(item.Object, "spec", "group")
		groups.Insert(group)
	}

	return groups, nil
}

func matchesAny(patterns []schema.GroupResource, group, resource string) bool {
	for _, pattern := range patterns {
		if (pattern.Group == wildcard || pattern.Group == group) && (pattern.Resource == wildcard || pattern.Resource == resource) {
			return true
		}
	}

	return false
}

// Step rewrites one page of objects and records the progress, it returns true once the pass reached its end.
func (r Rewriter) Step(ctx context.Context, gvrs []schema.GroupVersionResource, progress *kamajiv1alpha1.EncryptionRewriteStatus) (bool, error) {
	current, ok := nextResource(gvrs, progress)
	if !ok {
		return true, nil
	}

	list, err := r.Dynamic.Resource(current).List(ctx, metav1.ListOptions{Limit: rewritePageSize, Continue: progress.Continue})
	if apierrors.IsResourceExpired(err) || apierrors.IsGone(err) {
		// The continue token expired: the resource is rewritten again from the start, which is idempotent.
		progress.Continue = ""

		return false, nil
	}

	if err != nil {
		return false, fmt.Errorf("cannot list %s: %w", current, err)
	}

	for i := range list.Items {
		r.rewriteObject(ctx, current, &list.Items[i], progress)
	}

	progress.Continue = list.GetContinue()
	if progress.Continue != "" {
		return false, nil
	}

	progress.Completed = append(progress.Completed, current.String())
	progress.Current = ""

	_, remaining := nextResource(gvrs, progress)

	return !remaining, nil
}

// nextResource resumes the current resource, or picks the first one not completed in this pass.
func nextResource(gvrs []schema.GroupVersionResource, progress *kamajiv1alpha1.EncryptionRewriteStatus) (schema.GroupVersionResource, bool) {
	for _, gvr := range gvrs {
		if progress.Current == gvr.String() {
			return gvr, true
		}
	}

	progress.Current, progress.Continue = "", ""

	for _, gvr := range gvrs {
		if slices.Contains(progress.Completed, gvr.String()) {
			continue
		}

		progress.Current = gvr.String()

		return gvr, true
	}

	return schema.GroupVersionResource{}, false
}

func (r Rewriter) rewriteObject(ctx context.Context, gvr schema.GroupVersionResource, object *unstructured.Unstructured, progress *kamajiv1alpha1.EncryptionRewriteStatus) {
	client := r.Dynamic.Resource(gvr).Namespace(object.GetNamespace())

	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		_, updateErr := client.Update(ctx, object, metav1.UpdateOptions{})
		if !apierrors.IsConflict(updateErr) {
			return updateErr
		}
		// A concurrent update already stored the object with the current provider, retrying is still harmless.
		fresh, getErr := client.Get(ctx, object.GetName(), metav1.GetOptions{})
		if getErr != nil {
			return getErr
		}

		object = fresh

		return updateErr
	})

	switch {
	case err == nil:
		progress.Processed++
	case apierrors.IsNotFound(err):
		return
	default:
		progress.Failed++

		ref := path.Join(gvr.Group, gvr.Resource, object.GetNamespace(), object.GetName())
		if len(progress.FailedRefs) < maxFailedRefs && !slices.Contains(progress.FailedRefs, ref) {
			progress.FailedRefs = append(progress.FailedRefs, ref)
		}
	}
}
