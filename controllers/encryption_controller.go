// Copyright 2022 Clastix Labs
// SPDX-License-Identifier: Apache-2.0

package controllers

import (
	"context"
	"fmt"
	"slices"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/tools/events"
	controllerruntime "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	kamajiv1alpha1 "github.com/clastix/kamaji/api/v1alpha1"
	"github.com/clastix/kamaji/controllers/utils"
	"github.com/clastix/kamaji/internal/constants"
	"github.com/clastix/kamaji/internal/encryption"
	"github.com/clastix/kamaji/internal/utilities"
)

const (
	encryptionControllerName = "encryption"

	encryptionKeysComponent   = "encryption-keys"
	encryptionConfigComponent = "encryption-config"

	encryptionBarrierRequeue = 5 * time.Second
	encryptionStepRequeue    = time.Second
	encryptionBlockedRequeue = 30 * time.Second
	encryptionRenderRequeue  = time.Minute

	// DefaultEncryptionRewriteQPS limits the requests sent to a tenant API server by the data rewrite.
	DefaultEncryptionRewriteQPS = 20
)

// Encryption runs the encryption at rest state machine of the Tenant Control Planes: it owns the keys,
// the rendered configuration and status.security.encryption, while the Deployment is built from that status.
// The data rewrite runs one page per reconciliation, so it never blocks the Tenant Control Plane controller.
type Encryption struct {
	Client client.Client
	// APIReader lists the control plane Pods, sparing the manager a cluster-wide Pod informer.
	APIReader  client.Reader
	Recorder   events.EventRecorder
	RewriteQPS float32
}

//+kubebuilder:rbac:groups=kamaji.clastix.io,resources=tenantcontrolplanes,verbs=get;list;watch;update;patch
//+kubebuilder:rbac:groups=kamaji.clastix.io,resources=tenantcontrolplanes/status,verbs=get;update;patch
//+kubebuilder:rbac:groups=kamaji.clastix.io,resources=tenantcontrolplanes/finalizers,verbs=update
//+kubebuilder:rbac:groups=core,resources=secrets,verbs=get;list;watch;create;update;patch;delete
//+kubebuilder:rbac:groups=apps,resources=deployments,verbs=get;list;watch
//+kubebuilder:rbac:groups=core,resources=pods,verbs=list
//+kubebuilder:rbac:groups=events.k8s.io,resources=events,verbs=create;patch

// encryptionObservation is what the controller learned about the world for one transition.
type encryptionObservation struct {
	material     encryption.KeyMaterial
	metadata     encryption.Metadata
	keysSecret   *corev1.Secret
	barrier      encryption.BarrierResult
	rewriteDone  bool
	rewriteStep  bool
	rotateNeeded bool
}

func (r *Encryption) Reconcile(ctx context.Context, request reconcile.Request) (reconcile.Result, error) {
	logger := log.FromContext(ctx)

	var tcp kamajiv1alpha1.TenantControlPlane
	if err := r.Client.Get(ctx, request.NamespacedName, &tcp); err != nil {
		return reconcile.Result{}, client.IgnoreNotFound(err)
	}

	if utils.IsPaused(&tcp) {
		logger.Info("paused reconciliation, no further actions")

		return reconcile.Result{}, nil
	}

	if !tcp.DeletionTimestamp.IsZero() {
		return r.conflictResult(r.finalize(ctx, &tcp))
	}

	observation, err := r.readKeys(ctx, &tcp)
	if err != nil {
		return reconcile.Result{}, err
	}

	if !ownsKeys(&tcp, observation.keysSecret) {
		return r.conflictResult(r.reportForeignKeys(ctx, &tcp, observation.keysSecret))
	}

	current := tcp.EncryptionStatus()
	if current == nil {
		// The status is gone but the keys are this Tenant Control Plane's own: the data may be encrypted with them.
		current = encryption.Recover(observation.metadata, tcp.EncryptionSpec(), time.Now())
	}

	if current == nil && !tcp.EncryptionEnabled() {
		return r.conflictResult(r.forget(ctx, &tcp))
	}

	if err = r.ensureFinalizer(ctx, &tcp); err != nil {
		return r.conflictResult(err)
	}

	working := current.DeepCopy()
	if err = r.observe(ctx, &tcp, working, &observation); err != nil {
		return reconcile.Result{}, err
	}

	now := time.Now()
	out := encryption.Next(encryption.Input{
		Spec:            tcp.EncryptionSpec(),
		Status:          working,
		Generation:      tcp.Generation,
		Now:             now,
		NewKeyName:      encryption.NewKeyName(now, r.keyNameTaken(observation, working)),
		RotateRequested: observation.rotateNeeded,
		BarrierMet:      observation.barrier.Met,
		RewriteDone:     observation.rewriteDone,
	})

	if err = r.apply(ctx, &tcp, current, out, &observation); err != nil {
		return r.conflictResult(err)
	}

	r.recordTransition(&tcp, current, out, observation, now)

	return r.requeue(out, observation), nil
}

// conflictResult requeues a transition computed from a stale read, so it is computed again from the current state.
func (r *Encryption) conflictResult(err error) (reconcile.Result, error) {
	if apierrors.IsConflict(err) {
		return reconcile.Result{RequeueAfter: encryptionStepRequeue}, nil
	}

	return reconcile.Result{}, err
}

// observe gathers the rollout barrier, the rotate request and runs one step of the data rewrite.
func (r *Encryption) observe(ctx context.Context, tcp *kamajiv1alpha1.TenantControlPlane, working *kamajiv1alpha1.EncryptionStatus, observation *encryptionObservation) error {
	if working == nil {
		return nil
	}

	if secret := observation.keysSecret; secret != nil {
		value, requested := secret.GetAnnotations()[kamajiv1alpha1.EncryptionRotateAnnotation]
		observation.rotateNeeded = requested && value == ""
	}

	if encryption.IsRewriting(working.Phase) && working.Rewrite != nil {
		return r.rewriteStep(ctx, tcp, working, observation)
	}

	if !slices.Contains(encryptionBarrierPhases, working.Phase) {
		return nil
	}

	var deployment appsv1.Deployment

	deploymentRef := &deployment
	if err := r.Client.Get(ctx, client.ObjectKeyFromObject(tcp), &deployment); err != nil {
		if !apierrors.IsNotFound(err) {
			return fmt.Errorf("cannot get the control plane Deployment: %w", err)
		}

		deploymentRef = nil
	}

	barrier, err := encryption.CheckBarrier(ctx, encryption.BarrierParams{
		Deployment:     deploymentRef,
		Reader:         r.APIReader,
		TenantName:     tcp.GetName(),
		TargetChecksum: working.ConfigChecksum,
	})
	if err != nil {
		return err
	}

	observation.barrier = barrier

	return nil
}

var encryptionBarrierPhases = []kamajiv1alpha1.EncryptionPhase{
	kamajiv1alpha1.EncryptionPhaseAddingProvider,
	kamajiv1alpha1.EncryptionPhasePromotingProvider,
	kamajiv1alpha1.EncryptionPhaseRetiringProvider,
}

func (r *Encryption) rewriteStep(ctx context.Context, tcp *kamajiv1alpha1.TenantControlPlane, working *kamajiv1alpha1.EncryptionStatus, observation *encryptionObservation) error {
	config, err := utilities.GetRESTClientConfig(ctx, r.Client, tcp)
	if err != nil {
		return fmt.Errorf("cannot build the tenant client: %w", err)
	}

	config.QPS = r.RewriteQPS
	config.Burst = int(2 * r.RewriteQPS)

	dynamicClient, err := dynamic.NewForConfig(config)
	if err != nil {
		return fmt.Errorf("cannot build the tenant dynamic client: %w", err)
	}

	discoveryClient, err := discovery.NewDiscoveryClientForConfig(config)
	if err != nil {
		return fmt.Errorf("cannot build the tenant discovery client: %w", err)
	}

	rewriter := encryption.Rewriter{Dynamic: dynamicClient, Discovery: discoveryClient}

	gvrs, err := rewriter.ResolveResources(ctx, working.Resources)
	if err != nil {
		return err
	}

	processed, failed := working.Rewrite.Processed, working.Rewrite.Failed

	done, err := rewriter.Step(ctx, gvrs, working.Rewrite)
	if err != nil {
		return err
	}

	encryption.RecordRewrite(working.Rewrite.Processed-processed, working.Rewrite.Failed-failed)
	observation.rewriteDone, observation.rewriteStep = done, true

	return nil
}

func (r *Encryption) keyNameTaken(observation encryptionObservation, status *kamajiv1alpha1.EncryptionStatus) func(string) bool {
	return func(name string) bool {
		if _, ok := observation.material[name]; ok {
			return true
		}

		if status == nil {
			return false
		}

		return slices.ContainsFunc(status.Keys, func(key kamajiv1alpha1.EncryptionKeyStatus) bool {
			return key.Name == name
		})
	}
}

func (r *Encryption) requeue(out encryption.Output, observation encryptionObservation) reconcile.Result {
	status := out.Status
	if status == nil {
		return reconcile.Result{}
	}

	switch {
	case observation.rewriteStep && observation.rewriteDone && status.Rewrite != nil:
		// The pass failed and starts over: leaving time to fix the blocking webhook.
		return reconcile.Result{RequeueAfter: encryptionBlockedRequeue}
	case out.PhaseChanged || observation.rewriteStep:
		return reconcile.Result{RequeueAfter: encryptionStepRequeue}
	case slices.Contains(encryptionBarrierPhases, status.Phase):
		return reconcile.Result{RequeueAfter: encryptionBarrierRequeue}
	}

	next := encryption.NextPurge(status)
	if next == nil {
		return reconcile.Result{}
	}

	return reconcile.Result{RequeueAfter: max(time.Until(*next), encryptionStepRequeue)}
}

func (r *Encryption) SetupWithManager(mgr controllerruntime.Manager) error {
	encryption.RegisterMetrics()

	return controllerruntime.NewControllerManagedBy(mgr).
		Named(encryptionControllerName).
		For(&kamajiv1alpha1.TenantControlPlane{}, builder.WithPredicates(predicate.NewPredicateFuncs(func(object client.Object) bool {
			tcp := object.(*kamajiv1alpha1.TenantControlPlane) //nolint:forcetypeassert

			return tcp.EncryptionEnabled() || tcp.EncryptionStatus() != nil || controllerutil.ContainsFinalizer(tcp, kamajiv1alpha1.EncryptionFinalizer)
		}))).
		Watches(&appsv1.Deployment{}, handler.EnqueueRequestForOwner(mgr.GetScheme(), mgr.GetRESTMapper(), &kamajiv1alpha1.TenantControlPlane{}, handler.OnlyControllerOwner())).
		Watches(&corev1.Secret{}, handler.EnqueueRequestsFromMapFunc(func(_ context.Context, object client.Object) []reconcile.Request {
			labels := object.GetLabels()

			component := labels[constants.ControlPlaneLabelResource]
			if component != encryptionKeysComponent && component != encryptionConfigComponent {
				return nil
			}

			return []reconcile.Request{{NamespacedName: client.ObjectKey{Namespace: object.GetNamespace(), Name: labels[constants.ControlPlaneLabelKey]}}}
		})).
		Complete(r)
}
