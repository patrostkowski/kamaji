# Encryption at Rest

Kamaji can encrypt the Secrets, and any other selected resource, that a Tenant Control Plane stores in its DataStore,
following the upstream [Encrypting Confidential Data at Rest](https://kubernetes.io/docs/tasks/administer-cluster/encrypt-data/) mechanism.
It is enabled with a single line: Kamaji creates the keys, configures the API server, and encrypts the data that is already there.

!!! warning "What it protects"
    Encrypted resources cannot be read from the DataStore or its backups without the keys.
    Anyone with access to the management cluster, where the keys are stored, or to the tenant API can still read them.

## Enable

Add an empty `encryption` block to the Tenant Control Plane:

```yaml
apiVersion: kamaji.clastix.io/v1alpha1
kind: TenantControlPlane
metadata:
  name: tenant-00
spec:
  security:
    encryption: {}
```

Kamaji rolls the control plane out a few times and re-encrypts the existing data in the background.
The tenant keeps serving requests the whole time. Wait for it to finish:

```sh
kubectl wait tcp/tenant-00 --for=condition=EncryptionReady --timeout=15m
```

By default only Secrets are encrypted, the defaults can be tuned:

```yaml
spec:
  security:
    encryption:
      resources:
        - secrets
        - configmaps
      rotation:
        retiredKeyRetention: 720h
```

| Option | Default | Description |
|---|---|---|
| `resources` | `[secrets]` | What to encrypt, e.g. `secrets`, `deployments.apps`, `*.apps` for a whole group, `*.*` for everything. It cannot change while encryption is on: remove the block and add it again |
| `rotation.retiredKeyRetention` | `720h` | How long an old key is kept after a rotation, to read the backups taken before it |
| `provider.type` | `secretbox` | The encryption algorithm, `secretbox` is the only one available today |

## Check the status

```sh
kubectl get tcp tenant-00 -o jsonpath='{.status.security.encryption.phase}{" "}{.status.security.encryption.primaryKey}{"\n"}'
```

`Ready` and the name of the key in use mean everything is encrypted.
While a change is running, the phase reports its current step.

## Rotate the key

```sh
kubectl annotate secret tenant-00-encryption-keys encryption.kamaji.clastix.io/rotate="" --overwrite
```

Kamaji creates a new key, re-encrypts everything with it, then retires the old key.
It is safe to request a rotation at any time: if another change is running, the rotation starts right after.

## Disable

Remove the block:

```yaml
spec:
  security: {}
```

Kamaji decrypts the data before removing the configuration, so nothing becomes unreadable.
Removing the block by mistake is safe too: add it back and Kamaji encrypts again once the decryption completed.

## Backups

!!! warning "Back up the keys, apart from the DataStore"
    A DataStore backup is useless without the keys that encrypted it, and readable by anyone holding both.
    Back up the keys Secret to a separate, more restricted location: it carries the label `kamaji.clastix.io/encryption-keys: "true"`,
    to be selected by tools such as Velero.

When a Tenant Control Plane is deleted, Kamaji keeps its keys as `<tenant>-encryption-keys-orphan-<id>`, as long as they may still decrypt a backup.
That Secret is not deleted by Kamaji: remove it once those backups are gone.

A new Tenant Control Plane always gets fresh keys, even if it reuses the name of a deleted one.

### Manual restore

!!! warning "No automated restore yet"
    Restoring an encrypted tenant into a new Tenant Control Plane is manual for now.
    Removing the restore configuration before every object is saved again makes the data unreadable.

Restore the DataStore, then build an `EncryptionConfiguration` from the archived keys `tenant-00-encryption-keys-orphan-<id>`:
every key except `metadata.json`, names and values copied unchanged, the resources listed in `metadata.json`, `identity` first:

```yaml
apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
  - resources: ["secrets"]
    providers:
      - identity: {}
      - secretbox:
          keys:
            - name: key-20261210t122501z
              secret: <value of key-20261210t122501z in the archived Secret>
```

Store it in a Secret, and create the Tenant Control Plane without `spec.security.encryption`, mounting it:

```sh
kubectl create secret generic tenant-00-restore-encryption --from-file=encryption-config.yaml
```

```yaml
spec:
  controlPlane:
    deployment:
      extraArgs:
        apiServer:
          - --encryption-provider-config=/etc/kubernetes/restore-encryption/encryption-config.yaml
      additionalVolumes:
        - name: restore-encryption
          secret:
            secretName: tenant-00-restore-encryption
      additionalVolumeMounts:
        apiServer:
          - name: restore-encryption
            mountPath: /etc/kubernetes/restore-encryption
            readOnly: true
```

Save every object again in plaintext, for each resource listed in `metadata.json`:

```sh
kubectl get secrets --all-namespaces -o json | kubectl replace -f -
```

Finally, in a single edit, remove the restore `extraArgs`, `additionalVolumes` and `additionalVolumeMounts`, and add `spec.security.encryption: {}`.
Kamaji encrypts the data with a new key, and the `tenant-00-restore-encryption` Secret can be deleted.

## Requirements and limitations

- **Hand wired setups**: an encryption configured manually with `extraArgs` and `additionalVolumes` must be removed, and its data decrypted, first. Kamaji refuses to manage encryption alongside it.
- **Upgrades and DataStore migrations** are blocked while a change is running, retry once the status is `Ready`.
- **Tenant admission policies**: re-encrypting saves every object again as the tenant admin (user `kubernetes-admin`, group `kubeadm:cluster-admins`). A policy rejecting those updates pauses the change, see below.

## Troubleshooting

Check the `EncryptionReady` condition:

```sh
kubectl get tcp tenant-00 -o jsonpath='{.status.conditions[?(@.type=="EncryptionReady")]}{"\n"}'
```

| Reason | What to do |
|---|---|
| `WaitingForRollout` | Nothing, the control plane pods are being updated. If it lasts, check why the pods are not Ready |
| `WaitingForControlPlane` | The control plane is scaled to zero: scale it up to continue |
| `RewriteBlocked` | The tenant rejected some updates, listed in `status.security.encryption.rewrite.failedRefs`. Exempt the tenant admin from the rejecting policy, Kamaji retries on its own and keeps the old key meanwhile |
| `KeysSecretConflict` | A `<tenant>-encryption-keys` Secret from another Tenant Control Plane is in the way. Delete it, or rename it when its keys are still needed for backups |
| `RenderInvalid` | Kamaji generated an encryption configuration that did not pass validation, and did not apply it: the control plane keeps running its current configuration. Check the condition message and the Kamaji logs, then report it to the Kamaji maintainers |
