# TCP

This guide shows how to offer a private ClusterIP TCP service through tunneler
and how to connect to it. Tunneler must be installed first. See the
[self-hosting guide](../self-hosting.md) and the [service overview](README.md).

## How it works

A `tcp` service forwards raw TCP connections to a private Kubernetes Service in
the `TunnelService`'s own namespace without exposing it publicly.

Unlike `postgres` and `redis`, a `tcp` service takes no credentials and does
not provision temporary accounts. When a person runs `tunneler connect`, the
coordinator opens a time-limited session, binds a local loopback port on the
person's machine, and copies TCP bytes bidirectionally between that local port
and the target Service through the cluster's exit node.

The coordinator records session creation, connection open/close, and session
revocation on the audit trail. Application-level authentication and protocol
auditing belong to the private service itself.

## Register the service

Create a `TunnelService` in the same namespace as the target Kubernetes Service:

```yaml
apiVersion: tunneler.marconet.com/v1alpha1
kind: TunnelService
metadata:
  name: internal-api
  namespace: shop
spec:
  kind: tcp
  tcp:
    service:
      name: internal-api
      port: 8443
  labels:
    team: shop
```

`spec.tcp.service.name` must be a valid Kubernetes Service name (RFC 1035 DNS
label: lowercase letters, digits, and hyphens, starting with a letter; no dots,
slashes, or IP addresses). The exit node always resolves it within the
`TunnelService`'s own namespace as:

```text
<name>.<namespace>.svc.cluster.local:<port>
```

Check that the service is ready:

```bash
kubectl -n shop get tunnelservice internal-api
```

The exit node checks reachability with a TCP dial to the target Service port.
The `READY` column shows `True` once the port accepts connections.

## Grants

Give users or groups access with a coordinator grant matching the service's
labels. No `roles` are required:

```json
{
  "group": "<group-id>",
  "labels": {"cluster": "prod", "kind": "tcp", "team": "shop"}
}
```

## Connect

Open a local loopback forward:

```bash
tunneler connect cluster=prod name=shop/internal-api
```

`tunneler connect` listens on a deterministic loopback port on `127.0.0.1` (or
the port given with `--port`). Press Ctrl-C to disconnect and revoke the
session.

To run a single command with the forward active and revoke the session when the
command exits:

```bash
tunneler connect cluster=prod name=shop/internal-api -- sh -c 'echo "$TUNNELER_ADDR"'
```

`tunneler connect -- COMMAND` sets `TUNNELER_HOST`, `TUNNELER_PORT`, and
`TUNNELER_ADDR` in the command's environment.

## File configuration

When running an exit node with `--config exit.json` outside Kubernetes, specify
`tcp.address` instead of `tcp.service`:

```json
{
  "services": [
    {
      "name": "internal-api",
      "kind": "tcp",
      "tcp": {"address": "127.0.0.1:8443"},
      "labels": {"team": "shop"}
    }
  ]
}
```
