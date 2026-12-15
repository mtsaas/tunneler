# Services

A service is something inside a cluster that people reach through tunneler.
This document tells you how services are offered and how people connect to
them. Each kind of service has its own document:

| Kind | What people get | Document |
|---|---|---|
| `postgres` | A temporary database account, and a local port for a database tool | [Postgres](postgres.md) |
| `redis` | A temporary Redis ACL user, and local ports for Redis clients | [Redis](redis.md) |
| `tcp` | A local port forwarded to a private TCP service in the namespace | [TCP](tcp.md) |
| `kubernetes` | The Kubernetes API of the cluster, for `kubectl` and other tools | [Kubernetes](kubernetes.md) |

Tunneler must be installed first: a coordinator, and an exit node in the
cluster. See the [self-hosting guide](../self-hosting.md).

## Contents

- [1. How a service is offered](#1-how-a-service-is-offered)
- [2. Labels](#2-labels)
- [3. Roles](#3-roles)
- [4. Readiness](#4-readiness)
- [5. How people connect](#5-how-people-connect)
- [6. The audit trail](#6-the-audit-trail)
- [7. Services from a file](#7-services-from-a-file)

## 1. How a service is offered

The namespace that owns a service registers it. It creates a `TunnelService`
resource next to the service:

```yaml
apiVersion: tunneler.marconet.com/v1alpha1
kind: TunnelService
metadata:
  name: postgres
  namespace: shop
spec:
  kind: postgres          # which kind of service this is
  credentials: ...        # for kinds that have a credential (see the kind)
  grantableRoles: [...]   # what a person can be given here (see section 3)
  labels:                 # how grants and people select it (see section 2)
    team: shop
```

The exit node of the cluster watches these resources in all namespaces. When
you create one, the exit node tells the coordinator about the service. When
you delete it, the service goes away. Nothing changes on the coordinator.

The coordinator knows the service as `<namespace>/<name>`, for example
`shop/postgres`. Thus two namespaces can each have a service with the name
`postgres`.

The namespace of the exit node is the exception. It belongs to the person
who operates tunneler, and a service there keeps its name without the
namespace, for example `kubernetes`.

A Kubernetes name cannot contain `/`. Thus a namespace cannot give its
service the name of a service in a different namespace, or in the namespace
of the exit node. If a `TunnelService` gives the name of a service
[from a file](#7-services-from-a-file), the exit node offers the service
from the file. Its log records that it ignores the resource.

The resource contains no secret. For a kind that has a credential, the
resource says where the credential is.

## 2. Labels

Labels do two jobs. Grants use them to say who can reach a service. People
use them to say which service they want.

Each service has the labels that its `TunnelService` gives, and four labels
that tunneler sets:

| Label | Value |
|---|---|
| `cluster` | The name of the cluster, from the exit node |
| `kind` | `postgres`, `redis`, `tcp`, or `kubernetes` |
| `name` | The name of the service, for example `shop/postgres` |
| `namespace` | The namespace of the `TunnelService` |

A `TunnelService` cannot set these four labels. Thus a grant for
`cluster: prod` is safe: a service in a different cluster cannot claim it.

For grants, see [section 6 of the self-hosting guide](../self-hosting.md#6-grants-who-can-reach-what).

## 3. Roles

A grant gives a person `roles` on the services that it selects. The meaning
of a role depends on the kind:

| Kind | A role is |
|---|---|
| `postgres` | A database role. The temporary account becomes a member of it |
| `redis` | An ACL profile. The temporary user gets its command, key, and channel permissions |
| `tcp` | Unused. No temporary account is provisioned |
| `kubernetes` | A group. The cluster sees the person as a member of it |

`grantableRoles` in the `TunnelService` is a limit. It lists the roles that
the exit node gives here, and the exit node refuses all others. This limit is
in the cluster, where the coordinator cannot change it.

CAUTION: Make the `roles` of the grants and the `grantableRoles` of the
services agree. If a grant gives a role that a service does not list, people
with that grant cannot use that service.

## 4. Readiness

The exit node examines each service every 30 seconds. It makes sure that it
can reach the service with its credential. The result is in two places:

```bash
kubectl get tunnelservice --all-namespaces
tunneler services list
```

| `REASON` | Meaning |
|---|---|
| `Connected` | The service is ready |
| `CredentialsInvalid` | The exit node cannot read the credential that the resource refers to |
| `Unreachable` | The exit node has the credential, and the service refuses it or does not answer |
| `InvalidSpec` | The resource or its credential is incorrect, or its kind is not permitted in its namespace. The message says why |

The coordinator lists a service that is not ready, and refuses connections to
it with the reason.

## 5. How people connect

One command connects to all kinds of service:

```bash
tunneler services list
tunneler connect cluster=prod team=shop
```

The labels must match exactly one service. If they match more than one, the
command lists them and asks you to select one. `name=<service>` always
matches one service at most. With no labels, the command lists all services
that you can reach.

What the command does then depends on the kind. For `postgres`, `redis`, and `tcp`,
it opens local ports and continues to run. For `kubernetes`, it adds a context to
your kubeconfig and stops. See the document of the kind.

For all kinds, a command after `--` runs with the connection in its
environment, and nothing stays afterwards:

```bash
tunneler connect cluster=prod team=shop -- psql
tunneler connect cluster=prod kind=kubernetes -- kubectl get pods
```

Tunneler records all that a person does through it, with the identity of the
person. `tunneler connect` tells the person so each time.

## 6. The audit trail

The coordinator writes an audit record for all that a person does through
it. Each record is one JSON line in the log of the coordinator, with
`"audit":true`. The JSON log records do not contain a `service` field. The
Helm charts expose a `labels` value for adding labels to their workloads and
pods, so a log collector can assign its own service name.
Audit records for every kind of target service have these fields:

| Field | Meaning |
|---|---|
| `user` | The person, as the identity provider names them |
| `subject` | The same person, by the permanent ID from the identity provider |
| `cluster` | The cluster of the service |
| `target_service` | The name of the service being accessed |
| `kind` | `postgres`, `redis`, `tcp`, or `kubernetes` |
| `remote` | The address that the request came from. Behind an ingress, set `trusted_proxies` in the configuration of the coordinator. Without it, this is the address of the ingress |

Every record has all of these fields. A field that does not apply is
empty, for example `target_service` in a record about a cluster. A record of a
refusal names what the person asked for.

Thus one search finds all that a person did, or all that occurred on a
service, for all kinds. For example, in a log system that has these fields:

```
audit:true user:alice@example.com cluster:prod
audit:true cluster:prod target_service:shop/postgres
```

Each kind adds its own fields, for example the SQL statement or the
Kubernetes verb. A log system can select records by `msg`, which has one
of these values:

| `msg` | The coordinator writes it when |
|---|---|
| `session created`, `session revoked` | A session starts or ends. See [Postgres](postgres.md#6-the-audit-trail) |
| `connection opened`, `connection closed`, `query` | A database tool uses a session. See [Postgres](postgres.md#6-the-audit-trail) |
| `kubernetes request started`, `kubernetes request` | A tool uses the API of a cluster. See [Kubernetes](kubernetes.md#4-the-audit-trail) |
| `access denied: selector matches no service the user's grants reach` | `tunneler connect` asked for a service that none of the person's grants reach |
| `access denied: no such service, or no grant selects it` | A request to the API of a cluster named a service that does not exist, or that none of the person's grants reach |
| `cluster name released; the next issuer to present it will bind it` | An admin ran `tunneler clusters forget` |

The coordinator does not let an action start before it records the action.
If it cannot write the record, it refuses the action and writes the cause
in its own log. These actions are refused:

- A session. No account stays on the service.
- A connection of a database tool.
- A SQL statement. Statements that the coordinator recorded before it go
  to the database. The statement and all after it do not, and the
  connection closes.
- A Kubernetes request that stays open, such as `exec`, `logs -f`,
  `port-forward`, or a watch.

The coordinator records other actions when they are complete, for example a
Kubernetes request that does not stay open. If it cannot write such a
record, the action is already complete. The coordinator writes in its own
log that a record is missing.

## 7. Services from a file

An exit node can also read services from a file. Use this on a laptop, or
for a cluster without the `TunnelService` resource:

```bash
tunneler start exit --cluster dev --server http://localhost:8443 --config exit.json
```

```json
{
  "services": [
    {
      "name": "orders-db",
      "kind": "postgres",
      "dsn": "postgres://admin:$ORDERS_DB_PASSWORD@localhost:5432/orders?sslmode=disable",
      "labels": {"team": "shop"},
      "roles": ["readonly"]
    }
  ]
}
```

`roles` in the file is the same as `grantableRoles` in the resource. The
exit node reads the file again when it changes. An exit node can use the file
and the resources at the same time.

A connection string in the file belongs to the person who operates the exit
node. As with `psql`, the exit node completes it from its `PG*` environment
variables and from `~/.pgpass`. A connection string from a `TunnelService`
is different. The exit node adds nothing to it, because a namespace can put
any server in it. See [Postgres](postgres.md#2-prepare-the-database).
