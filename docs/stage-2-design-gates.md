# Stage 2 design gates

These decisions are locked before named pools, routes, and live reload are implemented.

## Configuration compatibility

The current top-level `backends` list remains supported and is interpreted as an implicit pool
named `default`. New configurations may declare named `[[pools]]` and `[[routes]]`; a route that
does not name a pool targets `default`.

Validation will reject ambiguous configurations that define both top-level `backends` and an
explicit pool named `default`. This preserves existing deployments while giving new configurations
one canonical internal representation: a map of pool name to pool configuration.

## Reload state preservation

Reload reconciles backend runtime state by normalized backend URL within a pool. An unchanged URL
retains active-health state, breaker state, active-request count, and cumulative counters. Added
URLs start in an initial probing state; removed URLs stop receiving new requests but remain alive
until their in-flight response guards are released.

Configuration and runtime state must therefore be separate types. Pool weights, timeouts, and
policy are replaceable configuration. Health, breaker deadlines, active counts, and counters live
in reference-counted runtime backend objects that can survive a configuration snapshot swap.

The pre-stage-2 runtime now stores `Arc<Backend>` per backend, and each in-flight response guard
holds its backend directly. A future pool snapshot can therefore be replaced without redirecting
active-count decrements to a newly constructed backend object.

URL identity is scoped to a pool so the same upstream may intentionally have independent policy
and health state in different pools. URL normalization will lowercase the scheme/host, remove a
trailing root slash, and preserve an explicit non-default port.
