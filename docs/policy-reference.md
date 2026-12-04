# Policy schema version 1

`load_policy(source)` accepts one UTF-8 YAML document as `str` or `bytes`.
It performs no file, environment, or network lookup. JSON documents are valid
inputs to the same restricted YAML parser.

## Required document fields

| Field | Constraint |
| --- | --- |
| `schema_version` | Integer `1`; booleans and string versions are rejected. |
| `policy_id` | Identifier, at most 128 characters. |
| `default` | Literal `DENY`. |
| `rules` | Sequence of zero to 256 rules. An empty sequence denies all requests. |

Identifiers begin with an ASCII alphanumeric character and contain only ASCII
alphanumerics, `_`, `.`, `:`, `/`, or `-`. Unknown fields at every schema level
are rejected. There are no includes, imports, substitutions, or expressions.

## Rules and selectors

Every rule requires a unique `id`, an `effect` of `ALLOW`, `DENY`, or
`REQUIRE_APPROVAL`, and a `match` object containing all six selectors:
`agents`, `scopes`, `tools`, `actions`, `resource_kinds`, and `resources`.

Each selector is a nonempty sequence of up to 64 unique strings, each at most
512 characters. Values match exactly and case-sensitively. `["*"]` explicitly
matches any value in that field, subject to independent host and registry checks.
Partial wildcards, wildcard/value mixtures, and control characters are rejected.
All six selectors must match. No resource normalization, globbing, prefix,
filesystem traversal, or URL resolution occurs in policy matching.

`conditions` is optional, defaults to an empty sequence, and permits up to 32
conditions. Every condition must match. Supported forms:

```yaml
conditions:
  - path: /mode
    operator: eq
    value: read
  - path: /limit
    operator: in
    values: [1, 2, 10]
```

Values are scalars: string, boolean, null, or signed 64-bit integer. `in` requires
1 to 32 values. Types matter: `true` does not match integer `1`. Missing paths
never match, including comparisons to null. Conditions use the effective
registered arguments after default expansion, not just the submitted arguments.

Paths are JSON Pointers starting with `/`, at most 512 characters and 16 segments.
`~1` escapes `/` and `~0` escapes `~`; other tilde escapes are rejected. Array
indices use `0` or a positive decimal without leading zeroes. Out-of-range or
inapplicable indices do not match. An empty key can be addressed by `/`.

## YAML restrictions and budgets

The loader rejects duplicate keys, non-string mapping keys, multiple documents,
custom or explicit tags, anchors, aliases, merge keys (including quoted `<<`),
directives, and unsupported schema fields. It uses a private SafeLoader subclass
and does not change PyYAML's global loader behavior.

Plain booleans are only `true` and `false`; null is only `null`; integers are
`-?(0|[1-9][0-9]*)`. Other unquoted scalars must match
`[A-Za-z_/][A-Za-z0-9_./:@+-]*`, excluding YAML-like ambiguous words such as
`yes`, `on`, `True`, and `NULL`. Quote strings containing spaces, wildcard
characters, dates, numeric-looking text, or ambiguous words. Quoting does not
bypass schema validation. Floating-point values are unsupported.

| Limit | Value |
| --- | --- |
| Policy size | 65,536 UTF-8 bytes |
| Parser tokens | 8,192 |
| YAML collection depth | 24 |
| Scalar length | 4,096 characters |
| Rules | 256 |
| Conditions per rule | 32 |

Limits apply independently; a policy can reach the token/size limit before the
rule limit. Request arguments have separate limits: 32,768 serialized UTF-8
bytes, 2,048 value nodes, nesting depth 16, strings at most 4,096 characters,
and object keys at most 128 characters. Root argument objects have depth zero.

Malformed policy raises a sanitized `PolicyValidationError`; applications must
not catch it and substitute an allowing policy. No evaluation is possible until
a valid policy has been supplied to an engine.

## Outcomes

Evaluate all matching rules. `DENY` overrides `REQUIRE_APPROVAL`, which overrides
`ALLOW`. Otherwise deny. Rule IDs in results are sorted lexically for stable
diagnostics and include all matching effects, not only the winning rule.

`REQUIRE_APPROVAL` alone is a conditional grant; an additional `ALLOW` is not
required. The guarded executor can fulfill it only through the separately
authenticated, exact-request approval authority; standalone policy evaluation
always returns `REQUIRE_APPROVAL`. Policy evaluation has
no tool invocation side effects and returns no execution capability.
