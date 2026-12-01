# Native component API compatibility

The [V1 component API](product-api-v1.h) and the installation V1 API are C interfaces. A component update must preserve the symbols used by the installed compiler, structure layouts, value and ownership rules, and errors for missing required input. Recipes can use the capabilities and compilation phases exposed by that compiler.

## Capabilities and facts

`kad_oe_frontend_api_v1` receives effective option values and the capabilities of the installed compiler. Keys use the canonical option spelling, including the leading dash and any argument suffix, for example `--param=max-inline-insns-single=`. Each record specifies its type, origin, scalar range and supported operations. Pointers are borrowed for the call.

The generic interface can write two kinds of common, saved optimization options.

- Unsigned integer `Optimization` + `Param` options with native `CLVC_INTEGER` storage and a range that fits in a signed 32-bit integer.
- Independent boolean `ftree-*` and `fipa-*` options listed by the compiler. Aliases, shared fields, option groups and options with handwritten common-option handling are excluded.

Other scalar facts can be read when the compiler advertises read access. Fields managed through a dedicated typed interface remain writable only through that interface. Native type and range limits apply to every write.

`kad_oe_driver_api_v1` receives explicitly decoded scalar requests and typed facts about the compilation stage, outputs and transport. Frontend defaults are available at the frontend stage. The driver and frontend must use the same compilation context.

V1 accepts up to 4,096 fact records, 64 simultaneous generic actions and 128 bytes per key including the terminating NUL. The receiver rejects unknown keys, duplicate proposals, malformed responses and values outside the supported type or range. Explicit native options take precedence. An already-effective value requires no action.

## Optional scalar inputs

`kad_oe_native_inputs_v1()` selects the optional scalar inputs for each stage. The frontend bit requests its effective scalar catalogue and the driver bit requests its decoded options. If an older component lacks this query, the adapter supplies both. Each call also supplies its typed V12 fields.

## Functions and native LTO

`kad_oe_function_api_v1` can retain an exact subset of the key, type and value combinations approved for the translation unit. Explicit per-function options take precedence. When an action is revoked, only inherited automatic values are restored.

Native LTO carries saved optimization values. `kad_oe_lto_api_v1` requires a compatible consumer and valid source and target information, including when automatic selection is disabled. If an object or archive is incompatible after an update or rollback, rebuild it from source.

## Package updates

Compiler and source compatibility identifiers remain stable across compatible model, recipe and package revisions. Each compilation uses one component generation. Updates and rollbacks must keep that generation available until all of its users finish.

The V6 function filter, V7 BOLT function filter and V8 BOLT origin and link
symbols remain available to existing ABI consumers. This release reports these
actions as unavailable and leaves native compilation and linking to GCC. The
V1 BOLT argument query returns a borrowed option list; querying it does not
select an optimization.
