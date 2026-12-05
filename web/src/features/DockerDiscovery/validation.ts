import { z } from 'zod'

export const connectionId = 'platform-docker'
export const inventoryPermission = 'inventory-view'

const candidateIssue = z.enum([
    'invalid_domains',
    'unsupported_label',
    'missing_port',
    'ambiguous_port',
    'invalid_port',
    'invalid_protocol',
    'missing_network',
    'ambiguous_network',
    'invalid_network',
    'unsupported_network_mode',
    'missing_address',
    'invalid_certificate_reference',
    'invalid_access_policy_reference',
    'container_not_running',
    'domain_conflict',
    'unsupported_orchestrator',
    'invalid_source',
    'source_conflict',
    'invalid_upstream_tls_name',
])

const inventoryError = z.enum([
    'invalid_input',
    'conflict',
    'store_unavailable',
    'endpoint_unavailable',
    'invalid_response',
    'inventory_too_large',
    'stopping',
    'controller_unavailable',
])

const target = z.strictObject({
    scheme: z.enum(['http', 'https']),
    address: z.union([z.ipv4(), z.ipv6()]),
    port: z.number().int().min(1).max(65_535),
    network: z.string().regex(/^[A-Za-z0-9_.-]{1,128}$/u),
})

const candidate = z.strictObject({
    containerId: z.string().regex(/^[0-9a-f]{64}$/u),
    sourceId: z
        .string()
        .regex(
            /^(?:(?:label|name):[A-Za-z0-9_.-]{1,128}|compose:[A-Za-z0-9_.-]{1,128}\/[A-Za-z0-9_.-]{1,128})$/u,
        )
        .nullable(),
    domains: z
        .array(
            z
                .string()
                .max(253)
                .regex(
                    /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/u,
                ),
        )
        .max(100),
    target: target.nullable(),
    issues: z.array(candidateIssue).max(20),
})

export const inventorySchema = z.strictObject({
    connectionId: z.literal(connectionId),
    configurationRevision: z.number().int().min(0).max(4_294_967_295),
    configured: z.boolean(),
    enabled: z.boolean(),
    status: z.enum(['disabled', 'paused', 'connecting', 'ready', 'unavailable']),
    stale: z.boolean(),
    error: inventoryError.nullable(),
    candidates: z
        .array(candidate)
        .max(256)
        .refine((rows) => new Set(rows.map(({ containerId }) => containerId)).size === rows.length),
})
