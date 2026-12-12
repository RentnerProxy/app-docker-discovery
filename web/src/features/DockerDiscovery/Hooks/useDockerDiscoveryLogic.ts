import { AppUiProblem } from '@rentnerproxy/app-ui'
import { useAppCall, useAppContext } from '@rentnerproxy/app-ui/react'
import { useEffect, useMemo, useState } from 'react'

import { dockerDiscoveryCopy } from '../copy.ts'
import type {
    Candidate,
    CandidateDetail,
    DiscoveryView,
    DockerDiscoveryLogic,
    Inventory,
    InventoryTable,
    StatusTone,
} from '../Types/docker-discovery.types.ts'
import { connectionId, inventoryPermission, inventorySchema } from '../validation.ts'

const statusTones: Record<Inventory['status'], StatusTone> = {
    disabled: 'neutral',
    paused: 'paused',
    connecting: 'info',
    ready: 'positive',
    unavailable: 'negative',
}

type ReadOutcome =
    | { readonly phase: 'ready'; readonly inventory: Inventory }
    | { readonly phase: 'denied' | 'error'; readonly inventory?: never }

type ReadResult = ReadOutcome & {
    readonly context: NonNullable<ReturnType<typeof useAppContext>>
    readonly request: number
}

function formatTarget(target: Candidate['target']) {
    if (!target) return null
    const address = target.address.includes(':') ? `[${target.address}]` : target.address
    return `${target.scheme}://${address}:${target.port}`
}

function summarizeDomains(domains: string[]) {
    // The native table caps a text cell at 2,000 characters. Details show every domain.
    const summary: string[] = []
    let length = 0
    for (const domain of domains) {
        length += domain.length + (summary.length ? 2 : 0)
        if (length > 1_998) return `${summary.join(', ')} …`
        summary.push(domain)
    }
    return summary.join(', ') || null
}

function hasMapping(candidate: Candidate) {
    return candidate.sourceId !== null && candidate.target !== null && candidate.domains.length > 0
}

function candidateConflicts(candidate: Candidate, inventory: Inventory) {
    const source = candidate.issues.includes('source_conflict') ? candidate.sourceId : null
    const peersByClaim = new Map<string, Candidate[]>()
    if (source) peersByClaim.set(source, [])
    if (candidate.issues.includes('domain_conflict')) {
        for (const domain of candidate.domains) peersByClaim.set(domain, [])
    }
    if (!peersByClaim.size) return []

    for (const peer of inventory.candidates) {
        if (peer.containerId === candidate.containerId) continue
        if (source && peer.sourceId === source) peersByClaim.get(source)?.push(peer)
        for (const domain of new Set(peer.domains)) peersByClaim.get(domain)?.push(peer)
    }

    return [...peersByClaim].flatMap(([claim, peers]) => {
        if (!peers.length) return []
        // Keep each remote text node below 2,000 characters, even with maximum-length IDs.
        const visible = peers
            .slice(0, 4)
            .map(({ sourceId, containerId }) =>
                sourceId && sourceId !== claim ? `${sourceId} (${containerId})` : containerId,
            )
        if (peers.length > visible.length) visible.push(`… +${peers.length - visible.length}`)
        return [{ claim, peers: visible.join(', ') }]
    })
}

export function useDockerDiscoveryLogic(): DockerDiscoveryLogic {
    const context = useAppContext()
    const call = useAppCall()
    const language = context?.locale.split('-')[0]?.toLowerCase() ?? 'en'
    const copy = Object.hasOwn(dockerDiscoveryCopy, language)
        ? dockerDiscoveryCopy[language as keyof typeof dockerDiscoveryCopy]
        : dockerDiscoveryCopy.en
    const permitted = context?.permissionKeys?.includes(inventoryPermission) ?? false
    const [request, setRequest] = useState(0)
    const [result, setResult] = useState<ReadResult>()
    const [view, setView] = useState<DiscoveryView>('inventory')
    const [search, setSearch] = useState('')
    const [selection, setSelection] = useState<{ result: ReadResult; id: string }>()

    useEffect(() => {
        if (!context?.ready || !permitted) return
        let current = true
        const complete = (outcome: ReadOutcome) => {
            if (current) setResult({ context, request, ...outcome })
        }
        void call('read-inventory', { connectionId })
            .then((payload) => {
                const parsed = inventorySchema.safeParse(payload)
                complete(
                    parsed.success
                        ? { phase: 'ready', inventory: parsed.data }
                        : { phase: 'error' },
                )
            })
            .catch((error: unknown) => {
                const denied = error instanceof AppUiProblem && error.status === 403
                complete({ phase: denied ? 'denied' : 'error' })
            })
        return () => {
            current = false
        }
    }, [call, context, permitted, request])

    // A replacement context (including permission changes) cannot display an older response.
    const loaded = result?.context === context && result?.request === request ? result : undefined
    const inventory = loaded?.inventory
    const inventoryVerified = Boolean(
        inventory?.configured &&
        inventory.enabled &&
        inventory.status === 'ready' &&
        !inventory.stale &&
        !inventory.error,
    )
    let phase: DockerDiscoveryLogic['state']['phase'] = 'loading'
    if (context?.ready) {
        if (!permitted) phase = 'denied'
        else if (loaded) phase = loaded.phase
    }

    const columns = useMemo<InventoryTable['columns']>(
        () => [
            { id: 'source', header: copy.source, kind: 'mono', sortable: true },
            { id: 'domains', header: copy.domains, kind: 'text' },
            { id: 'target', header: copy.target, kind: 'mono' },
            {
                id: 'status',
                header: copy.status,
                kind: 'badge',
                filter: {
                    type: 'select',
                    options: [
                        { value: copy.noIssues, label: copy.noIssues },
                        { value: copy.needsAttention, label: copy.needsAttention },
                        { value: copy.unverified, label: copy.unverified },
                    ],
                },
            },
        ],
        [copy],
    )
    const rows = useMemo<InventoryTable['rows']>(() => {
        const query = search.trim().toLowerCase()
        return (
            inventory?.candidates.flatMap((candidate) => {
                const target = formatTarget(candidate.target)
                const searchValues = [
                    candidate.sourceId,
                    candidate.containerId,
                    target,
                    ...candidate.domains,
                ]
                if (query && !searchValues.some((value) => value?.toLowerCase().includes(query)))
                    return []
                return [
                    {
                        id: candidate.containerId,
                        cells: {
                            source: candidate.sourceId ?? candidate.containerId.slice(0, 12),
                            domains: summarizeDomains(candidate.domains),
                            target,
                            status: {
                                badge: candidate.issues.length
                                    ? { tone: 'warning', label: copy.needsAttention }
                                    : inventoryVerified && hasMapping(candidate)
                                      ? { tone: 'positive', label: copy.noIssues }
                                      : { tone: 'warning', label: copy.unverified },
                            },
                        },
                    },
                ]
            }) ?? []
        )
    }, [copy, inventory, inventoryVerified, search])
    const selected =
        selection?.result === loaded
            ? inventory?.candidates.find(({ containerId }) => containerId === selection?.id)
            : undefined
    let candidate: CandidateDetail | undefined
    if (selected && inventory) {
        const conflicts = candidateConflicts(selected, inventory)
        const visibleConflicts = conflicts.slice(0, 8)
        candidate = {
            candidate: selected,
            target: formatTarget(selected.target),
            issues: [...new Set(selected.issues.map((issue) => copy.issues[issue]))],
            verified: inventoryVerified && hasMapping(selected),
            conflicts: visibleConflicts,
            remainingConflicts: conflicts.length - visibleConflicts.length,
        }
    }
    const unverifiedReady = inventory?.status === 'ready' && !inventoryVerified
    let emptyHeading: string = copy.noMatches
    if (!inventory?.candidates.length)
        emptyHeading = inventoryVerified ? copy.empty : copy.unverified

    return {
        state: {
            copy,
            view,
            phase,
            inventory,
            statusTone: inventory && (unverifiedReady ? 'warning' : statusTones[inventory.status]),
            statusLabel:
                inventory && (unverifiedReady ? copy.unverified : copy.connector[inventory.status]),
            emptyHeading,
            search,
            columns,
            rows,
            candidate,
        },
        handler: {
            handleRefresh: () => {
                if (phase === 'ready' || phase === 'error') setRequest((revision) => revision + 1)
            },
            handleView: ({ value }) => {
                if (value === 'inventory' || value === 'connection') setView(value)
            },
            handleSearch: ({ value }) => setSearch(value),
            handleRowAction: ({ action, row }) => {
                if (action === 'details' && loaded && inventory) {
                    setSelection({ result: loaded, id: row })
                }
            },
            handleCloseDetails: () => setSelection(undefined),
        },
    }
}
