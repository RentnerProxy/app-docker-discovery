import { parseUiKitProperties, uiKitAccepts, type UiKitElement } from '@rentnerproxy/app-contracts'
import { afterAll, afterEach, expect, test } from 'bun:test'

import type { Inventory } from '@/features/DockerDiscovery/Types/docker-discovery.types.ts'

import { registerRemoteDom, unregisterRemoteDom } from '../support/remote-dom.ts'
import type { Answer, RemoteNode } from '../support/remote-platform.tsx'

registerRemoteDom()

const { default: DockerDiscovery } = await import('@/features/DockerDiscovery/index.tsx')
const { openAppUi, settle } = await import('../support/remote-platform.tsx')

const containerId = 'a'.repeat(64)
const candidate = {
    containerId,
    sourceId: 'compose:demo/web',
    domains: ['site.example.com', 'www.example.com'],
    target: { scheme: 'https', address: '2001:db8::1', port: 8443, network: 'shared-web' },
    issues: ['invalid_upstream_tls_name'],
} satisfies Inventory['candidates'][number]
const inventory = {
    connectionId: 'platform-docker',
    configurationRevision: 7,
    configured: true,
    enabled: false,
    status: 'unavailable',
    stale: true,
    error: 'endpoint_unavailable',
    candidates: [candidate],
} satisfies Inventory

let platform: Awaited<ReturnType<typeof openAppUi>> | undefined

afterEach(async () => {
    await platform?.close()
    platform = undefined
    document.body.innerHTML = ''
})

afterAll(unregisterRemoteDom)

async function open(options: Partial<Omit<Parameters<typeof openAppUi>[0], 'app'>> = {}) {
    platform = await openAppUi({ app: <DockerDiscovery />, answer: () => inventory, ...options })
    return platform
}

function assertNativeTree(node: RemoteNode, parent: UiKitElement | null = null) {
    if (!node.element && node.text === undefined) {
        for (const child of node.children) assertNativeTree(child, parent)
        return
    }
    const element = node.element as UiKitElement | undefined
    expect(uiKitAccepts(parent, element ?? 'text', node.slot)).toBe(true)
    if (element) {
        expect(parseUiKitProperties(element, node.properties).success).toBe(true)
        for (const child of node.children) assertNativeTree(child, element)
    }
}

test('renders a native client table and opens candidate details with the full stable row ID', async () => {
    const remote = await open()
    const table = remote.find('ui-data-table')
    expect(table.properties).toMatchObject({
        mode: 'client',
        rows: [
            {
                id: containerId,
                cells: {
                    source: 'compose:demo/web',
                    domains: 'site.example.com, www.example.com',
                    target: 'https://[2001:db8::1]:8443',
                    status: { badge: { tone: 'warning', label: 'Needs attention' } },
                },
            },
        ],
    })
    expect(remote.calls).toEqual([
        { operationId: 'read-inventory', payload: { connectionId: 'platform-docker' } },
    ])
    expect(remote.all('ui-alert').map((alert) => remote.text(alert))).toEqual([
        'Stale observation',
        'The Docker endpoint is unavailable. Check its address and read permissions.',
    ])

    await remote.emit(table, 'action', { action: 'details', row: containerId })
    const dialog = remote.find('ui-dialog', { heading: 'Source details' })
    expect(remote.text(dialog)).toContain(containerId)
    expect(remote.text(dialog)).toContain('shared-web')
    expect(remote.text(dialog)).toContain('www.example.com')
    expect(remote.text(dialog)).toContain('rentnerproxy.upstream-tls-server-name')
    assertNativeTree(remote.root)
    await remote.emit(dialog, 'close')
    expect(remote.all('ui-dialog')).toEqual([])
})

test('localizes a read-only connection view with configuration and synchronization status', async () => {
    const remote = await open({ locale: 'de-DE' })
    await remote.emit(remote.find('ui-tabs'), 'change', { value: 'connection' })
    expect(remote.find('ui-tabs').properties.value).toBe('connection')
    const card = remote.find('ui-card', { heading: 'Docker-Verbindung' })
    expect(card.properties.description).toBe('Verwalte diese Verbindung in der Plattform.')
    expect(remote.text(remote.find('ui-description-item', { label: 'Verbindung' }, card))).toBe(
        'Konfiguriert',
    )
    expect(
        remote.text(remote.find('ui-description-item', { label: 'Synchronisierung' }, card)),
    ).toBe('Deaktiviert')
    expect(
        remote.text(remote.find('ui-description-item', { label: 'Konfigurationsrevision' }, card)),
    ).toBe('7')
    expect(remote.all('ui-button').map(({ properties }) => properties.label)).toEqual([
        'Status aktualisieren',
    ])
    expect(remote.calls).toHaveLength(1)
    assertNativeTree(remote.root)
})

test('finds domains beyond the table cell preview without another inventory call', async () => {
    const hiddenDomain = 'after-the-preview.example.com'
    const remote = await open({
        answer: () => ({
            ...inventory,
            candidates: [
                {
                    ...candidate,
                    domains: [
                        ...Array.from(
                            { length: 60 },
                            (_, index) => `source-${index}-long-domain-label.example.com`,
                        ),
                        hiddenDomain,
                    ],
                },
            ],
        }),
    })
    const search = remote.find('ui-text-field', { label: 'Search Docker sources' })
    const table = remote.find('ui-data-table')
    expect(JSON.stringify(table.properties.rows)).not.toContain(hiddenDomain)
    await remote.emit(search, 'change', { value: 'absent.example.com' })
    expect(table.properties.rows).toEqual([])
    expect(table.properties.emptyHeading).toBe('No matching Docker sources.')
    await remote.emit(search, 'change', { value: hiddenDomain.toUpperCase() })
    expect(table.properties.rows).toMatchObject([{ id: containerId }])
    expect(remote.calls).toHaveLength(1)
    assertNativeTree(remote.root)
})

test('identifies competing sources and domains hidden by the search in German', async () => {
    const sourcePeer = 'b'.repeat(64)
    const domainPeer = 'c'.repeat(64)
    const selected = {
        ...candidate,
        domains: ['selected.example.com', 'shared.example.com'],
        issues: ['source_conflict', 'domain_conflict'],
    } satisfies Inventory['candidates'][number]
    const remote = await open({
        locale: 'de-DE',
        answer: () => ({
            ...inventory,
            candidates: [
                selected,
                { ...selected, containerId: sourcePeer, domains: ['another.example.com'] },
                {
                    ...selected,
                    containerId: domainPeer,
                    sourceId: 'name:other',
                    domains: ['shared.example.com'],
                },
            ],
        }),
    })
    await remote.emit(remote.find('ui-text-field'), 'change', { value: 'selected.example.com' })
    const table = remote.find('ui-data-table')
    expect(table.properties.rows).toMatchObject([{ id: containerId }])
    await remote.emit(table, 'action', { action: 'details', row: containerId })
    const dialog = remote.find('ui-dialog', { heading: 'Quelldetails' })
    const detail = remote.text(dialog)
    expect(detail).toContain('Konkurrierende Container')
    expect(detail).toContain(`compose:demo/web${sourcePeer}`)
    expect(detail).toContain(`shared.example.comname:other (${domainPeer})`)
    expect(detail).toContain('Inventar nicht verifiziert')
    expect(detail).not.toContain('another.example.com')
    expect(remote.calls).toHaveLength(1)
    assertNativeTree(remote.root)
})

test('keeps upstream conflict warnings when no competing inventory row exists', async () => {
    const remote = await open({
        answer: () => ({
            ...inventory,
            enabled: true,
            status: 'ready',
            stale: false,
            error: null,
            candidates: [{ ...candidate, issues: ['source_conflict', 'domain_conflict'] }],
        }),
    })
    const table = remote.find('ui-data-table')
    await remote.emit(table, 'action', { action: 'details', row: containerId })
    const detail = remote.text(remote.find('ui-dialog'))
    expect(detail).toContain('Several containers claim the same source.')
    expect(detail).toContain(
        'One or more domains conflict with another Docker source or proxy host.',
    )
    expect(detail).not.toContain('Competing containers')
    expect(detail).not.toContain('No issues')
    assertNativeTree(remote.root)
})

test('caps the number of conflicting claims and competing containers shown in the remote dialog', async () => {
    const domains = Array.from({ length: 10 }, (_, index) => `host-${index}.example.com`)
    const selected = {
        ...candidate,
        domains,
        issues: ['domain_conflict'],
    } satisfies Inventory['candidates'][number]
    const peers = ['b', 'c', 'd', 'e', 'f'].map((digit) => ({
        ...selected,
        containerId: digit.repeat(64),
        sourceId: 'compose:' + digit.repeat(128) + '/' + digit.repeat(128),
    }))
    const remote = await open({
        answer: () => ({ ...inventory, candidates: [selected, ...peers] }),
    })
    const table = remote.find('ui-data-table')
    await remote.emit(table, 'action', { action: 'details', row: containerId })
    const texts = remote.all('ui-text', remote.find('ui-dialog')).map((node) => remote.text(node))
    const preview = texts.filter((text) => text.endsWith('… +1'))
    expect(preview).toHaveLength(8)
    expect(preview.every((text) => text.length < 2_000)).toBe(true)
    expect(preview.every((text) => !text.includes(peers[4]!.containerId))).toBe(true)
    expect(texts).toContain('… +2')
    assertNativeTree(remote.root)
})

const verifiedInventory: Inventory = {
    ...inventory,
    enabled: true,
    status: 'ready',
    stale: false,
    error: null,
    candidates: [{ ...candidate, issues: [] }],
}

test.each([
    { reason: 'ready', change: {}, verified: true },
    { reason: 'stale', change: { stale: true }, verified: false },
    { reason: 'disabled', change: { enabled: false }, verified: false },
    { reason: 'unconfigured', change: { configured: false }, verified: false },
    { reason: 'connecting', change: { status: 'connecting' }, verified: false },
    { reason: 'error', change: { error: 'controller_unavailable' }, verified: false },
] as const)(
    'only presents a clean candidate when the inventory is verified ($reason)',
    async ({ change, verified }) => {
        const remote = await open({ answer: () => ({ ...verifiedInventory, ...change }) })
        const table = remote.find('ui-data-table')
        const label = verified ? 'No issues' : 'Inventory not verified'
        expect(table.properties.rows).toMatchObject([
            { cells: { status: { badge: { tone: verified ? 'positive' : 'warning', label } } } },
        ])
        await remote.emit(table, 'action', { action: 'details', row: containerId })
        expect(remote.text(remote.find('ui-dialog'))).toContain(label)
        expect(
            remote.all('ui-badge').some(({ properties }) => properties.tone === 'positive'),
        ).toBe(verified)
        assertNativeTree(remote.root)
    },
)

test('does not present an incomplete mapping as clean even when the connector is ready', async () => {
    const candidates = [{ sourceId: null }, { target: null }, { domains: [] }].map(
        (missing, index) => ({
            ...candidate,
            containerId: String(index).repeat(64),
            issues: [],
            ...missing,
        }),
    )
    const remote = await open({ answer: () => ({ ...verifiedInventory, candidates }) })
    const table = remote.find('ui-data-table')
    expect(table.properties.rows).toMatchObject(
        candidates.map(({ containerId: id }) => ({
            id,
            cells: { status: { badge: { tone: 'warning', label: 'Inventory not verified' } } },
        })),
    )
    await remote.emit(table, 'action', { action: 'details', row: '0'.repeat(64) })
    expect(remote.text(remote.find('ui-dialog'))).not.toContain('No issues')
    assertNativeTree(remote.root)
})

test('renders permission denied when the app has the UI permission but the resource call returns 403', async () => {
    const remote = await open({ answer: () => ({ status: 403, code: 'forbidden' }) })
    expect(remote.find('ui-state').properties.heading).toBe(
        'You do not have permission to view Docker inventory.',
    )
    expect(remote.all('ui-data-table')).toEqual([])
    expect(remote.all('ui-button')).toEqual([])
    expect(remote.calls).toHaveLength(1)
})

test('waits for readiness and permission, then discards a late response from a revoked context', async () => {
    const deferred = Promise.withResolvers<Record<string, unknown>>()
    let reads = 0
    const answer: Answer = () => {
        reads += 1
        return reads === 1 ? deferred.promise : { ...inventory, candidates: [] }
    }
    const remote = await open({ withContext: false, answer })
    expect(remote.find('ui-state').properties.kind).toBe('loading')
    expect(remote.calls).toHaveLength(0)
    await remote.updateContext({ ready: false })
    expect(remote.calls).toHaveLength(0)
    await remote.updateContext({ ready: true })
    expect(remote.calls).toHaveLength(1)
    await remote.updateContext({ permissionKeys: [] })
    expect(remote.find('ui-state').properties.heading).toBe(
        'You do not have permission to view Docker inventory.',
    )
    expect(remote.calls).toHaveLength(1)
    await remote.updateContext({ permissionKeys: ['inventory-view'] })
    expect(remote.calls).toHaveLength(2)
    deferred.resolve(inventory)
    await settle()
    expect(remote.find('ui-data-table').properties.rows).toEqual([])
})

test('rejects invalid bounded payloads and refreshes the cached inventory explicitly', async () => {
    const refresh = Promise.withResolvers<Record<string, unknown>>()
    let reads = 0
    const remote = await open({
        answer: () => {
            reads += 1
            return reads === 1
                ? { ...inventory, candidates: Array(257).fill(candidate) }
                : refresh.promise
        },
    })
    expect(remote.find('ui-state').properties.kind).toBe('error')
    expect(remote.all('ui-data-table')).toEqual([])
    await remote.emit(remote.find('ui-button', { label: 'Refresh status' }), 'press')
    expect(remote.find('ui-state').properties.kind).toBe('loading')
    expect(remote.find('ui-button').properties.disabled).toBe(true)
    refresh.resolve({
        ...inventory,
        status: 'disabled',
        configured: false,
        stale: false,
        error: null,
        candidates: [],
    })
    await settle()
    expect(remote.find('ui-data-table').properties.rows).toEqual([])
    expect(remote.find('ui-badge', { label: 'Disconnected' })).toBeDefined()
    expect(remote.all('ui-alert')).toEqual([])
    expect(remote.calls).toHaveLength(2)
})
