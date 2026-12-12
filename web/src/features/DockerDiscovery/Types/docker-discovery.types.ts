import type { UiKitComponentProps } from '@rentnerproxy/app-ui/react'
import type { z } from 'zod'

import type { dockerDiscoveryCopy } from '../copy.ts'
import type { inventorySchema } from '../validation.ts'

export type Inventory = z.infer<typeof inventorySchema>
export type Candidate = Inventory['candidates'][number]
export type DiscoveryCopy = (typeof dockerDiscoveryCopy)[keyof typeof dockerDiscoveryCopy]
export type DiscoveryView = 'inventory' | 'connection'
export type InventoryTable = UiKitComponentProps<'ui-data-table'>
export type StatusTone = UiKitComponentProps<'ui-badge'>['tone']

export type CandidateDetail = {
    readonly candidate: Candidate
    readonly target: string | null
    readonly issues: readonly string[]
    readonly verified: boolean
    readonly conflicts: readonly { readonly claim: string; readonly peers: string }[]
    readonly remainingConflicts: number
}

export type DockerDiscoveryLogic = {
    readonly state: {
        readonly copy: DiscoveryCopy
        readonly view: DiscoveryView
        readonly phase: 'loading' | 'denied' | 'error' | 'ready'
        readonly inventory: Inventory | undefined
        readonly statusTone: StatusTone | undefined
        readonly statusLabel: string | undefined
        readonly emptyHeading: string
        readonly search: string
        readonly candidate: CandidateDetail | undefined
        readonly columns: InventoryTable['columns']
        readonly rows: InventoryTable['rows']
    }
    readonly handler: {
        readonly handleRefresh: () => void
        readonly handleView: (detail: { readonly value: string }) => void
        readonly handleSearch: (detail: { readonly value: string }) => void
        readonly handleRowAction: NonNullable<InventoryTable['onAction']>
        readonly handleCloseDetails: () => void
    }
}
