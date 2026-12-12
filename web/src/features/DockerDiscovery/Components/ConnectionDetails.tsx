import { Badge, Card, DescriptionItem, DescriptionList } from '@rentnerproxy/app-ui/react'

import type { DiscoveryCopy, Inventory, StatusTone } from '../Types/docker-discovery.types.ts'

export default function ConnectionDetails({
    copy,
    inventory,
    tone,
    statusLabel,
}: {
    readonly copy: DiscoveryCopy
    readonly inventory: Inventory
    readonly tone: StatusTone
    readonly statusLabel: string
}) {
    return (
        <Card heading={copy.connectionHeading} description={copy.managed}>
            <DescriptionList columns={2}>
                <DescriptionItem label={copy.status}>
                    <Badge tone={tone} label={statusLabel} icon="auto" />
                </DescriptionItem>
                <DescriptionItem label={copy.connection}>
                    {inventory.configured ? copy.configured : copy.notConfigured}
                </DescriptionItem>
                <DescriptionItem label={copy.synchronization}>
                    {inventory.enabled ? copy.enabled : copy.disabled}
                </DescriptionItem>
                <DescriptionItem label={copy.revision} mono>
                    {String(inventory.configurationRevision)}
                </DescriptionItem>
            </DescriptionList>
        </Card>
    )
}
