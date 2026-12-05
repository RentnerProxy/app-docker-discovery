import {
    Alert,
    Badge,
    Button,
    DataTable,
    PageHeader,
    Stack,
    State,
    TabPanel,
    Tabs,
    TextField,
} from '@rentnerproxy/app-ui/react'

import CandidateDetails from './Components/CandidateDetails.tsx'
import ConnectionDetails from './Components/ConnectionDetails.tsx'
import { useDockerDiscoveryLogic } from './Hooks/useDockerDiscoveryLogic.ts'

export default function DockerDiscovery() {
    const { state, handler } = useDockerDiscoveryLogic()
    const { copy, inventory } = state

    return (
        <Stack gap="lg">
            <PageHeader heading={copy.title}>
                {state.phase !== 'denied' && (
                    <Button
                        slot="actions"
                        label={copy.refresh}
                        variant="secondary"
                        disabled={state.phase === 'loading'}
                        onPress={handler.handleRefresh}
                    />
                )}
            </PageHeader>
            {state.phase === 'loading' && <State kind="loading" heading={copy.loading} />}
            {state.phase === 'denied' && <State kind="error" heading={copy.denied} />}
            {state.phase === 'error' && <State kind="error" heading={copy.loadError} />}
            {inventory && state.statusTone && (
                <Stack gap="md">
                    {inventory.stale && <Alert tone="warning">{copy.stale}</Alert>}
                    {inventory.error && (
                        <Alert tone="negative">{copy.errors[inventory.error]}</Alert>
                    )}
                    <Tabs label={copy.title} value={state.view} onChange={handler.handleView}>
                        <TabPanel value="inventory" label={copy.inventory}>
                            <Stack gap="sm" align="start">
                                <Badge
                                    tone={state.statusTone}
                                    label={copy.connector[inventory.status]}
                                    icon="auto"
                                />
                            </Stack>
                            {inventory.candidates.length > 0 && (
                                <TextField
                                    name="inventorySearch"
                                    label={copy.search}
                                    placeholder={copy.searchPlaceholder}
                                    value={state.search}
                                    maxLength={253}
                                    onChange={handler.handleSearch}
                                />
                            )}
                            <DataTable
                                heading={copy.sourcesHeading}
                                mode="client"
                                columns={state.columns}
                                rows={state.rows}
                                rowActions={[{ id: 'details', label: copy.details }]}
                                onAction={handler.handleRowAction}
                                emptyHeading={
                                    inventory.candidates.length > 0 ? copy.noMatches : copy.empty
                                }
                                itemLabel={copy.itemLabel}
                            />
                        </TabPanel>
                        <TabPanel value="connection" label={copy.connection}>
                            <ConnectionDetails
                                copy={copy}
                                inventory={inventory}
                                tone={state.statusTone}
                            />
                        </TabPanel>
                    </Tabs>
                </Stack>
            )}
            {state.candidate && (
                <CandidateDetails
                    copy={copy}
                    detail={state.candidate}
                    onClose={handler.handleCloseDetails}
                />
            )}
        </Stack>
    )
}
