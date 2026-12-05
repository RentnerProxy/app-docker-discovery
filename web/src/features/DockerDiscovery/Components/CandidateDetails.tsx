import {
    Button,
    DescriptionItem,
    DescriptionList,
    Dialog,
    Stack,
    Text,
} from '@rentnerproxy/app-ui/react'

import type { CandidateDetail, DiscoveryCopy } from '../Types/docker-discovery.types.ts'

export default function CandidateDetails({
    copy,
    detail,
    onClose,
}: {
    readonly copy: DiscoveryCopy
    readonly detail: CandidateDetail
    readonly onClose: () => void
}) {
    const { candidate, issues, target } = detail
    return (
        <Dialog heading={copy.details} size="lg" onClose={onClose}>
            <Stack gap="md">
                <DescriptionList columns={1}>
                    <DescriptionItem label={copy.source} mono>
                        {candidate.sourceId ?? '—'}
                    </DescriptionItem>
                    <DescriptionItem label={copy.container} mono>
                        {candidate.containerId}
                    </DescriptionItem>
                    <DescriptionItem label={copy.target} mono>
                        {target ?? '—'}
                    </DescriptionItem>
                    {candidate.target && (
                        <DescriptionItem label={copy.network} mono>
                            {candidate.target.network}
                        </DescriptionItem>
                    )}
                </DescriptionList>
                <Stack gap="sm">
                    <Text weight="bold">{copy.domains}</Text>
                    {candidate.domains.length ? (
                        candidate.domains.map((domain) => (
                            <Text key={domain} mono>
                                {domain}
                            </Text>
                        ))
                    ) : (
                        <Text tone="muted">—</Text>
                    )}
                </Stack>
                <Stack gap="sm">
                    <Text weight="bold">{copy.issuesHeading}</Text>
                    {issues.length ? (
                        issues.map((issue) => <Text key={issue}>{issue}</Text>)
                    ) : (
                        <Text tone="muted">{copy.noIssues}</Text>
                    )}
                </Stack>
            </Stack>
            <Button slot="footer" label={copy.close} variant="secondary" onPress={onClose} />
        </Dialog>
    )
}
