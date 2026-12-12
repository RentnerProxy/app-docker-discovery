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
    const { candidate, conflicts, verified, issues, remainingConflicts, target } = detail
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
                    {!verified && <Text tone="muted">{copy.unverified}</Text>}
                    {issues.map((issue) => (
                        <Text key={issue}>{issue}</Text>
                    ))}
                    {verified && !issues.length && <Text tone="muted">{copy.noIssues}</Text>}
                </Stack>
                {conflicts.length > 0 && (
                    <Stack gap="sm">
                        <Text weight="bold">{copy.competingContainers}</Text>
                        {conflicts.map(({ claim, peers }) => (
                            <Stack key={claim} gap="sm">
                                <Text weight="bold" mono>
                                    {claim}
                                </Text>
                                <Text mono>{peers}</Text>
                            </Stack>
                        ))}
                        {remainingConflicts > 0 && (
                            <Text tone="muted">{`… +${remainingConflicts}`}</Text>
                        )}
                    </Stack>
                )}
            </Stack>
            <Button slot="footer" label={copy.close} variant="secondary" onPress={onClose} />
        </Dialog>
    )
}
