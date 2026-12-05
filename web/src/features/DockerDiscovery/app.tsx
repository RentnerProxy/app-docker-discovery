import { mountAppUi } from '@rentnerproxy/app-ui/react'

import DockerDiscovery from './index.tsx'

const container = document.getElementById('root')
if (!container) throw new Error('Docker Discovery mount is missing')
mountAppUi(<DockerDiscovery />, { container })
